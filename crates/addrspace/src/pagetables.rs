//! The guest's stage-1 page tables in the VM (`fwe_native::hv`): what each
//! guest page maps to in the VM's guest-physical (IPA) space, and with
//! which EL0 permissions — the translation the guest's own accesses go
//! through, as under Linux. The 4 KiB granule (Linux's page size on arm64)
//! with a 40-bit address space: a level-0 table of two entries, then level
//! 1 (1 GiB), level 2 (2 MiB) and level 3 (4 KiB pages). Only level-3
//! pages are used, so changing a page never needs a block split.
//!
//! The tables live in a pool of host memory that is mapped into the VM
//! once (the VM's stage 2 never changes for them), reached through
//! [`Pool`]; this module writes the descriptors in the architecture's
//! format and the hardware walks them. The top of the address space is
//! fwe's own code page ([`Bounds::code_va`], its exception vectors, at EL1
//! only), mapped as the tables are made: the guest's pages are below it,
//! and map to IPAs below the pool and the code page's
//! ([`Bounds::guest_ipa_end`]), so no map or unmap of the guest's reaches
//! fwe's own pages, wherever its range goes.
//!
//! The rules for editing tables a running vCPU might be walking:
//!
//! - every descriptor is written with one 64-bit store;
//! - a new table is filled before it is linked in, with a barrier between;
//! - making a page accessible needs no TLB maintenance (invalid entries are
//!   never cached); taking access away — unmapping, or reducing its
//!   permissions — does, and the change reports it ([`Change::flush`]), so
//!   the caller has the TLBs invalidated before the guest relies on it;
//! - a table emptied by an unmapping is only reused after that invalidation
//!   ([`PageTables::flushed`]), since a walk might still be using it.
//!
//! The Lean proofs of `verify/lean/Fwe/Addrspace/PageTables.lean` show,
//! for any pool that does what [`Pool`] says: every table a walk reaches
//! is one of the pool's; a map or unmap changes the translation of the
//! pages of its range only, never fwe's code page's, and a map gives each
//! page of its range the IPA and permissions asked for, below the guest's
//! IPA end.

use alloc::vec::Vec;

/// What a guest page can be used for at EL0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    /// A BTI guarded page (`PROT_BTI`): an indirect branch that does not
    /// land on a `bti` landing pad traps.
    pub guarded: bool,
}

impl Perms {
    /// No access at all: the page is not mapped in the tables.
    pub fn none(&self) -> bool {
        !self.read && !self.write && !self.exec
    }
}

/// The result of an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[must_use]
pub struct Change {
    /// Some access was taken away: the TLBs MUST be invalidated before the
    /// guest relies on the change.
    pub flush: bool,
}

pub const PAGE: u64 = 0x1000;
const TABLE_ENTRIES: u64 = 512;
/// The guest address space: 40 bits.
pub const VA_BITS: u32 = 40;
/// `1 << VA_BITS`.
pub const VA_LIMIT: u64 = 0x100_0000_0000;
/// The span a level-3 table maps: 2 MiB.
const SPAN: u64 = 0x20_0000;

// Descriptor bits (VMSAv8-64, 4 KiB granule), as numbers (the bit each is
// in the comment).
const VALID: u64 = 0x1; // bit 0
const TABLE: u64 = 0x2; // bit 1: at levels 0-2 a table, at level 3 a page
const ATTR_NORMAL: u64 = 0x0; // bits 2-4: MAIR attribute 0, normal write-back
const AP_EL0: u64 = 0x40; // bit 6: EL0 can access
const AP_RO: u64 = 0x80; // bit 7: read-only
const SH_INNER: u64 = 0x300; // bits 8-9: inner shareable
const AF: u64 = 0x400; // bit 10: the access flag
const NG: u64 = 0x800; // bit 11: not global, tagged with the ASID
const GP: u64 = 0x4_0000_0000_0000; // bit 50: a BTI guarded page
const PXN: u64 = 0x20_0000_0000_0000; // bit 53
const UXN: u64 = 0x40_0000_0000_0000; // bit 54
const ADDR_MASK: u64 = 0x0000_ffff_ffff_f000;
/// The IPAs a descriptor holds: 48 bits (`1 << 48`).
const IPA_LIMIT: u64 = 0x1_0000_0000_0000;
/// The largest pool: 4 GiB, whose 2^20 tables a `usize` counts on any
/// host (the tables retired are kept in a vector).
const MAX_POOL: u64 = 0x1_0000_0000;

/// An intermediate physical address: a place in the VM's guest-physical
/// space (what stage 1 maps to and stage 2 maps from), neither a guest
/// virtual address nor a host one. Made from a number only where one is
/// known to be an IPA ([`Ipa::new`]), so no other address passes for one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Ipa(u64);

impl Ipa {
    /// The IPA `raw`.
    pub const fn new(raw: u64) -> Ipa {
        Ipa(raw)
    }

    /// Its number, for the framework's calls and the records sent on.
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Its difference from guest address `va` (wrapping): two mappings
    /// that map an address to the same IPA have the same.
    pub const fn bias(self, va: u64) -> u64 {
        self.0.wrapping_sub(va)
    }

    /// How far it is past `base`, which it MUST NOT be below.
    pub fn since(self, base: Ipa) -> u64 {
        self.0 - base.0
    }
}

impl core::ops::Add<u64> for Ipa {
    type Output = Ipa;

    fn add(self, offset: u64) -> Ipa {
        Ipa(self.0 + offset)
    }
}

/// The level-3 descriptor for a page at `ipa` with `p` (not `p.none()`).
pub fn page_descriptor(ipa: Ipa, p: Perms) -> u64 {
    let mut d =
        (ipa.0 & ADDR_MASK) | VALID | TABLE | ATTR_NORMAL | AP_EL0 | SH_INNER | AF | NG | PXN;
    if !p.write {
        d |= AP_RO;
    }
    if !p.exec {
        d |= UXN;
    }
    if p.guarded {
        d |= GP;
    }
    d
}

/// The level-3 descriptor for a page of fwe's own EL1 code at `ipa`: read
/// only, executable at EL1, out of EL0's reach.
pub fn el1_code_descriptor(ipa: Ipa) -> u64 {
    (ipa.0 & ADDR_MASK) | VALID | TABLE | ATTR_NORMAL | AP_RO | SH_INNER | AF | UXN
}

/// What a level-3 descriptor grants, if it is a valid page.
pub fn decode(d: u64) -> Option<(Ipa, Perms)> {
    if d & (VALID | TABLE) != VALID | TABLE {
        return None;
    }
    let p = Perms {
        read: d & AP_EL0 != 0,
        write: d & AP_EL0 != 0 && d & AP_RO == 0,
        exec: d & UXN == 0,
        guarded: d & GP != 0,
    };
    Some((Ipa(d & ADDR_MASK), p))
}

/// Whether a descriptor at levels 0 to 2 links a table.
fn is_table(d: u64) -> bool {
    d & (VALID | TABLE) == VALID | TABLE
}

/// The table a table descriptor points to.
fn next_table(d: u64) -> Ipa {
    Ipa(d & ADDR_MASK)
}

/// The index of `va`'s descriptor in its table at `level` (0 to 3).
fn index(va: u64, level: u32) -> u64 {
    (va >> (12 + 9 * (3 - level))) & (TABLE_ENTRIES - 1)
}

/// Where the tables live: page-sized tables of 512 descriptors in host
/// memory, each known by its guest-physical address.
pub trait Pool {
    /// A table no other is: none the pool has handed out and not been
    /// given back. Its IPA, on a page boundary, MUST be inside the pool's
    /// range ([`Bounds::pool_start`] to [`Bounds::pool_end`]). None when
    /// the pool has none left.
    fn alloc(&mut self) -> Option<Ipa>;

    /// Give back the table at `table`, which no walk can reach any more.
    fn free(&mut self, table: Ipa);

    /// Descriptor `index` (below 512) of the table at `table`, one the
    /// pool handed out.
    fn read(&self, table: Ipa, index: u64) -> u64;

    /// Write descriptor `index` (below 512) of the table at `table`, one
    /// the pool handed out, with one 64-bit store, which a concurrent walk
    /// sees whole.
    fn write(&mut self, table: Ipa, index: u64, d: u64);

    /// Every descriptor of the table at `table` zero (invalid).
    fn clear(&mut self, table: Ipa);

    /// Make the stores so far visible to the table walker before those
    /// that follow.
    fn barrier(&mut self);
}

/// A map that failed: the pool had no table left, or the range was not
/// the guest's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failed;

/// Where the tables, fwe's code page and the guest's pages are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The pool's tables are in `[pool_start, pool_end)` of the IPA space.
    pub pool_start: Ipa,
    pub pool_end: Ipa,
    /// The guest's pages map IPAs below this, the pool and the code page
    /// being at or above it.
    pub guest_ipa_end: Ipa,
    /// fwe's code page: its address, past the guest's pages, which are
    /// below it, and its IPA, outside the pool.
    pub code_va: u64,
    pub code_ipa: Ipa,
}

/// The tables of one address space.
pub struct PageTables<P: Pool> {
    pool: P,
    bounds: Bounds,
    root: Ipa,
    /// Tables emptied by unmappings, `(table, generation)`: freed once an
    /// invalidation covers the generation of the edit that emptied them.
    retired: Vec<(Ipa, u64)>,
    /// The generation edits now belong to ([`PageTables::set_generation`]).
    generation: u64,
}

/// Whether `a` is on a page boundary.
fn aligned(a: u64) -> bool {
    a & (PAGE - 1) == 0
}

/// Whether `b` keeps the guest's pages apart from fwe's: its pages below
/// fwe's code page, which is inside the address space, and its IPAs below
/// the pool's and the code page's, which are apart (and inside the 48 bits
/// a descriptor holds), the pool at most 4 GiB.
fn apart(b: &Bounds) -> bool {
    aligned(b.code_va)
        && b.code_va < VA_LIMIT
        && aligned(b.code_ipa.0)
        && aligned(b.guest_ipa_end.0)
        && b.guest_ipa_end.0 <= b.pool_start.0
        && b.pool_start.0 <= b.pool_end.0
        && b.pool_end.0 - b.pool_start.0 <= MAX_POOL
        && b.pool_end.0 <= IPA_LIMIT
        && b.guest_ipa_end.0 <= b.code_ipa.0
        && b.code_ipa.0 < IPA_LIMIT
        && (b.code_ipa.0 + PAGE <= b.pool_start.0 || b.code_ipa.0 >= b.pool_end.0)
}

/// Whether `[va, va + len)` mapped to `[ipa, ipa + len)` is the guest's to
/// map, as `b` has it: on page boundaries, its pages below fwe's code
/// page, its IPAs below the guest's IPA end.
fn guests(b: &Bounds, va: u64, len: u64, ipa: Ipa) -> bool {
    aligned(va)
        && aligned(len)
        && aligned(ipa.0)
        && va <= b.code_va
        && len <= b.code_va - va
        && ipa.0 <= b.guest_ipa_end.0
        && len <= b.guest_ipa_end.0 - ipa.0
}

impl<P: Pool> PageTables<P> {
    /// The tables in `pool`, with fwe's code page mapped. None if the pool
    /// has no room for them, or `bounds` do not keep the guest's pages
    /// apart from fwe's: its pages below the code page, which is inside
    /// the address space, and its IPAs below the pool's and the code
    /// page's, which are apart (and inside the 48 bits a descriptor holds),
    /// or the pool is larger than 4 GiB.
    pub fn new(pool: P, bounds: Bounds) -> Option<Self> {
        let b = bounds;
        if !apart(&b) {
            return None;
        }
        let mut t = PageTables { pool, bounds, root: Ipa(0), retired: Vec::new(), generation: 0 };
        match t.alloc_table() {
            Some(root) => t.root = root,
            None => return None,
        }
        match t.leaf_made(b.code_va) {
            Some(leaf) => {
                t.pool.write(leaf, index(b.code_va, 3), el1_code_descriptor(b.code_ipa));
                t.pool.barrier();
                Some(t)
            }
            None => None,
        }
    }

    /// The level-0 table's IPA, for `TTBR0_EL1`.
    pub fn root(&self) -> Ipa {
        self.root
    }

    /// A fresh table from the pool, cleared.
    fn alloc_table(&mut self) -> Option<Ipa> {
        match self.pool.alloc() {
            Some(t) => {
                assert!(
                    aligned(t.0)
                        && t.0 >= self.bounds.pool_start.0
                        && t.0 < self.bounds.pool_end.0
                        && PAGE <= self.bounds.pool_end.0 - t.0
                );
                self.pool.clear(t);
                Some(t)
            }
            None => None,
        }
    }

    /// The table `table`'s descriptor for `va` at `level` links, made
    /// (and linked in) if there is none.
    fn step_made(&mut self, table: Ipa, va: u64, level: u32) -> Option<Ipa> {
        let i = index(va, level);
        let d = self.pool.read(table, i);
        if is_table(d) {
            return Some(next_table(d));
        }
        match self.alloc_table() {
            Some(next) => {
                // The new table is cleared: visible before it is linked.
                self.pool.barrier();
                self.pool.write(table, i, next.0 | VALID | TABLE);
                Some(next)
            }
            None => None,
        }
    }

    /// The level-3 table for `va`, made (and linked in) where there is
    /// none.
    fn leaf_made(&mut self, va: u64) -> Option<Ipa> {
        let root = self.root;
        match self.step_made(root, va, 0) {
            Some(l1) => match self.step_made(l1, va, 1) {
                Some(l2) => self.step_made(l2, va, 2),
                None => None,
            },
            None => None,
        }
    }

    /// The table `table`'s descriptor for `va` at `level` links, if any.
    fn step(&self, table: Ipa, va: u64, level: u32) -> Option<Ipa> {
        let d = self.pool.read(table, index(va, level));
        if is_table(d) { Some(next_table(d)) } else { None }
    }

    /// The level-2 and level-3 tables for `va`, if there are.
    fn leaf(&self, va: u64) -> Option<(Ipa, Ipa)> {
        match self.step(self.root, va, 0) {
            Some(l1) => match self.step(l1, va, 1) {
                Some(l2) => match self.step(l2, va, 2) {
                    Some(l3) => Some((l2, l3)),
                    None => None,
                },
                None => None,
            },
            None => None,
        }
    }

    /// Map guest pages `[va, va + len)` to `[ipa, ipa + len)` with `p`,
    /// replacing what was there; `p.none()` unmaps instead. Fails if the
    /// pool is full, or for a range not on page boundaries or not the
    /// guest's (pages below fwe's code page, IPAs below the guest's IPA
    /// end), which is left as it was; a failure part way leaves some of
    /// the range mapped, its access maybe changed.
    pub fn map(&mut self, va: u64, len: u64, ipa: Ipa, p: Perms) -> Result<Change, Failed> {
        if p.none() {
            return Ok(self.unmap(va, len));
        }
        if !guests(&self.bounds, va, len, ipa) {
            return Err(Failed);
        }
        let mut change = Change { flush: false };
        let mut at = va;
        let mut ok = true;
        while ok && at < va + len {
            match self.map_page(at, Ipa(ipa.0 + (at - va)), p) {
                Some(flush) => {
                    if flush {
                        change.flush = true;
                    }
                    at += PAGE;
                }
                None => ok = false,
            }
        }
        self.pool.barrier();
        if ok { Ok(change) } else { Err(Failed) }
    }

    /// Map page `at` to `to` with `p`: whether access was taken away
    /// (the TLBs need flushing), None if the pool had no table for it.
    fn map_page(&mut self, at: u64, to: Ipa, p: Perms) -> Option<bool> {
        match self.leaf_made(at) {
            Some(table) => {
                let i = index(at, 3);
                let flush = takes_away(self.pool.read(table, i), to, p);
                self.pool.write(table, i, page_descriptor(to, p));
                Some(flush)
            }
            None => None,
        }
    }

    /// Whether every descriptor of the table at `table` is invalid.
    fn empty(&self, table: Ipa) -> bool {
        let mut i = 0;
        let mut empty = true;
        while empty && i < TABLE_ENTRIES {
            if self.pool.read(table, i) & VALID != 0 {
                empty = false;
            }
            i += 1;
        }
        empty
    }

    /// Unmap the guest's pages of `[va, va + len)`: those below fwe's code
    /// page, which stays.
    pub fn unmap(&mut self, va: u64, len: u64) -> Change {
        let mut change = Change { flush: false };
        let code_va = self.bounds.code_va;
        let end = if len > code_va || va > code_va - len { code_va } else { va + len };
        let mut at = va;
        while at < end {
            // The rest of this level-3 table's 2 MiB.
            let span_end = min(at - at % SPAN + SPAN, end);
            if self.unmap_span(at, span_end) {
                change.flush = true;
            }
            at = span_end;
        }
        self.pool.barrier();
        change
    }

    /// Unmap the pages of `[at, span_end)`, all in one level-3 table's
    /// 2 MiB: whether any was mapped. A table left empty leaves the tree,
    /// to be freed after the next invalidation.
    fn unmap_span(&mut self, at: u64, span_end: u64) -> bool {
        match self.leaf(at) {
            Some((l2, table)) => {
                let mut cleared = false;
                let mut a = at;
                while a < span_end {
                    let i = index(a, 3);
                    if self.pool.read(table, i) & VALID != 0 {
                        self.pool.write(table, i, 0);
                        cleared = true;
                    }
                    a += PAGE;
                }
                if cleared && self.empty(table) {
                    self.pool.write(l2, index(at, 2), 0);
                    self.retired.push((table, self.generation));
                }
                cleared
            }
            None => false,
        }
    }

    /// The generation the edits that follow belong to: a table they empty
    /// waits for an invalidation that covers it.
    pub fn set_generation(&mut self, generation: u64) {
        self.generation = generation;
    }

    /// The TLBs were invalidated for every edit up to generation `upto`:
    /// tables those edits emptied can be reused.
    pub fn flushed(&mut self, upto: u64) {
        let mut later = Vec::new();
        let mut i = 0;
        while i < self.retired.len() {
            let (t, g) = self.retired[i];
            if g <= upto {
                self.pool.free(t);
            } else {
                later.push((t, g));
            }
            i += 1;
        }
        self.retired = later;
    }

    /// What `va` translates to, as the hardware would walk it.
    pub fn translate(&self, va: u64) -> Option<(Ipa, Perms)> {
        if va >= VA_LIMIT {
            return None;
        }
        match self.leaf(va) {
            Some((_, table)) => match decode(self.pool.read(table, index(va, 3))) {
                Some((ipa, p)) => Some((Ipa(ipa.0 + (va & (PAGE - 1))), p)),
                None => None,
            },
            None => None,
        }
    }
}

/// Whether replacing descriptor `old` with a page at `to` with `p` takes
/// access away: a different page, or writing, running or unguarded
/// branches allowed before and not now.
fn takes_away(old: u64, to: Ipa, p: Perms) -> bool {
    match decode(old) {
        // The pair's fields, not a tuple pattern, which Aeneas translates
        // to a match the proofs cannot take apart.
        Some(old) => {
            old.0.0 != to.0
                || (old.1.write && !p.write)
                || (old.1.exec && !p.exec)
                || (!old.1.guarded && p.guarded)
        }
        None => false,
    }
}

/// The smaller of `a` and `b`.
fn min(a: u64, b: u64) -> u64 {
    if a < b { a } else { b }
}

/// The translation regime these tables are walked with, for `TCR_EL1`:
/// T0SZ = 24 (40 bits), 4 KiB granule (TG0 = 0), inner shareable write-back
/// walks, no TTBR1 walks, 40-bit IPAs, top byte ignored (as Linux sets it
/// for user space), ASIDs of 16 bits.
pub fn tcr() -> u64 {
    let t0sz = 64 - VA_BITS as u64;
    t0sz | (1 << 8) | (1 << 10) | (0b11 << 12) | (1 << 23) | (0b010 << 32) | (1 << 36) | (1 << 37)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;

    /// A pool of page-sized tables in a vector, at IPAs from a base.
    struct VecPool {
        base: Ipa,
        mem: Vec<u64>,
        free: Vec<Ipa>,
        next: u64,
    }

    impl VecPool {
        fn new(tables: usize) -> Self {
            VecPool {
                base: Ipa::new(0x40_0000_0000),
                mem: vec![0; tables * 512],
                free: Vec::new(),
                next: 0,
            }
        }

        fn slot(&self, table: Ipa, index: u64) -> usize {
            (table.since(self.base) / PAGE) as usize * 512 + index as usize
        }
    }

    impl Pool for VecPool {
        fn alloc(&mut self) -> Option<Ipa> {
            match self.free.pop() {
                Some(ipa) => Some(ipa),
                None => {
                    if (self.next as usize + 1) * 512 > self.mem.len() {
                        return None;
                    }
                    self.next += 1;
                    Some(self.base + (self.next - 1) * PAGE)
                }
            }
        }
        fn free(&mut self, ipa: Ipa) {
            self.free.push(ipa);
        }
        fn read(&self, table: Ipa, index: u64) -> u64 {
            self.mem[self.slot(table, index)]
        }
        fn write(&mut self, table: Ipa, index: u64, d: u64) {
            let i = self.slot(table, index);
            self.mem[i] = d;
        }
        fn clear(&mut self, table: Ipa) {
            let i = self.slot(table, 0);
            self.mem[i..i + 512].fill(0);
        }
        fn barrier(&mut self) {}
    }

    const RW: Perms = Perms { read: true, write: true, exec: false, guarded: false };
    const RX: Perms = Perms { read: true, write: false, exec: true, guarded: false };
    const R: Perms = Perms { read: true, write: false, exec: false, guarded: false };

    /// fwe's code page at the top, the guest's IPAs below 256 GiB, the
    /// pool's from there.
    fn tables(n: usize) -> Option<PageTables<VecPool>> {
        let pool = VecPool::new(n);
        let base = pool.base;
        let bounds = Bounds {
            pool_start: base,
            pool_end: base + n as u64 * PAGE,
            guest_ipa_end: base,
            code_va: VA_LIMIT - PAGE,
            code_ipa: base + 0x1000_0000,
        };
        PageTables::new(pool, bounds)
    }

    #[test]
    fn pages_translate_with_their_permissions() {
        let mut t = tables(16).unwrap();
        assert_eq!(t.root(), Ipa::new(0x40_0000_0000), "the first table is the root");
        assert!(!t.map(0x40_0000, 0x3000, Ipa::new(0x1000_0000), RX).unwrap().flush);
        assert_eq!(t.translate(0x40_1234), Some((Ipa::new(0x1000_1234), RX)));
        assert_eq!(t.translate(0x40_3000), None);
        assert_eq!(t.translate(0x8f_ffff_f000), None);
        // The guest's last page, below fwe's code page.
        let _ = t.map(VA_LIMIT - 2 * PAGE, PAGE, Ipa::new(0x2000_0000), RW).unwrap();
        assert_eq!(t.translate(VA_LIMIT - PAGE - 8), Some((Ipa::new(0x2000_0ff8), RW)));
        // fwe's code page, and past the limit, which the hardware never
        // walks to: refused, and nothing changed there.
        assert!(t.map(VA_LIMIT - PAGE, PAGE, Ipa::new(0x2000_0000), RW).is_err());
        assert!(t.map(VA_LIMIT - 2 * PAGE, 2 * PAGE, Ipa::new(0x2000_0000), RW).is_err());
        assert!(t.map(VA_LIMIT, PAGE, Ipa::new(0x2000_0000), RW).is_err());
        assert_eq!(t.translate(VA_LIMIT + 0x10158), None);
        assert_eq!(
            t.translate(VA_LIMIT - PAGE).map(|(ipa, _)| ipa),
            Some(Ipa::new(0x40_1000_0000))
        );
        // Not on page boundaries, or IPAs of fwe's: refused.
        assert!(t.map(0x40_0800, PAGE, Ipa::new(0x1000_0000), R).is_err());
        assert!(t.map(0x40_0000, PAGE, Ipa::new(0x40_0000_0000), R).is_err());
        assert!(t.map(0x40_0000, 2 * PAGE, Ipa::new(0x40_0000_0000 - PAGE), R).is_err());
    }

    /// An unmap that reaches fwe's code page, or past the address space,
    /// leaves the code page mapped.
    #[test]
    fn unmapping_past_the_guests_pages_leaves_fwes() {
        let mut t = tables(16).unwrap();
        let code = t.translate(VA_LIMIT - PAGE);
        let _ = t.map(VA_LIMIT - 4 * PAGE, 3 * PAGE, Ipa::new(0x2000_0000), RW).unwrap();
        assert!(t.unmap(VA_LIMIT - 4 * PAGE, u64::MAX - VA_LIMIT).flush);
        assert_eq!(t.translate(VA_LIMIT - 4 * PAGE), None);
        assert_eq!(t.translate(VA_LIMIT - PAGE), code);
        assert!(!t.unmap(VA_LIMIT - PAGE, PAGE).flush);
        assert!(!t.unmap((1 << 48) + VA_LIMIT - PAGE, PAGE).flush);
        assert_eq!(t.translate(VA_LIMIT - PAGE), code);
    }

    /// An IPA moves by offsets, tells how far it is past another, and
    /// compares with a guest address by its bias; its number is only
    /// taken out on purpose.
    #[test]
    fn ipas_are_offsets_apart() {
        let base = Ipa::new(0x1000_0000);
        let at = base + 0x2345;
        assert_eq!(at.raw(), 0x1000_2345);
        assert_eq!(at.since(base), 0x2345);
        // Two mappings of the same pages from different addresses alike.
        assert_eq!((base + 0x1000).bias(0x40_1000), base.bias(0x40_0000));
        assert_ne!((base + 0x2000).bias(0x40_1000), base.bias(0x40_0000));
    }

    #[test]
    fn descriptors_are_the_architectures() {
        let d = page_descriptor(Ipa::new(0x1234_5000), RX);
        // Valid page, EL0-accessible, read-only, executable at EL0 only,
        // access flag, inner shareable, not global.
        assert_eq!(d & 0b11, 0b11);
        assert_ne!(d & AP_EL0, 0);
        assert_ne!(d & AP_RO, 0);
        assert_eq!(d & UXN, 0);
        assert_ne!(d & PXN, 0);
        assert_eq!(d & ADDR_MASK, 0x1234_5000);
        let g = page_descriptor(Ipa::new(0), Perms { guarded: true, ..RX });
        assert_ne!(g & GP, 0);
    }

    #[test]
    fn taking_access_away_needs_a_flush_and_adding_it_does_not() {
        let mut t = tables(16).unwrap();
        let _ = t.map(0x10_0000, 0x2000, Ipa::new(0x50_0000), R).unwrap();
        assert!(!t.map(0x10_0000, 0x2000, Ipa::new(0x50_0000), RW).unwrap().flush, "R -> RW adds");
        assert!(
            t.map(0x10_0000, 0x1000, Ipa::new(0x50_0000), R).unwrap().flush,
            "RW -> R takes away"
        );
        assert!(!t.map(0x10_0000, 0x1000, Ipa::new(0x50_0000), RX).unwrap().flush, "R -> RX adds");
        assert!(
            t.map(0x10_0000, 0x1000, Ipa::new(0x50_0000), R).unwrap().flush,
            "RX -> R takes away"
        );
        assert!(t.unmap(0x10_0000, 0x2000).flush);
        assert!(!t.unmap(0x10_0000, 0x2000).flush, "nothing left to take away");
        assert!(!t.map(0x10_0000, 0x1000, Ipa::new(0x60_0000), R).unwrap().flush);
        assert!(t.map(0x10_0000, 0x1000, Ipa::new(0x70_0000), R).unwrap().flush, "another page");
    }

    #[test]
    fn emptied_tables_are_reused_only_after_the_flush() {
        // Root, the code page's L1, L2 and L3, and the guest's L1, L2
        // and L3.
        let mut t = tables(8).unwrap();
        let _ = t.map(0x20_0000, 0x1000, Ipa::new(0x50_0000), R).unwrap();
        let before = t.pool.next;
        t.set_generation(1);
        let _ = t.unmap(0x20_0000, 0x1000);
        assert_eq!(t.retired.len(), 1, "the L3 table waits for the flush");
        // A mapping in another 2 MiB needs a new L3 table; the retired one
        // is not handed out yet.
        let _ = t.map(0x40_0000, 0x1000, Ipa::new(0x60_0000), R).unwrap();
        assert_eq!(t.pool.next, before + 1);
        t.flushed(0);
        assert!(t.pool.free.is_empty(), "a flush older than the unmapping frees nothing");
        t.flushed(1);
        assert_eq!(t.pool.free.len(), 1);
        let _ = t.map(0x60_0000, 0x1000, Ipa::new(0x70_0000), R).unwrap();
        assert_eq!(t.pool.next, before + 1, "the freed table was reused");
        assert_eq!(t.translate(0x60_0000), Some((Ipa::new(0x70_0000), R)));
    }

    #[test]
    fn el1_code_is_out_of_el0s_reach() {
        let t = tables(16).unwrap();
        let (ipa, p) = t.translate(VA_LIMIT - PAGE).unwrap();
        assert_eq!(ipa, Ipa::new(0x40_1000_0000));
        assert!(!p.read && !p.write && !p.exec, "EL0 may not touch it");
        let d = el1_code_descriptor(Ipa::new(0));
        assert_eq!(d & PXN, 0, "EL1 executes it");
    }

    #[test]
    fn a_full_pool_fails_the_mapping() {
        // The root and the code page's three tables, and the first
        // mapping's L1: its L2 and L3 have no room.
        let mut t = tables(5).unwrap();
        assert!(t.map(0x0, 0x1000, Ipa::new(0x50_0000), R).is_err());
        assert!(tables(3).is_none(), "no room for the code page's tables");
    }

    /// Bounds that let the guest's pages reach fwe's make no tables.
    #[test]
    fn bounds_keep_the_guest_apart_from_fwe() {
        let base = Ipa::new(0x40_0000_0000);
        let good = Bounds {
            pool_start: base,
            pool_end: base + 16 * PAGE,
            guest_ipa_end: base,
            code_va: VA_LIMIT - PAGE,
            code_ipa: base + 16 * PAGE,
        };
        assert!(PageTables::new(VecPool::new(16), good).is_some());
        for bad in [
            Bounds { guest_ipa_end: base + PAGE, ..good },
            Bounds { code_ipa: base + PAGE, ..good },
            Bounds { code_va: VA_LIMIT, ..good },
            Bounds { code_va: VA_LIMIT - PAGE + 8, ..good },
            Bounds { code_ipa: Ipa::new(1 << 48), ..good },
            Bounds {
                pool_start: Ipa::new(0),
                pool_end: base + 16 * PAGE,
                guest_ipa_end: Ipa::new(0),
                ..good
            },
        ] {
            assert!(PageTables::new(VecPool::new(16), bad).is_none(), "{bad:x?}");
        }
    }

    /// The constants are the bits and sizes they are named for.
    #[test]
    fn constants_are_their_bits() {
        assert_eq!(PAGE, 1 << 12);
        assert_eq!(VA_LIMIT, 1 << VA_BITS);
        assert_eq!(SPAN, PAGE * TABLE_ENTRIES);
        assert_eq!(IPA_LIMIT, 1 << 48);
        assert_eq!(MAX_POOL, 1 << 32);
        assert_eq!(ADDR_MASK, IPA_LIMIT - PAGE);
        let bits = [(VALID, 0), (TABLE, 1), (AP_EL0, 6), (AP_RO, 7), (AF, 10), (NG, 11)];
        for (c, b) in bits.into_iter().chain([(GP, 50), (PXN, 53), (UXN, 54)]) {
            assert_eq!(c, 1 << b);
        }
        assert_eq!((ATTR_NORMAL, SH_INNER), (0, 0b11 << 8));
    }

    #[test]
    fn the_regime_is_40_bits_with_a_4k_granule() {
        let tcr = tcr();
        assert_eq!(tcr & 0x3f, 24);
        assert_eq!((tcr >> 14) & 0b11, 0b00, "TG0 = 4 KiB");
        assert_ne!(tcr & (1 << 23), 0, "EPD1: no TTBR1 walks");
        assert_ne!(tcr & (1 << 37), 0, "TBI0");
    }
}
