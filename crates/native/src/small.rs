//! 4 KiB pages on the Mac's 16 KiB ones, natively: the memory of a program
//! linked for 4 KiB pages (its segments aligned to less than the host's
//! page), which maps, protects and unmaps 4 KiB at a time.
//!
//! The guest's pages are 4 KiB ([`PART`]): `AT_PAGESZ` says 4096, and
//! `mmap`, `mprotect`, `munmap` and the rest take any multiple of it. Its
//! address space is Linux's for 4 KiB pages and 39-bit addresses
//! ([`GUEST_TOP`], 512 GiB), a configuration Linux on arm64 has, so that
//! the rest of the host's address space holds a second view of it.
//!
//! - **Each host page** of the guest's holds four of its pages, *parts*,
//!   in one host memory: fwe's own anonymous memory for private mappings
//!   (anonymous, or of a file, whose data is copied in, at any offset), or
//!   one shared mapping of a file or of shared memory, which then has the
//!   host page to itself (its offset on a host page, its parts the page's
//!   only mapped ones). A layout that would put a shared mapping beside
//!   another in one host page, or a shared mapping off the host's page,
//!   fails with `EINVAL`, its reason noted in the trace.
//! - **Protections**: a host page whose parts have one protection has it;
//!   one whose parts' protections differ (or some of which are unmapped)
//!   gets the strictest: what every part allows (a page of read-only and
//!   writable parts is read on the host, and its stores are completed by
//!   fwe). One of read-only and writable parts that an exclusive store is
//!   made to becomes inaccessible ([`fault`]): the store fails, as one can
//!   at any time, and the program's next try's exclusive load faults as the
//!   store that pairs with it does, both completed by fwe, and the page is
//!   read on the host again once such a store succeeds. The host never runs a
//!   guest page: all of the program's code runs by translation
//!   ([`crate::jit`]), its pages readable on the host.
//! - **An access a part allows** that its host page refuses faults, and is
//!   completed in the fault's handler ([`fault`]): the instruction
//!   (a load, store or atomic, [`crate::memop`]) is carried out on the
//!   second view, and the program goes on past it.
//! - **The second view** ([`MIRROR`] above the guest's addresses) maps the
//!   same memory, readable and writable, wherever fwe reaches into the
//!   guest's memory. The kernel's copies of guest memory, and the host's
//!   system calls given guest buffers, go through it
//!   ([`fwe_kernel::uaccess`]'s translation, as for the VM backend), each
//!   checked against the guest's protections first ([`valid`]), so a
//!   buffer in a host page of mixed protections is read and written as
//!   Linux reads and writes it. A host page's is made as it is first
//!   reached so (by that check, by fwe's own writes of the guest's memory,
//!   by an access fwe completes), and goes with the page: a mapping made
//!   and let go untouched by fwe costs the host none. It is fwe's alone: a
//!   fork child makes its own ([`forked`]).
//! - **Placement**: mappings the guest leaves to fwe go from the top of the
//!   address space down, each against the one before, as Linux places
//!   them, so neighbours share host pages and a host page has parts of
//!   different protections only where the program gave them.

use crate::memop;
use fwe_abi::{err, errno, mman};
use fwe_kernel::mm::Brk;
use fwe_kernel::vmas::{Mapping, Vmas};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// The guest's page.
pub const PART: u64 = 4096;
/// The host's page.
const HOST: u64 = 16 << 10;
/// The guest's address space: 39-bit addresses.
pub const GUEST_TOP: u64 = 1 << 39;
/// Where the second view of guest address `a` is: `a + MIRROR`.
pub const MIRROR: u64 = 1 << 42;
/// The top of the main thread's stack: near the top of the address space,
/// as Linux has it.
pub const STACK_TOP: u64 = GUEST_TOP - (16 << 20);
/// Where a position-independent program is loaded: two thirds of the way
/// up, as Linux's `ELF_ET_DYN_BASE`.
pub const PIE_BASE: u64 = (GUEST_TOP / 3 * 2) & !(HOST - 1);
/// The gap Linux leaves between the stack's lowest reach and the
/// mappings placed below it.
const STACK_GAP: u64 = 128 << 20;

/// Whether this process's program has 4 KiB pages.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Whether this process's program has 4 KiB pages ([`start`]).
pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// Whether a program of `elf` needs 4 KiB pages: a loadable segment
/// aligned to less than the host's page.
pub fn needed(elf: &fwe_elf::Elf<'_>) -> bool {
    elf.loads().any(|ph| ph.align < HOST)
}

/// A private file mapping's file, for `MADV_DONTNEED` (which brings back
/// the file's contents).
#[derive(Debug, Clone)]
struct Source {
    file: Arc<OwnedFd>,
    offset: u64,
}

impl PartialEq for Source {
    fn eq(&self, o: &Source) -> bool {
        Arc::ptr_eq(&self.file, &o.file) && self.offset == o.offset
    }
}

/// One mapping of the guest's.
#[derive(Debug, Clone)]
struct Area {
    /// Linux's protections.
    prot: u64,
    /// Shared: the host page's memory is the mapping's file's or shared
    /// memory's, at `shared` (its offset); `None` for private memory.
    shared: Option<Arc<OwnedFd>>,
    offset: u64,
    /// A private file mapping's file.
    source: Option<Source>,
}

/// The same descriptor (by fwe's holding of it), or both none.
fn same(a: &Option<Arc<OwnedFd>>, b: &Option<Arc<OwnedFd>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    }
}

impl PartialEq for Area {
    fn eq(&self, o: &Area) -> bool {
        self.prot == o.prot
            && self.offset == o.offset
            && same(&self.shared, &o.shared)
            && self.source == o.source
    }
}

impl Mapping for Area {
    fn at(&self, off: u64) -> Area {
        Area {
            prot: self.prot,
            shared: self.shared.clone(),
            offset: self.offset + off,
            source: self
                .source
                .as_ref()
                .map(|s| Source { file: s.file.clone(), offset: s.offset + off }),
        }
    }

    fn continues(&self, off: u64, next: &Area) -> bool {
        self.prot == next.prot
            && self.offset + off == next.offset
            && same(&self.shared, &next.shared)
            && match (&self.source, &next.source) {
                (Some(a), Some(b)) => Arc::ptr_eq(&a.file, &b.file) && a.offset + off == b.offset,
                (None, None) => true,
                _ => false,
            }
    }
}

/// The guest's memory.
#[derive(Default)]
struct Mem {
    vmas: Vmas<Area>,
    /// Ranges below [`GUEST_TOP`] the host keeps (no guest memory there).
    kept: Vec<(u64, u64)>,
    /// The lowest address the guest's memory can be at.
    floor: u64,
    /// Where mappings the guest leaves to fwe start, going down: below the
    /// main thread's stack and the gap above it ([`set_stack`]).
    mmap_top: u64,
    /// fwe's descriptor of each file its mappings hold, by the file's
    /// identity and whether it is open for writing: one for every mapping
    /// of it (macOS gives a process 10240 at most).
    files: std::collections::HashMap<(u64, u64, bool), std::sync::Weak<OwnedFd>>,
    /// The host pages of read-only and writable parts an exclusive store
    /// was made to and none has succeeded on since: inaccessible on the
    /// host, so that the exclusive loads paired with their stores are
    /// completed by fwe too ([`fault`]).
    exclusive: std::collections::BTreeSet<u64>,
    /// The host pages whose second view is made: those fwe has reached
    /// into since they were made ([`Mem::reach`]). The rest have none (its
    /// place inaccessible, fwe's): a mapping made and let go that fwe
    /// never reads or writes costs the host no second view.
    viewed: Vmas<()>,
    /// Host pages of fwe's own memory the guest has no part of now, oldest
    /// first, [`HELD_BACK`] at most: inaccessible, their memory held, still
    /// taken from the room in its index, and free for the guest's next
    /// mapping, which makes them anew over it ([`Mem::realize_as`]). A
    /// mapping made and let go at once so takes the host one protection
    /// change and one map, not two maps, each of which takes one entry of
    /// its map out and puts another in.
    held_back: Vec<u64>,
    /// Emptied lists of pages and of host pages, kept for the next call's
    /// ([`Mem::spare_pages`]): a call's layouts allocate nothing.
    spare: std::cell::RefCell<Spare>,
}

/// How many host pages [`Mem::held_back`] holds at most: past that, the
/// oldest are the room's again.
const HELD_BACK: usize = 8;

/// Emptied lists [`Mem`] keeps.
#[derive(Default)]
struct Spare {
    pages: Vec<Vec<Page>>,
    at: Vec<Vec<u64>>,
}

/// How many emptied lists of each kind [`Mem`] keeps: as many as a call
/// holds at once.
const SPARE: usize = 4;

static MEM: Mutex<Option<Mem>> = Mutex::new(None);

struct Held(MutexGuard<'static, Option<Mem>>);

impl std::ops::Deref for Held {
    type Target = Mem;
    fn deref(&self) -> &Mem {
        self.0.as_ref().expect("4 KiB pages are on")
    }
}

impl std::ops::DerefMut for Held {
    fn deref_mut(&mut self) -> &mut Mem {
        self.0.as_mut().expect("4 KiB pages are on")
    }
}

fn mem() -> Held {
    Held(MEM.lock().unwrap_or_else(|e| e.into_inner()))
}

fn page_down(a: u64) -> u64 {
    a & !(HOST - 1)
}

fn page_up(a: u64) -> u64 {
    a.next_multiple_of(HOST)
}

fn part_up(a: u64) -> u64 {
    a.next_multiple_of(PART)
}

/// Turn 4 KiB pages on, for the program about to be loaded: the guest's
/// address space shrinks to [`GUEST_TOP`], its second view's place is
/// taken, and the kernel's copies and the host's calls go through it.
pub fn start() -> Result<(), String> {
    fwe_kernel::mm::set_task_size(GUEST_TOP);
    let floor = fwe_kernel::room::floor();
    let kept: Vec<(u64, u64)> =
        fwe_kernel::room::kept(0).into_iter().filter(|&(s, _)| s < GUEST_TOP).collect();
    // The guest's ranges: all from the floor up but what the host keeps.
    let mut ranges = Vec::new();
    let mut at = floor;
    for &(s, e) in &kept {
        if s > at {
            ranges.push((at, s));
        }
        at = at.max(e);
    }
    if at < GUEST_TOP {
        ranges.push((at, GUEST_TOP));
    }
    // The second view's place: inaccessible itself, only mapped over
    // (`mach_vm_remap`), so held as one region of the host's each
    // ([`fwe_kernel::host::Kept::Held`]), not one of each 128 MiB, which a
    // fork copies one by one.
    let mut translations = Vec::new();
    for &(s, e) in &ranges {
        if !fwe_kernel::room::claim_kept(s + MIRROR, e - s, fwe_kernel::host::Kept::Held) {
            return Err(format!(
                "the second view's place {:#x}..{:#x} is taken",
                s + MIRROR,
                e + MIRROR
            ));
        }
        translations.push((s, e - s, s + MIRROR));
    }
    fwe_kernel::uaccess::set_translations(&translations);
    fwe_kernel::uaccess::set_validator(valid);
    fwe_kernel::uaccess::translate_args();
    let mmap_top = STACK_TOP - STACK_GAP;
    *MEM.lock().unwrap_or_else(|e| e.into_inner()) = Some(Mem {
        vmas: Vmas::default(),
        kept,
        floor,
        mmap_top,
        files: Default::default(),
        exclusive: Default::default(),
        viewed: Vmas::default(),
        held_back: Vec::with_capacity(2 * HELD_BACK),
        spare: Default::default(),
    });
    fwe_kernel::uaccess::set_reacher(reached);
    // Taken with the kernel's own across a host fork, all at once: threads
    // take it with those held (a futex word read under its table's lock).
    fwe_kernel::forklock::register(&MEM);
    ACTIVE.store(true, Ordering::Relaxed);
    Ok(())
}

/// Whether the guest can access `[addr, addr + len)` (writing, with
/// `write`): every part of it mapped and allowing it. Every access fwe
/// and the host make of the guest's memory through its second view is
/// checked so first ([`fwe_kernel::uaccess`]), and the second view of
/// the range is made here, where it is not yet ([`Mem::reach`]).
pub fn valid(addr: u64, len: u64, write: bool) -> bool {
    let end = addr.saturating_add(len);
    let mut m = mem();
    m.vmas.covered(addr, end)
        && m.vmas.overlapping(addr, end).all(|p| allows(p.value.prot, write))
        && m.reach(addr, end).is_ok()
}

/// `f` run with the second view of guest range `[addr, addr + len)`
/// there, from a signal handler (`fwe_kernel::uaccess::reached`): `None`
/// while another holds [`MEM`] (or this thread, interrupted). Host pages
/// without one get one for `f` alone, gone again after (as recording them
/// would allocate), [`MEM`] held throughout.
fn reached(addr: u64, len: u64, f: &mut dyn FnMut() -> bool) -> Option<bool> {
    let guard = match MEM.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return None,
    };
    let Some(m) = guard.as_ref() else { return Some(f()) };
    let (lo, hi) = (page_down(addr), page_up(addr.saturating_add(len).min(GUEST_TOP)));
    let unseen =
        |page: u64| m.viewed.get(page).is_none() && !matches!(m.backing(page), Ok(Backing::None));
    let mut page = lo;
    while page < hi {
        if unseen(page) {
            if fwe_kernel::timing::on() {
                REACHED[2].fetch_add(1, Ordering::Relaxed);
            }
            let _ = mirror(page, HOST);
        }
        page += HOST;
    }
    let done = f();
    let mut page = lo;
    while page < hi {
        if unseen(page) {
            unmirror(page, HOST);
        }
        page += HOST;
    }
    Some(done)
}

/// Bytes `[at, at + len)` of guest memory through its second view, made
/// as needed ([`Mem::reach`]), for fwe to write whatever the guest's
/// protections.
fn seen(at: u64, len: u64) -> Result<&'static mut [u8], i32> {
    mem().reach(at, at + len)?;
    Ok(view(at, len))
}

/// Whether the guest can run code at `addr`: its 4 KiB page mapped
/// executable.
pub fn executable(addr: u64) -> bool {
    mem().vmas.overlapping(addr, addr + 1).any(|p| p.value.prot & mman::PROT_EXEC != 0)
}

/// Whether Linux's protections `prot` allow a read (or a write).
fn allows(prot: u64, write: bool) -> bool {
    if write {
        prot & mman::PROT_WRITE != 0
    } else {
        prot & (mman::PROT_READ | mman::PROT_WRITE | mman::PROT_EXEC) != 0
    }
}

/// How a host page's memory is had.
#[derive(Debug, Clone)]
enum Backing {
    /// No part mapped: the room's.
    None,
    /// fwe's own anonymous memory.
    Own,
    /// A shared mapping's file at this offset (of the host page's start).
    Shared(Arc<OwnedFd>, u64),
}

impl PartialEq for Backing {
    fn eq(&self, o: &Backing) -> bool {
        match (self, o) {
            (Backing::None, Backing::None) | (Backing::Own, Backing::Own) => true,
            (Backing::Shared(a, x), Backing::Shared(b, y)) => Arc::ptr_eq(a, b) && x == y,
            _ => false,
        }
    }
}

/// A host page's parts: each one's mapping, by its start, `None` unmapped.
type Parts<'a> = [Option<(u64, &'a Area)>; 4];

/// A host page as its parts make it.
struct Page {
    at: u64,
    /// How its memory is to be had ([`backing_of`]).
    backing: Result<Backing, String>,
    /// Its protection ([`Mem::prot_of`]).
    prot: i32,
}

impl Mem {
    /// Host page `page`'s parts.
    fn parts_of(&self, page: u64) -> Parts<'_> {
        std::array::from_fn(|k| self.vmas.get(page + k as u64 * PART).map(|p| (p.start, p.value)))
    }

    /// Host page `page`'s parts: each one's protections, `None` unmapped.
    fn parts(&self, page: u64) -> [Option<u64>; 4] {
        self.parts_of(page).map(|p| p.map(|(_, a)| a.prot))
    }

    /// How host page `page`'s memory is to be had, as its parts are now:
    /// `Err` with the reason for a layout fwe cannot keep.
    fn backing(&self, page: u64) -> Result<Backing, String> {
        backing_of(page, &self.parts_of(page))
    }

    /// The host pages over `[lo, hi)` (on host pages' boundaries) as their
    /// parts make them, from one walk of the mappings over them.
    fn layout(&self, lo: u64, hi: u64) -> Vec<Page> {
        let mut out = self.spare_pages((hi.saturating_sub(lo) / HOST) as usize);
        out.extend(self.pages(lo, hi));
        out
    }

    /// The host pages over `[lo, hi)` (on host pages' boundaries) as
    /// [`layout`](Mem::layout) finds them, where `[at, end)` is mapped as
    /// `area` (`None`: unmapped) and the mappings hold it so: the host pages
    /// wholly inside it made from `area` alone, only the others walked.
    fn layout_with(&self, lo: u64, hi: u64, at: u64, end: u64, area: Option<&Area>) -> Vec<Page> {
        let (inner_lo, inner_hi) = (page_up(at).max(lo), page_down(end).min(hi));
        if inner_lo >= inner_hi {
            return self.layout(lo, hi);
        }
        let mut out = self.spare_pages((hi.saturating_sub(lo) / HOST) as usize);
        if lo < inner_lo {
            out.extend(self.pages(lo, inner_lo));
        }
        // (A part's mapping by its start: `at` stands for wherever the
        // mapping holding it starts, its offset counted from there.)
        let parts: Parts<'_> = [area.map(|a| (at, a)); 4];
        // Each page's parts alike: one protection for all (parts mapped
        // alike are none an exclusive store sets apart), and one backing
        // but a shared mapping's, whose offset moves along.
        let prot = self.prot_of(inner_lo, &parts);
        let alike = area.is_none_or(|a| a.shared.is_none()).then(|| backing_of(inner_lo, &parts));
        for page in (inner_lo..inner_hi).step_by(HOST as usize) {
            let backing = match &alike {
                Some(b) => b.clone(),
                None => backing_of(page, &parts),
            };
            out.push(Page { at: page, backing, prot });
        }
        if inner_hi < hi {
            out.extend(self.pages(inner_hi, hi));
        }
        debug_assert!(same_layout(&out, &self.layout(lo, hi)), "layout of {at:#x}-{end:#x}");
        out
    }

    /// An empty list of pages with room for `n`, one let go before if
    /// there is one ([`Mem::keep_pages`]).
    fn spare_pages(&self, n: usize) -> Vec<Page> {
        let mut v = self.spare.borrow_mut().pages.pop().unwrap_or_default();
        v.reserve(n);
        v
    }

    /// `v` emptied and kept for [`Mem::spare_pages`].
    fn keep_pages(&self, mut v: Vec<Page>) {
        v.clear();
        let mut spare = self.spare.borrow_mut();
        if spare.pages.len() < SPARE {
            spare.pages.push(v);
        }
    }

    /// An empty list of host pages, one let go before if there is one
    /// ([`Mem::keep_at`]).
    fn spare_at(&self) -> Vec<u64> {
        self.spare.borrow_mut().at.pop().unwrap_or_default()
    }

    /// `v` emptied and kept for [`Mem::spare_at`].
    fn keep_at(&self, mut v: Vec<u64>) {
        v.clear();
        let mut spare = self.spare.borrow_mut();
        if spare.at.len() < SPARE {
            spare.at.push(v);
        }
    }

    /// [`layout`](Mem::layout)'s pages one by one, kept nowhere.
    fn pages(&self, lo: u64, hi: u64) -> impl Iterator<Item = Page> + '_ {
        let mut pieces = self.vmas.overlapping(lo, hi);
        let mut cur = pieces.next();
        let mut page = lo;
        std::iter::from_fn(move || {
            if page >= hi {
                return None;
            }
            let at = page;
            let parts: Parts<'_> = std::array::from_fn(|k| {
                let a = at + k as u64 * PART;
                while cur.as_ref().is_some_and(|p| p.end <= a) {
                    cur = pieces.next();
                }
                cur.as_ref().filter(|p| p.start <= a).map(|p| (p.start, p.value))
            });
            page += HOST;
            Some(Page { at, backing: backing_of(at, &parts), prot: self.prot_of(at, &parts) })
        })
    }
}

/// Whether layouts `a` and `b` say the same of each page (a layout fwe
/// cannot keep alike, whatever the reason).
fn same_layout(a: &[Page], b: &[Page]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(p, q)| {
            p.at == q.at
                && p.prot == q.prot
                && match (&p.backing, &q.backing) {
                    (Ok(x), Ok(y)) => x == y,
                    (Err(_), Err(_)) => true,
                    _ => false,
                }
        })
}

/// How host page `page`'s memory is to be had, its parts `parts`: `Err`
/// with the reason for a layout fwe cannot keep.
fn backing_of(page: u64, parts: &Parts<'_>) -> Result<Backing, String> {
    let mut shared: Option<(Arc<OwnedFd>, u64)> = None;
    let mut private = false;
    for (k, part) in parts.iter().enumerate() {
        let k = k as u64;
        let a = page + k * PART;
        let Some((start, area)) = part else { continue };
        match &area.shared {
            None => private = true,
            Some(f) => {
                // Its offset at the host page's start.
                let off = area.offset + (a - start);
                let base =
                    off.checked_sub(k * PART).ok_or("a shared mapping off the host's page")?;
                if base % HOST != 0 {
                    return Err(format!(
                        "a shared mapping at {a:#x} of offset {off:#x}, not on the host's 16 KiB page"
                    ));
                }
                match &shared {
                    Some((g, b)) if Arc::ptr_eq(g, f) && *b == base => {}
                    Some(_) => {
                        return Err(format!("two shared mappings in the host page at {page:#x}"));
                    }
                    None => shared = Some((f.clone(), base)),
                }
            }
        }
    }
    match (shared, private) {
        (Some(_), true) => {
            Err(format!("a shared and a private mapping in the host page at {page:#x}"))
        }
        (Some((f, b)), false) => Ok(Backing::Shared(f, b)),
        (None, true) => Ok(Backing::Own),
        (None, false) => Ok(Backing::None),
    }
}

impl Mem {
    /// Host page `page`'s protection, from its parts.
    fn page_prot(&self, page: u64) -> i32 {
        self.prot_of(page, &self.parts_of(page))
    }

    /// Host page `page`'s protection, its parts `parts`
    /// ([`fwe_pageprot::page_prot`], whose constants are Linux's and the
    /// host's).
    fn prot_of(&self, page: u64, parts: &Parts<'_>) -> i32 {
        const _: () = assert!(
            fwe_pageprot::PROT_READ == mman::PROT_READ
                && fwe_pageprot::PROT_WRITE == mman::PROT_WRITE
                && fwe_pageprot::PROT_EXEC == mman::PROT_EXEC
                && fwe_pageprot::HOST_READ == libc::PROT_READ as u32
                && fwe_pageprot::HOST_WRITE == libc::PROT_WRITE as u32
        );
        let prots = parts.map(|p| p.map(|(_, a)| a.prot));
        fwe_pageprot::page_prot(&prots, self.exclusive.contains(&page)) as i32
    }
}

/// Whether host page `page` holds a part a protection or a mapping sets
/// apart from the others (so that some of its accesses are completed by
/// fwe).
fn mixed(m: &Mem, page: u64) -> bool {
    fwe_pageprot::mixed(&m.parts(page))
}

mod mach {
    unsafe extern "C" {
        pub static mach_task_self_: u32;
        pub fn mach_vm_remap(
            task: u32,
            target: *mut u64,
            size: u64,
            mask: u64,
            flags: i32,
            src_task: u32,
            src: u64,
            copy: i32,
            cur: *mut i32,
            max: *mut i32,
            inherit: u32,
        ) -> i32;
        pub fn mach_vm_protect(task: u32, addr: u64, size: u64, set_max: i32, prot: i32) -> i32;
    }
    pub const VM_FLAGS_FIXED_OVERWRITE: i32 = 0x4000;
    pub const VM_INHERIT_NONE: u32 = 2;
}

/// The second view of host pages `[at, at + len)`, made again: the same
/// memory, readable and writable, fwe's alone (a fork child has none).
fn mirror(at: u64, len: u64) -> Result<(), i32> {
    let mut target = at + MIRROR;
    let (mut cur, mut max) = (0, 0);
    // SAFETY: [guest] the guest's pages, and their second view's place, which
    // is fwe's (taken from the room as 4 KiB pages were turned on).
    let r = unsafe {
        let task = mach::mach_task_self_;
        let r = mach::mach_vm_remap(
            task,
            &mut target,
            len,
            0,
            mach::VM_FLAGS_FIXED_OVERWRITE,
            task,
            at,
            0,
            &mut cur,
            &mut max,
            mach::VM_INHERIT_NONE,
        );
        if r == 0 {
            // Writable where the memory can be (a shared mapping of a file
            // open only for reading cannot): the guest's own protections
            // say what fwe writes ([`valid`]). (It has the memory's own
            // protection, which can be that already.)
            let prot = (libc::PROT_READ | libc::PROT_WRITE) & max;
            if cur == prot { 0 } else { mach::mach_vm_protect(task, target, len, 0, prot) }
        } else {
            r
        }
    };
    if r != 0 {
        return Err(errno::ENOMEM);
    }
    Ok(())
}

/// The second view of host pages `[at, at + len)` goes: its place stays
/// fwe's, inaccessible.
fn unmirror(at: u64, len: u64) {
    // SAFETY: [ffi] the second view's place, fwe's.
    unsafe {
        libc::mmap(
            (at + MIRROR) as *mut libc::c_void,
            len as usize,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
            -1,
            0,
        )
    };
}

/// Runs of consecutive host pages in `pages` (sorted), as `(start, len)`.
fn runs(pages: &[u64]) -> impl Iterator<Item = (u64, u64)> + '_ {
    let mut i = 0;
    std::iter::from_fn(move || {
        let &start = pages.get(i)?;
        let mut n = 1;
        while pages.get(i + n) == Some(&(start + n as u64 * HOST)) {
            n += 1;
        }
        i += n;
        Some((start, n as u64 * HOST))
    })
}

impl Mem {
    /// The second view made of the host pages over `[start, end)` that
    /// the guest has memory in and have none yet ([`Mem::viewed`]).
    fn reach(&mut self, start: u64, end: u64) -> Result<(), i32> {
        let (lo, hi) = (page_down(start), page_up(end.min(GUEST_TOP)));
        if lo >= hi || self.viewed.covered(lo, hi) {
            return Ok(());
        }
        let mut pages = Vec::new();
        let mut page = lo;
        while page < hi {
            if self.viewed.get(page).is_none() && !matches!(self.backing(page), Ok(Backing::None)) {
                pages.push(page);
            }
            page += HOST;
        }
        if fwe_kernel::timing::on() && !pages.is_empty() {
            note_reach(pages.len());
        }
        self.view_pages(&pages)?;
        for (at, len) in runs(&pages) {
            self.viewed.insert(at, at + len, ());
        }
        Ok(())
    }

    /// The second view of host pages `pages` (sorted, each with guest
    /// memory) made: fwe's own memory's in runs, each shared page's alone
    /// (its memory's protections are its own: a file open only for reading
    /// gives one readable only, which a run would give the rest of it).
    fn view_pages(&self, pages: &[u64]) -> Result<(), i32> {
        let mut i = 0;
        while i < pages.len() {
            let own = matches!(self.backing(pages[i]), Ok(Backing::Own));
            let mut n = 1;
            while own
                && i + n < pages.len()
                && pages[i + n] == pages[i] + n as u64 * HOST
                && matches!(self.backing(pages[i + n]), Ok(Backing::Own))
            {
                n += 1;
            }
            mirror(pages[i], n as u64 * HOST)?;
            i += n;
        }
        Ok(())
    }

    /// The second view of host pages `[at, at + len)`, what of it is made,
    /// gone: the memory it showed is let go or replaced.
    fn unview(&mut self, at: u64, len: u64) {
        for p in self.viewed.remove(at, at + len) {
            unmirror(p.start.max(at), p.end.min(at + len) - p.start.max(at));
        }
    }
}

/// Why host pages were not brought to what their parts are
/// ([`Mem::realize`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unrealized {
    /// A new host page is not the room's: nothing changed on the host.
    Taken,
    /// A host call failed with this error, part of the work done.
    Host(i32),
}

impl From<i32> for Unrealized {
    fn from(e: i32) -> Unrealized {
        Unrealized::Host(e)
    }
}

impl Mem {
    /// Whether `[start, end)` is the guest's to have: within its address
    /// space and in no range the host keeps.
    fn guests(&self, start: u64, end: u64) -> bool {
        start >= self.floor
            && end <= GUEST_TOP
            && !self.kept.iter().any(|&(s, e)| start < e && end > s)
    }

    /// Bring host pages over `[start, end)` to what their parts are now:
    /// `before` how each was had before (their [`layout`](Mem::layout)
    /// then). New ones are taken from the room (or from those held back)
    /// and made; shared ones mapped; ones with no part left held back
    /// ([`Mem::hold_back`]) or given back.
    ///
    /// The room is asked first, by this process's index of it alone
    /// ([`fwe_kernel::room::claim_free`]: the guest's memory is all of
    /// this record's making, and no other process shares the address
    /// space): if a new host page is not the room's (fwe's own memory, a
    /// range the guest named), nothing changes on the host and the error
    /// is [`Unrealized::Taken`].
    fn realize(&mut self, start: u64, end: u64, before: &[Page]) -> Result<(), Unrealized> {
        let now = self.layout(page_down(start), page_up(end));
        self.realize_as(start, before, now)
    }

    /// [`realize`](Mem::realize) from `start`, `now` the pages' layout now.
    fn realize_as(
        &mut self,
        start: u64,
        before: &[Page],
        now: Vec<Page>,
    ) -> Result<(), Unrealized> {
        let lo = page_down(start);
        debug_assert_eq!(before.len(), now.len());
        let mut fresh = self.spare_at();
        // Host pages with no part left: fwe's own memory's, held back
        // ([`Mem::hold_back`]); shared memory's, let go.
        let mut idle = self.spare_at();
        let mut gone = self.spare_at();
        // New host pages of shared mappings, and those whose shared memory
        // another's replaces or private memory takes the place of.
        let mut made = self.spare_at();
        let mut replaced = self.spare_at();
        for (p, q) in now.iter().zip(before) {
            debug_assert_eq!(p.at, q.at);
            // (A layout fwe could not keep had none of the host's memory.)
            let was = q.backing.as_ref().ok();
            let is = p.backing.as_ref().map_err(|_| Unrealized::Host(errno::EINVAL))?;
            match (was, is) {
                (Some(Backing::Own), Backing::None) => idle.push(p.at),
                (_, Backing::None) => {
                    if !matches!(was, Some(Backing::None) | None) {
                        gone.push(p.at);
                    }
                }
                (Some(Backing::None) | None, Backing::Own) => fresh.push(p.at),
                (Some(Backing::None) | None, Backing::Shared(..)) => made.push(p.at),
                (_, Backing::Shared(..)) if was != Some(is) => replaced.push(p.at),
                (Some(Backing::Shared(..)), Backing::Own) => replaced.push(p.at),
                _ => {}
            }
        }
        let page = |at: u64| &now[((at - lo) / HOST) as usize];
        // The room's pages first, all or none.
        let merged: Vec<u64>;
        let new: &[u64] = if made.is_empty() {
            &fresh
        } else {
            let mut v = fresh.clone();
            v.extend_from_slice(&made);
            v.sort_unstable();
            merged = v;
            &merged
        };
        // (Those held back are fwe's already.)
        let mut claimed = self.spare_at();
        claimed.extend(new.iter().copied().filter(|p| !self.held_back.contains(p)));
        for (k, (at, len)) in runs(&claimed).enumerate() {
            if !fwe_kernel::room::claim_free(at, len) {
                for (s, l) in runs(&claimed).take(k) {
                    fwe_kernel::room::unclaim(s, l);
                }
                return Err(Unrealized::Taken);
            }
        }
        if claimed.len() < new.len() {
            self.held_back.retain(|p| new.binary_search(p).is_err());
        }
        self.keep_at(claimed);
        lap(HOST_CLAIM);
        for at in made.iter().chain(&replaced).copied() {
            match &page(at).backing {
                Ok(Backing::Shared(f, off)) => map_shared(at, f, *off)?,
                // Shared memory replaced, parts of it private now: fwe's own
                // memory, its parts' contents set by the caller.
                _ => map_own(at, HOST, libc::PROT_NONE)?,
            }
        }
        // A second view of memory replaced shows the new (one of a page
        // made has none until fwe reaches into it).
        let shown: Vec<u64> =
            replaced.iter().copied().filter(|&p| self.viewed.get(p).is_some()).collect();
        self.view_pages(&shown)?;
        // Fresh pages are made with their protections.
        let mut i = 0;
        while i < fresh.len() {
            let prot = page(fresh[i]).prot;
            let mut n = 1;
            while i + n < fresh.len()
                && fresh[i + n] == fresh[i] + n as u64 * HOST
                && page(fresh[i + n]).prot == prot
            {
                n += 1;
            }
            map_own(fresh[i], n as u64 * HOST, prot)?;
            i += n;
        }
        lap(HOST_MADE);
        for (at, len) in runs(&gone) {
            self.unview(at, len);
            // SAFETY: [guest] the guest's pages, none of whose parts it has
            // now.
            unsafe { fwe_kernel::room::unmap(at, len) };
        }
        self.hold_back(&idle);
        lap(HOST_GONE);
        protect_but(&now, &fresh);
        lap(HOST_PROTECT);
        self.keep_pages(now);
        for v in [fresh, idle, gone, made, replaced] {
            self.keep_at(v);
        }
        Ok(())
    }

    /// Host pages `pages` (sorted) of fwe's own memory, which the guest
    /// has no part of now, made inaccessible and held back
    /// ([`Mem::held_back`]), or, more than [`HELD_BACK`] of them, the
    /// room's again; past [`HELD_BACK`] held, the oldest the room's again.
    fn hold_back(&mut self, pages: &[u64]) {
        if pages.is_empty() {
            return;
        }
        let few = pages.len() <= HELD_BACK;
        for (at, len) in runs(pages) {
            self.unview(at, len);
            let r = if few {
                // SAFETY: [guest] the guest's pages, none of whose parts it
                // has now: made inaccessible.
                unsafe { mach::mach_vm_protect(mach::mach_task_self_, at, len, 0, libc::PROT_NONE) }
            } else {
                -1
            };
            if r == 0 {
                self.held_back.extend((at..at + len).step_by(HOST as usize));
            } else {
                // (Pages the host did not make inaccessible are the room's
                // again at once, inaccessible so.)
                // SAFETY: [guest] the guest's pages, none of whose parts it
                // has now.
                unsafe { fwe_kernel::room::unmap(at, len) };
            }
        }
        if self.held_back.len() > HELD_BACK {
            let extra = self.held_back.len() - HELD_BACK;
            let mut old: Vec<u64> = self.held_back.drain(..extra).collect();
            old.sort_unstable();
            for (at, len) in runs(&old) {
                // SAFETY: [guest] pages held back, none of whose parts the
                // guest has.
                unsafe { fwe_kernel::room::unmap(at, len) };
            }
        }
    }

    /// Whether host pages `[at, at + len)` are free for the guest's
    /// memory: the room's, as this process's index has it
    /// ([`fwe_kernel::room::free`]), or held back ([`Mem::held_back`]).
    fn host_free(&self, at: u64, len: u64) -> bool {
        let end = at + len;
        let mut inside = [0u64; 2 * HELD_BACK];
        let mut n = 0;
        for &p in &self.held_back {
            if (at..end).contains(&p) {
                inside[n] = p;
                n += 1;
            }
        }
        let inside = &mut inside[..n];
        inside.sort_unstable();
        let mut from = at;
        for &p in inside.iter() {
            if p > from && !fwe_kernel::room::free(from, p - from) {
                return false;
            }
            from = p + HOST;
        }
        from >= end || fwe_kernel::room::free(from, end - from)
    }

    /// Give host pages `[lo, hi)` the protections their parts make.
    fn protect(&self, lo: u64, hi: u64) {
        let pages = self.layout(lo, hi);
        protect_but(&pages, &[]);
        self.keep_pages(pages);
    }

    /// The host pages over `[start, end)` as they are had now: where one
    /// mapping holds all of it, or none any of it, as
    /// [`layout_with`](Mem::layout_with) makes them (only the host pages
    /// at its ends walked).
    fn backings(&self, start: u64, end: u64) -> Vec<Page> {
        let (lo, hi) = (page_down(start), page_up(end));
        match self.vmas.get(start) {
            Some(p) if p.end >= end => {
                let area = p.value.at(start - p.start);
                self.layout_with(lo, hi, start, end, Some(&area))
            }
            None if !self.vmas.any(start, end) => self.layout_with(lo, hi, start, end, None),
            _ => self.layout(lo, hi),
        }
    }
}

/// Give host pages `pages` the protections their parts make, but for
/// those `made` (sorted), made with theirs.
fn protect_but(pages: &[Page], made: &[u64]) {
    for p in pages {
        if !matches!(p.backing, Ok(Backing::None)) && made.binary_search(&p.at).is_err() {
            // SAFETY: [guest] a guest page of fwe's making.
            unsafe { libc::mprotect(p.at as *mut libc::c_void, HOST as usize, p.prot) };
        }
    }
}

/// Fresh anonymous memory at host pages `[at, at + len)`, in place of
/// what is there, with host protection `prot`: through the host's
/// `mach_vm_map` trap (its greatest maximum, the default inheritance), in
/// which its kernel spends about half the time its `mmap` takes to make
/// the same.
fn map_own(at: u64, len: u64, prot: i32) -> Result<(), i32> {
    use crate::mach::{KERN_SUCCESS, VM_FLAGS_FIXED, VM_FLAGS_OVERWRITE, VM_INHERIT_COPY};
    let mut addr = at;
    // SAFETY: [guest] guest pages fwe took for them, made anew: anonymous
    // memory of this task's at exactly `[at, at + len)`.
    let kr = unsafe {
        crate::mach::mach_vm_map(
            crate::mach::task(),
            &mut addr,
            len,
            0,
            VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
            0,
            0,
            0,
            prot,
            crate::mach::VM_PROT_ALL,
            VM_INHERIT_COPY,
        )
    };
    if kr == KERN_SUCCESS && addr == at { Ok(()) } else { Err(errno::ENOMEM) }
}

/// Host page `page` mapped shared from `file` at `offset`.
fn map_shared(page: u64, file: &OwnedFd, offset: u64) -> Result<(), i32> {
    // SAFETY: [guest] a guest page fwe took for it.
    let p = unsafe {
        libc::mmap(
            page as *mut libc::c_void,
            HOST as usize,
            libc::PROT_NONE,
            libc::MAP_SHARED | libc::MAP_FIXED,
            file.as_raw_fd(),
            offset as libc::off_t,
        )
    };
    if p == libc::MAP_FAILED {
        Err(fwe_kernel::host::errno_to_linux(fwe_kernel::host::last_errno()))
    } else {
        Ok(())
    }
}

/// Bytes `[at, at + len)` of guest memory as fwe writes them: its second
/// view.
fn view(at: u64, len: u64) -> &'static mut [u8] {
    // SAFETY: [guest] the second view of guest memory fwe made, readable and
    // writable while the guest has the memory (the caller holds `MEM`).
    unsafe { std::slice::from_raw_parts_mut((at + MIRROR) as *mut u8, len as usize) }
}

/// `len` bytes of `file` from `offset` into guest memory at `at` (through
/// its second view); past the file's end, zeros. A host shared memory
/// object, which the host does not `pread`, is mapped to be copied.
fn fill(at: u64, len: u64, file: &OwnedFd, offset: u64) -> Result<(), i32> {
    let out = view(at, len);
    let mut done = 0usize;
    while done < out.len() {
        // SAFETY: [ffi] into the second view's bytes just taken.
        let n = unsafe {
            libc::pread(
                file.as_raw_fd(),
                out[done..].as_mut_ptr().cast(),
                out.len() - done,
                (offset + done as u64) as libc::off_t,
            )
        };
        if n < 0 {
            if fwe_kernel::host::last_errno().is(libc::EINTR) {
                continue;
            }
            return fill_by_mapping(out, file, offset);
        }
        if n == 0 {
            out[done..].fill(0);
            break;
        }
        done += n as usize;
    }
    Ok(())
}

/// [`fill`] by mapping the object.
fn fill_by_mapping(out: &mut [u8], file: &OwnedFd, offset: u64) -> Result<(), i32> {
    let base = page_down(offset);
    let skip = (offset - base) as usize;
    let len = (skip + out.len()).next_multiple_of(HOST as usize);
    // SAFETY: [shared] a fresh read-only mapping of the object, anywhere.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            base as libc::off_t,
        )
    };
    if p == libc::MAP_FAILED {
        return Err(errno::EINVAL);
    }
    let mut size = 0u64;
    let mut st: libc::stat = fwe_kernel::host::sys::zeroed();
    if fwe_kernel::host::sys::fstat(file.as_raw_fd(), &mut st) == 0 {
        size = st.st_size as u64;
    }
    let have = (size.saturating_sub(offset) as usize).min(out.len());
    // SAFETY: [ptr] the mapping just made, `have` bytes from `skip` within it.
    unsafe { std::ptr::copy_nonoverlapping((p as *const u8).add(skip), out.as_mut_ptr(), have) };
    out[have..].fill(0);
    // SAFETY: [ffi] the mapping just made, fwe's own.
    #[expect(clippy::disallowed_methods, reason = "fwe's own mapping of the object")]
    unsafe {
        libc::munmap(p, len)
    };
    Ok(())
}

/// fwe's own descriptor of guest descriptor `fd` (out of its range).
fn held_fd(fd: i32) -> Result<Arc<OwnedFd>, i32> {
    let d = fwe_kernel::fdtable::dup_reserved(fd)?;
    // SAFETY: [ffi] the descriptor just made, owned here.
    Ok(Arc::new(unsafe { OwnedFd::from_raw_fd(d) }))
}

/// Whether descriptor `fd` is open for writing.
fn writable_fd(fd: i32) -> bool {
    let flags = fwe_kernel::host::sys::fcntl(fd, libc::F_GETFL, 0);
    flags & libc::O_ACCMODE != libc::O_RDONLY
}

/// The size of the file `fd` holds.
fn file_size(fd: &OwnedFd) -> Option<u64> {
    let mut st: libc::stat = fwe_kernel::host::sys::zeroed();
    (fwe_kernel::host::sys::fstat(fd.as_raw_fd(), &mut st) == 0).then_some(st.st_size as u64)
}

impl Mem {
    /// fwe's descriptor of the file guest descriptor `fd` holds: the one
    /// it holds already for another mapping of the file, opened the same
    /// way, or a new one.
    fn held(&mut self, fd: i32) -> Result<Arc<OwnedFd>, i32> {
        let mut st: libc::stat = fwe_kernel::host::sys::zeroed();
        let id = (fwe_kernel::host::sys::fstat(fd, &mut st) == 0 && st.st_ino != 0)
            .then(|| (st.st_dev as u64, st.st_ino, writable_fd(fd)));
        if let Some(id) = id
            && let Some(f) = self.files.get(&id).and_then(std::sync::Weak::upgrade)
        {
            return Ok(f);
        }
        let f = held_fd(fd)?;
        if let Some(id) = id {
            self.files.retain(|_, w| w.strong_count() > 0);
            self.files.insert(id, Arc::downgrade(&f));
        }
        Ok(f)
    }
}

impl Mem {
    /// A place for `len` bytes the guest left to fwe (`hint` if it is
    /// free), on an `align` boundary: from `mmap_top` (below the stack)
    /// down, the first gap that fits. A shared mapping (`skew` its
    /// offset within the host's page) goes where its offset falls on the
    /// host's page as the host maps it, its host pages its own; private
    /// memory goes against its neighbours, in no shared mapping's host
    /// page.
    fn place(&self, hint: u64, len: u64, skew: Option<u64>, align: u64) -> Option<u64> {
        let shared = skew.is_some();
        let (span, align, skew) = match skew {
            Some(k) => (page_up(k + len), align.max(HOST), k),
            None => (len, align.max(PART), 0),
        };
        let fits = |base: u64| {
            if shared { self.free_pages(base, base + span) } else { self.free(base, base + span) }
        };
        if hint != 0 {
            let h = (hint & !(PART - 1)).wrapping_sub(skew);
            if h.is_multiple_of(align)
                && h.checked_add(span).is_some_and(|e| e <= GUEST_TOP)
                && fits(h)
            {
                return Some(h + skew);
            }
        }
        let mut top = self.mmap_top;
        loop {
            let at = self.vmas.find_free_down(span, self.floor, top, align)?;
            let end = at + span;
            match self.kept.iter().filter(|&&(s, e)| at < e && end > s).map(|&(s, _)| s).min() {
                // A range the host keeps: below it.
                Some(s) => top = s,
                None if fits(at) => return Some(at + skew),
                None => top = at,
            }
        }
    }

    /// Whether `[start, end)` holds nothing of the guest's and is the
    /// guest's to have: every host page it touches that has no part of the
    /// guest's is still the room's or held back ([`Mem::host_free`]), and
    /// none holds a shared mapping (which has its host pages to itself).
    fn free(&self, start: u64, end: u64) -> bool {
        let (lo, hi) = (page_down(start), page_up(end));
        if !self.guests(lo, hi) || self.vmas.any(start, end) {
            return false;
        }
        // The host pages it touches, by how they are had: those wholly
        // inside it have no part of the guest's (none is mapped in it),
        // only those it shares at its ends are looked at.
        let shares = |page: u64| page < start || page + HOST > end;
        let head = shares(lo).then_some(lo);
        let tail = (hi - HOST != lo && shares(hi - HOST)).then_some(hi - HOST);
        let inner_lo = if head.is_some() { lo + HOST } else { lo };
        let inner_hi = if tail.is_some() { hi - HOST } else { hi };
        let spans = head
            .map(|p| (p, HOST, self.backing(p)))
            .into_iter()
            .chain(
                (inner_lo < inner_hi).then(|| (inner_lo, inner_hi - inner_lo, Ok(Backing::None))),
            )
            .chain(tail.map(|p| (p, HOST, self.backing(p))));
        // Those with no part of the guest's, by runs.
        let mut run: Option<(u64, u64)> = None;
        for (at, len, backing) in spans {
            match backing {
                Ok(Backing::None) => match &mut run {
                    Some((s, l)) if *s + *l == at => *l += len,
                    _ => {
                        if run.is_some_and(|(s, l)| !self.host_free(s, l)) {
                            return false;
                        }
                        run = Some((at, len));
                    }
                },
                Ok(Backing::Own) => {}
                Ok(Backing::Shared(..)) | Err(_) => return false,
            }
        }
        run.is_none_or(|(s, l)| self.host_free(s, l))
    }

    /// Whether host pages `[lo, hi)` are free whole ([`free`](Mem::free)).
    fn free_pages(&self, lo: u64, hi: u64) -> bool {
        self.free(page_down(lo), page_up(hi))
    }
}

/// What the translator is told of a change to the guest's memory, once
/// [`MEM`] is let go (the translator reads the guest's memory through
/// [`valid`], which takes it).
#[derive(Debug, Clone, Copy)]
enum Told {
    /// Code the guest can run: runs by translation.
    Code(u64, u64),
    /// Unmapped, mapped anew or given other protections.
    Changed(u64, u64),
    /// Replaced by fresh pages, mapped as it was.
    Discarded(u64, u64),
}

thread_local! {
    static TOLD: std::cell::RefCell<Vec<Told>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// For `FWE_TIMING`: the steps of `mmap` and `munmap` ([`lap`]), and the
/// nanoseconds spent in each and how many times each ran ([`counts`]).
const STEPS: [&str; 16] = [
    "lock",
    "mmap: checks and place",
    "mmap: what was there",
    "mmap: record",
    "mmap: layout",
    "mmap: host calls, the rest",
    "mmap: contents",
    "munmap: what was there",
    "munmap: record",
    "munmap: layout",
    "munmap: host calls, the rest",
    "translator told",
    "host calls: pages sorted, room claimed",
    "host calls: pages made",
    "host calls: pages let go",
    "host calls: protections",
];
const LOCK: usize = 0;
const MMAP_PLACE: usize = 1;
const MMAP_BEFORE: usize = 2;
const MMAP_RECORD: usize = 3;
const MMAP_LAYOUT: usize = 4;
const MMAP_HOST: usize = 5;
const MMAP_CONTENTS: usize = 6;
const MUNMAP_BEFORE: usize = 7;
const MUNMAP_RECORD: usize = 8;
const MUNMAP_LAYOUT: usize = 9;
const MUNMAP_HOST: usize = 10;
const TELL: usize = 11;
const HOST_CLAIM: usize = 12;
const HOST_MADE: usize = 13;
const HOST_GONE: usize = 14;
const HOST_PROTECT: usize = 15;
static STEP_NS: [AtomicU64; STEPS.len()] = [const { AtomicU64::new(0) }; STEPS.len()];
static STEP_RUNS: [AtomicU64; STEPS.len()] = [const { AtomicU64::new(0) }; STEPS.len()];

thread_local! {
    /// When the current step of a call [`call`] times began.
    static LAP: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
}

/// The time since the last step of the call being timed, counted for
/// step `k` (nothing for a call not timed).
fn lap(k: usize) {
    if !fwe_kernel::timing::on() {
        return;
    }
    LAP.with(|l| {
        if let Some(t) = l.get() {
            let now = std::time::Instant::now();
            STEP_NS[k].fetch_add((now - t).as_nanos() as u64, Ordering::Relaxed);
            STEP_RUNS[k].fetch_add(1, Ordering::Relaxed);
            l.set(Some(now));
        }
    });
}

/// For `FWE_TIMING`: the faults [`fault`] completed, by the guest's
/// 4 KiB page and the program counter, each with how many there were, the
/// instruction and its host page's parts' protections.
static FAULT_SPOTS: Mutex<std::collections::BTreeMap<(u64, u64), FaultSpot>> =
    Mutex::new(std::collections::BTreeMap::new());

/// A place's faults in [`FAULT_SPOTS`]: how many, the instruction, and
/// its host page's parts' protections.
type FaultSpot = (u64, u32, [Option<u64>; 4]);

/// A fault at `addr` by `insn` at `pc` noted in [`FAULT_SPOTS`].
#[cold]
fn note_fault(m: &Mem, addr: u64, insn: u32, pc: u64) {
    let parts = m.parts(page_down(addr));
    let mut spots = FAULT_SPOTS.lock().unwrap_or_else(|e| e.into_inner());
    let e = spots.entry((addr & !(PART - 1), pc)).or_insert((0, insn, parts));
    e.0 += 1;
}

/// For `FWE_TIMING`: how many times [`Mem::reach`] made second views,
/// of how many host pages, and how many host pages' second view a signal
/// handler's access had for a moment ([`reached`]).
static REACHED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// [`Mem::reach`] making the second view of `pages` host pages, counted.
#[cold]
fn note_reach(pages: usize) {
    REACHED[0].fetch_add(1, Ordering::Relaxed);
    REACHED[1].fetch_add(pages as u64, Ordering::Relaxed);
}

/// In a fork child, for `FWE_TIMING`: the counts its parent's, so that it
/// reports its own (the parent's map forgotten, as freeing it would write
/// `malloc`'s lists).
#[cold]
#[inline(never)]
fn forget_parents_counts() {
    for c in STEP_NS.iter().chain(&STEP_RUNS).chain(&REACHED) {
        c.store(0, Ordering::Relaxed);
    }
    // (Held by no thread of the parent's at the fork, as a fault notes
    // under [`MEM`], which the fork held; tried, all the same.)
    if let Ok(mut spots) = FAULT_SPOTS.try_lock() {
        std::mem::forget(std::mem::take(&mut *spots));
    }
}

/// The places [`FAULT_SPOTS`] holds most faults of.
fn fault_spots() -> String {
    let spots = FAULT_SPOTS.lock().unwrap_or_else(|e| e.into_inner());
    let mut top: Vec<((u64, u64), FaultSpot)> = spots.iter().map(|(&k, &v)| (k, v)).collect();
    top.sort_by_key(|&(_, (n, _, _))| std::cmp::Reverse(n));
    let said: Vec<String> = top
        .into_iter()
        .take(8)
        .map(|((at, pc), (n, insn, parts))| {
            let parts: Vec<String> =
                parts.iter().map(|p| p.map_or("-".into(), |v| v.to_string())).collect();
            format!(
                "{at:#x} from {pc:#x} ({insn:#010x}, its host page's parts {}) x{n}",
                parts.join("/")
            )
        })
        .collect();
    said.join(", ")
}

/// For `FWE_TIMING`: the time `mmap` and `munmap` took by step, each
/// step's mean, if any ran; where the faults fwe completed were; and how
/// often second views were made ([`Mem::reach`]).
pub fn counts() -> Option<String> {
    let steps: Vec<String> = STEPS
        .iter()
        .zip(STEP_NS.iter().zip(&STEP_RUNS))
        .filter_map(|(name, (ns, runs))| {
            let (ns, runs) = (ns.load(Ordering::Relaxed), runs.load(Ordering::Relaxed));
            (runs > 0).then(|| format!("{name} {} ns x{runs}", ns / runs))
        })
        .collect();
    let faults = fault_spots();
    let [reaches, pages, moments] = REACHED.each_ref().map(|c| c.load(Ordering::Relaxed));
    (!steps.is_empty() || !faults.is_empty() || reaches > 0 || moments > 0).then(|| {
        format!(
            "4 KiB pages' memory calls by step, each's mean: {}; faults completed, the most: {}; \
             second views made {reaches} times, of {pages} host pages, and {moments} for a \
             signal handler's access",
            steps.join("; "),
            if faults.is_empty() { "none" } else { &faults }
        )
    })
}

/// `t` for the translator, once [`MEM`] is let go ([`tell`]).
fn told(t: Told) {
    TOLD.with(|v| v.borrow_mut().push(t));
}

/// What [`told`] kept, told the translator ([`MEM`] not held).
fn tell() {
    if TOLD.with(|v| v.borrow().is_empty()) {
        return;
    }
    let mut told = TOLD.with(|v| std::mem::take(&mut *v.borrow_mut()));
    for t in told.drain(..) {
        match t {
            Told::Code(a, l) => crate::jit::code(a, l),
            Told::Changed(a, l) => {
                let _ = crate::jit::changed(a, l);
            }
            Told::Discarded(a, l) => crate::jit::discarded(a, l),
        }
    }
    // Its room kept for the next call's (unless the translator was told
    // more meanwhile, which the next takes).
    TOLD.with(|v| {
        let mut v = v.borrow_mut();
        if v.is_empty() {
            *v = told;
        }
    });
}

/// Code the guest can run over `[start, end)`: runs by translation.
fn code_mapped(start: u64, end: u64, prot: u64) {
    if prot & mman::PROT_EXEC != 0 {
        told(Told::Code(start, end - start));
    }
}

impl Mem {
    /// `mmap` (`fd` and `offset` the host's descriptor and offset for a
    /// file's or shared memory's).
    fn mmap(&mut self, addr: u64, len: u64, prot: u64, flags: u64, fd: i32, offset: u64) -> i64 {
        if len == 0 || offset & (PART - 1) != 0 {
            return err(errno::EINVAL);
        }
        let Some(len) = len.checked_add(PART - 1).map(|l| l & !(PART - 1)) else {
            return err(errno::ENOMEM);
        };
        let shared = match flags & mman::MAP_TYPE {
            mman::MAP_SHARED | mman::MAP_SHARED_VALIDATE => true,
            mman::MAP_PRIVATE => false,
            _ => return err(errno::EINVAL),
        };
        let anonymous = flags & mman::MAP_ANONYMOUS != 0;
        // A file open only for reading is no file to write through.
        if shared && !anonymous && prot & mman::PROT_WRITE != 0 && !writable_fd(fd) {
            return err(errno::EACCES);
        }
        let fixed = flags & mman::MAP_FIXED != 0;
        let noreplace = flags & mman::MAP_FIXED_NOREPLACE != 0 && !fixed;
        if (fixed || noreplace) && addr & (PART - 1) != 0 {
            return err(errno::EINVAL);
        }
        // Shared memory: the guest's file, or fresh shared memory for an
        // anonymous one (a fork child maps the same).
        let (shared_file, shared_offset) = if !shared {
            (None, 0)
        } else if anonymous {
            match anonymous_shared(len) {
                Ok(f) => (Some(Arc::new(f)), 0),
                Err(e) => return err(e),
            }
        } else {
            match self.held(fd) {
                Ok(f) => (Some(f), offset),
                Err(e) => return err(e),
            }
        };
        let source = if !shared && !anonymous {
            match self.held(fd) {
                Ok(f) => Some(Source { file: f, offset }),
                Err(e) => return err(e),
            }
        } else {
            None
        };
        let area = Area { prot, shared: shared_file, offset: shared_offset, source };
        let at = if fixed || noreplace {
            if !self.guests(page_down(addr), page_up(addr + len)) {
                return err(if noreplace { errno::EEXIST } else { errno::ENOMEM });
            }
            if noreplace && self.vmas.any(addr, addr + len) {
                return err(errno::EEXIST);
            }
            addr
        } else {
            // (Shared anonymous memory placed by the offset it was given:
            // the reservation for a file's pieces, which go where their
            // offsets fall.)
            let by = if anonymous { offset } else { area.offset };
            match self.place(addr, len, area.shared.is_some().then_some(by % HOST), PART) {
                Some(a) => a,
                None => return err(errno::ENOMEM),
            }
        };
        lap(MMAP_PLACE);
        self.map_area(at, len, area)
    }

    /// `area` mapped over `[at, at + len)`, in place of what was there:
    /// its host pages made, and private memory's contents (zeros, or its
    /// file's) written. `EINVAL` for a layout fwe cannot keep, with its
    /// reason in the trace.
    fn map_area(&mut self, at: u64, len: u64, area: Area) -> i64 {
        let end = at + len;
        let before = self.backings(at, end);
        lap(MMAP_BEFORE);
        let removed = self.vmas.remove(at, end);
        self.vmas.insert(at, end, area.clone());
        lap(MMAP_RECORD);
        // The layout first: undone if fwe cannot keep it.
        let now = self.layout_with(page_down(at), page_up(end), at, end, Some(&area));
        if let Some(why) = now.iter().find_map(|p| p.backing.as_ref().err()).cloned() {
            self.vmas.remove(at, end);
            for p in removed {
                self.vmas.insert(p.start, p.end, p.value);
            }
            note(&format!("mmap at {at:#x}+{len:#x}: {why}"));
            return err(errno::EINVAL);
        }
        // (Translations are of code in a 4 KiB page mapped executable,
        // each in its page: none where nothing was.)
        if removed.iter().any(|p| p.value.prot & mman::PROT_EXEC != 0) {
            told(Told::Changed(at, len));
        }
        lap(MMAP_LAYOUT);
        let realized = self.realize_as(at, &before, now);
        lap(MMAP_HOST);
        match realized {
            Ok(()) => {}
            // Not the room's (fwe's own memory): what was there stays, as
            // the host has it still.
            Err(Unrealized::Taken) => {
                self.vmas.remove(at, end);
                for p in removed {
                    self.vmas.insert(p.start, p.end, p.value);
                }
                return err(errno::ENOMEM);
            }
            Err(Unrealized::Host(e)) => {
                let now = self.backings(at, end);
                self.vmas.remove(at, end);
                let _ = self.realize(at, end, &now);
                return err(e);
            }
        }
        // Private memory's contents: zeros (which fresh host pages hold
        // already), or the file's.
        if area.shared.is_none() {
            let r = match &area.source {
                Some(s) => self.reach(at, end).and_then(|()| fill(at, len, &s.file, s.offset)),
                None => before
                    .iter()
                    .filter(|p| matches!(p.backing, Ok(Backing::Own)))
                    .try_for_each(|p| -> Result<(), i32> {
                        let (s, e) = (p.at.max(at), (p.at + HOST).min(end));
                        self.reach(s, e)?;
                        view(s, e - s).fill(0);
                        Ok(())
                    }),
            };
            if let Err(e) = r {
                let now = self.backings(at, end);
                self.vmas.remove(at, end);
                let _ = self.realize(at, end, &now);
                return err(e);
            }
        }
        self.keep_pages(before);
        code_mapped(at, end, area.prot);
        lap(MMAP_CONTENTS);
        at as i64
    }

    fn munmap(&mut self, addr: u64, len: u64) -> i64 {
        if addr & (PART - 1) != 0 || len == 0 {
            return err(errno::EINVAL);
        }
        let end = part_up(addr.saturating_add(len)).min(GUEST_TOP);
        if addr >= end {
            return 0;
        }
        if !self.vmas.any(addr, end) {
            return 0;
        }
        let before = self.backings(addr, end);
        lap(MUNMAP_BEFORE);
        // (Translations only of what was executable, as for `map_area`.)
        if self.vmas.overlapping(addr, end).any(|p| p.value.prot & mman::PROT_EXEC != 0) {
            told(Told::Changed(addr, end - addr));
        }
        self.vmas.clear(addr, end);
        lap(MUNMAP_RECORD);
        let now = self.layout_with(page_down(addr), page_up(end), addr, end, None);
        lap(MUNMAP_LAYOUT);
        // (No host page is new: none is taken from the room.)
        let realized = self.realize_as(addr, &before, now);
        self.keep_pages(before);
        lap(MUNMAP_HOST);
        match realized {
            Ok(()) => 0,
            Err(Unrealized::Taken) => err(errno::ENOMEM),
            Err(Unrealized::Host(e)) => err(e),
        }
    }

    fn mprotect(&mut self, addr: u64, len: u64, prot: u64) -> i64 {
        if addr & (PART - 1) != 0 {
            return err(errno::EINVAL);
        }
        let end = part_up(addr.saturating_add(len));
        if end == addr {
            return 0;
        }
        if !self.vmas.covered(addr, end) {
            return err(errno::ENOMEM);
        }
        let had = self.vmas.update(addr, end, |a| Area { prot, ..a.clone() });
        if had.iter().any(|p| p.value.prot & mman::PROT_EXEC != 0) || prot & mman::PROT_EXEC != 0 {
            told(Told::Changed(addr, end - addr));
        }
        self.protect(page_down(addr), page_up(end));
        code_mapped(addr, end, prot);
        0
    }

    fn brk(&mut self, brk: &mut Brk, addr: u64) -> i64 {
        if addr < brk.start || addr > brk.limit {
            return brk.current as i64;
        }
        let (old, new) = (part_up(brk.current), part_up(addr));
        let rw = mman::PROT_READ | mman::PROT_WRITE;
        if new > old {
            if self.vmas.any(old, new) {
                return brk.current as i64;
            }
            let flags = mman::MAP_PRIVATE | mman::MAP_ANONYMOUS | mman::MAP_FIXED;
            if self.mmap(old, new - old, rw, flags, -1, 0) < 0 {
                return brk.current as i64;
            }
        } else if new < old {
            self.munmap(new, old - new);
        }
        brk.current = addr;
        addr as i64
    }

    fn madvise(&mut self, addr: u64, len: u64, advice: u64) -> i64 {
        if addr & (PART - 1) != 0 {
            return err(errno::EINVAL);
        }
        let end = part_up(addr.saturating_add(len));
        if !self.vmas.covered(addr, end) {
            return err(errno::ENOMEM);
        }
        if advice == mman::MADV_DONTNEED || advice == mman::MADV_FREE {
            for p in self.vmas.pieces(addr, end) {
                if p.value.shared.is_some() {
                    continue;
                }
                let n = p.end - p.start;
                let r = self.reach(p.start, p.end).and_then(|()| match &p.value.source {
                    Some(s) => fill(p.start, n, &s.file, s.offset),
                    None => {
                        view(p.start, n).fill(0);
                        Ok(())
                    }
                });
                if let Err(e) = r {
                    return err(e);
                }
                if p.value.prot & mman::PROT_EXEC != 0 {
                    told(Told::Discarded(p.start, n));
                }
            }
        }
        0
    }

    fn msync(&mut self, addr: u64, len: u64, flags: u64) -> i64 {
        if addr & (PART - 1) != 0 {
            return err(errno::EINVAL);
        }
        let end = part_up(addr.saturating_add(len));
        if !self.vmas.covered(addr, end) {
            return err(errno::ENOMEM);
        }
        let Some(hflags) = fwe_kernel::host::msync_flags_to_host(flags) else {
            return err(errno::EINVAL);
        };
        for p in self.vmas.pieces(addr, end) {
            if p.value.shared.is_some() {
                let (lo, hi) = (page_down(p.start), page_up(p.end));
                if let Err(e) = self.reach(lo, hi) {
                    return err(e);
                }
                // SAFETY: [shared] a guest's shared mapping, whole host pages
                // of it.
                unsafe {
                    libc::msync((lo + MIRROR) as *mut libc::c_void, (hi - lo) as usize, hflags)
                };
            }
        }
        0
    }

    fn mremap(&mut self, old: u64, old_len: u64, new_len: u64, flags: u64, new_addr: u64) -> i64 {
        if old & (PART - 1) != 0 || new_len == 0 {
            return err(errno::EINVAL);
        }
        let (old_len, new_len) = (part_up(old_len), part_up(new_len));
        let may_move = flags & mman::MREMAP_MAYMOVE != 0;
        let fixed = flags & mman::MREMAP_FIXED != 0;
        if (fixed && !may_move) || flags & !(mman::MREMAP_MAYMOVE | mman::MREMAP_FIXED) != 0 {
            return err(errno::EINVAL);
        }
        // One mapping, as Linux remaps one.
        let Some(first) = self.vmas.get(old) else { return err(errno::EFAULT) };
        if old_len == 0 || first.end < old + old_len {
            return err(errno::EFAULT);
        }
        let area = first.value.at(old - first.start);
        if !fixed && new_len <= old_len {
            if new_len < old_len {
                self.munmap(old + new_len, old_len - new_len);
            }
            return old as i64;
        }
        if !fixed
            && self.vmas.get(old + old_len).is_none()
            && self.free(old + old_len, old + new_len)
        {
            let r = self.map_area(old + old_len, new_len - old_len, area.at(old_len));
            if r >= 0 || !may_move {
                return if r < 0 { r } else { old as i64 };
            }
        }
        if !may_move {
            return err(errno::ENOMEM);
        }
        let to = if fixed {
            if new_addr & (PART - 1) != 0 || (new_addr < old + old_len && new_addr + new_len > old)
            {
                return err(errno::EINVAL);
            }
            self.munmap(new_addr, new_len);
            new_addr
        } else {
            match self.place(0, new_len, area.shared.is_some().then_some(area.offset % HOST), PART)
            {
                Some(a) => a,
                None => return err(errno::ENOMEM),
            }
        };
        self.moved(old, old_len, to, new_len, area)
    }

    /// `[old, old + old_len)` moved to `to`, `new_len` long: the same
    /// mapping (a private one's contents carried, its file's past them).
    fn moved(&mut self, old: u64, old_len: u64, to: u64, new_len: u64, area: Area) -> i64 {
        let keep = old_len.min(new_len);
        let private = area.shared.is_none();
        let r = self.map_area(to, new_len, area);
        if r < 0 {
            return r;
        }
        if private {
            // The contents, through the second view.
            if let Err(e) = self.reach(old, old + keep).and_then(|()| self.reach(to, to + keep)) {
                return err(e);
            }
            let from: Vec<u8> = view(old, keep).to_vec();
            view(to, keep).copy_from_slice(&from);
        }
        self.munmap(old, old_len);
        to as i64
    }
}

/// Fresh shared memory of `len` bytes, for an anonymous shared mapping.
fn anonymous_shared(len: u64) -> Result<OwnedFd, i32> {
    fwe_kernel::memobj::nameless(page_up(len))
}

/// A note in the trace (where the run is traced to a file).
fn note(text: &str) {
    fwe_kernel::trace::note_to_file(text);
}

/// A memory system call of the guest's.
pub fn call(c: fwe_kernel::MemCall, brk: &mut Brk) -> i64 {
    if fwe_kernel::timing::on() {
        LAP.with(|l| l.set(Some(std::time::Instant::now())));
    }
    let r = call_held(c, brk);
    tell();
    if fwe_kernel::timing::on() {
        lap(TELL);
        LAP.with(|l| l.set(None));
    }
    r
}

fn call_held(c: fwe_kernel::MemCall, brk: &mut Brk) -> i64 {
    use fwe_kernel::MemCall as C;
    let mut m = mem();
    lap(LOCK);
    match c {
        C::Brk { addr } => m.brk(brk, addr),
        C::Mmap { addr, len, prot, flags, fd, offset, .. } => {
            m.mmap(addr, len, prot, flags, fd, offset)
        }
        C::Munmap { addr, len } => m.munmap(addr, len),
        C::Mprotect { addr, len, prot } => m.mprotect(addr, len, prot),
        C::Madvise { addr, len, advice } => m.madvise(addr, len, advice),
        C::Msync { addr, len, flags } => m.msync(addr, len, flags),
        C::Mremap { old, old_len, new_len, flags, new_addr } => {
            m.mremap(old, old_len, new_len, flags, new_addr)
        }
    }
}

/// Map `len` bytes of private memory at `at` (fixed), zeros until `fill`
/// writes them through their second view, then given `prot`: for the
/// loader, the program's segments and its stack.
pub fn map_private(at: u64, len: u64, prot: u64, fill: impl FnOnce(&mut [u8])) -> Result<u64, i32> {
    let r = map_private_held(at, len, prot, fill);
    tell();
    r
}

fn map_private_held(
    at: u64,
    len: u64,
    prot: u64,
    fill: impl FnOnce(&mut [u8]),
) -> Result<u64, i32> {
    let mut m = mem();
    let flags = mman::MAP_PRIVATE | mman::MAP_ANONYMOUS | mman::MAP_FIXED;
    let rw = mman::PROT_READ | mman::PROT_WRITE;
    let r = m.mmap(at, len, rw, flags, -1, 0);
    if r < 0 {
        return Err(-r as i32);
    }
    m.reach(at, at + part_up(len))?;
    fill(view(at, part_up(len)));
    let r = m.mprotect(at, len, prot);
    if r < 0 {
        return Err(-r as i32);
    }
    Ok(at)
}

/// A place for `len` bytes of private memory on an `align` boundary at
/// `hint` or below the top, for the loader.
pub fn place(hint: u64, len: u64, align: u64) -> Option<u64> {
    mem().place(hint, part_up(len), None, align)
}

/// The main thread's stack goes down to `lowest`: mappings fwe places go
/// below it and the gap Linux leaves.
pub fn set_stack(lowest: u64) {
    mem().mmap_top = lowest.saturating_sub(STACK_GAP) & !(HOST - 1);
}

/// Where a program's memory is writable from for its whole run, as a
/// 4 KiB page: the end of what it makes read-only after its relocations
/// (`PT_GNU_RELRO`), else its first writable segment's start, else its
/// first page. Put on a host page's start, the data past it (glibc's
/// locks, which a fork child resets, among it) shares no host page with
/// read-only memory, and its writes run on the host instead of being
/// completed by fwe.
fn writable_from(elf: &fwe_elf::Elf<'_>) -> u64 {
    elf.relro_end()
        .or_else(|| elf.loads().find(|ph| ph.writable()).map(|ph| ph.vaddr))
        .unwrap_or_else(|| elf.bounds().0)
        & !(PART - 1)
}

/// Load `elf` (whose file's bytes it holds) as a program or its dynamic
/// linker, at `hint` for a position-independent one: each loadable
/// segment's pages copied from the file and given its protections, its
/// code run by translation. A program is placed on its segments' largest
/// alignment, as Linux places one, at the offset within the host page
/// that starts one where its writable data begins for good
/// ([`writable_from`]); a dynamic linker (`interp`) on a 4 KiB
/// page, which is all its segments need here (an alignment past it is for
/// larger pages), against the mapping before it, so that no unmapped part
/// is left in its last host page, which would leave the page inaccessible
/// and every access to the linker's data completed by fwe.
pub fn load(
    elf: &fwe_elf::Elf<'_>,
    hint: u64,
    interp: bool,
) -> Result<crate::loader::Loaded, String> {
    let loads: Vec<_> = elf.loads().collect();
    let lo = loads.iter().map(|ph| ph.vaddr & !(PART - 1)).min().ok_or("no loadable segment")?;
    let hi =
        loads.iter().map(|ph| part_up(ph.vaddr + ph.memsz)).max().ok_or("no loadable segment")?;
    let span = hi - lo;
    let bias = if elf.is_pie() {
        let align = if interp {
            PART
        } else {
            loads.iter().map(|ph| ph.align).filter(|a| a.is_power_of_two()).fold(PART, u64::max)
        };
        if interp {
            place(hint, span, align).ok_or("no room for the program")? - lo
        } else {
            // Room for each offset within a host page, the highest that
            // both the alignment and the program's writable data take
            // (or the lowest, the alignment's, if none does).
            let room = HOST - PART;
            let low = place(hint, span + room, align).ok_or("no room for the program")?;
            let k = writable_from(elf).saturating_sub(lo) % HOST;
            let at = (0..=room / PART)
                .map(|i| low + room - i * PART)
                .find(|&a| (a + k).is_multiple_of(HOST) && a.is_multiple_of(align))
                .unwrap_or(low);
            at - lo
        }
    } else {
        if !mem().free(lo, hi) {
            return Err(format!("its addresses {lo:#x}..{hi:#x} are not free"));
        }
        0
    };
    let data = elf.data;
    for ph in &loads {
        // Its pages as the file holds them (the file's offset is the
        // address's, modulo the page), then zeros past the file's part.
        let start = (ph.vaddr & !(PART - 1)) + bias;
        let end = part_up(ph.vaddr + ph.memsz) + bias;
        let file_start = ph.offset - (ph.vaddr & (PART - 1));
        let file_end = ph.offset + ph.filesz;
        let prot = (if ph.flags & 4 != 0 { mman::PROT_READ } else { 0 })
            | (if ph.flags & 2 != 0 { mman::PROT_WRITE } else { 0 })
            | (if ph.flags & 1 != 0 { mman::PROT_EXEC } else { 0 });
        // A segment sharing its first page with the one before keeps that
        // one's bytes there (the file's page holds both).
        let had = mem().vmas.get(start).map(|p| p.end.min(end));
        let at = had.unwrap_or(start);
        if at < end {
            let skip = at - start;
            map_private(at, end - at, mman::PROT_READ | mman::PROT_WRITE, |out| {
                let from = (file_start + skip) as usize;
                let to = (file_end as usize).min(data.len());
                let n = to.saturating_sub(from).min(out.len());
                // (The rest, zeros, as the mapping is made.)
                out[..n].copy_from_slice(&data[from..from + n]);
            })
            .map_err(|e| format!("mapping a segment at {start:#x}: errno {e}"))?;
        }
        if let Some(h) = had {
            // The shared page: the file's bytes past what the segment
            // before took, up to this segment's own end there.
            let from = (file_start as usize).min(data.len());
            let to = ((file_start + (h - start)) as usize).min(file_end as usize).min(data.len());
            let page = seen(start, h - start)
                .map_err(|e| format!("reaching a segment at {start:#x}: errno {e}"))?;
            let (off, n) = ((ph.vaddr & (PART - 1)) as usize, to.saturating_sub(from));
            if n > off {
                page[off..n].copy_from_slice(&data[from + off..from + n]);
            }
        }
        // The segment's protections, over its own pages (a page it shares
        // with the one before takes both's).
        let mut m = mem();
        let shared = m.vmas.get(start).map(|p| p.value.prot).filter(|_| had.is_some());
        let r = m.mprotect(at, end - at, prot);
        if r < 0 {
            return Err(format!("protecting a segment at {start:#x}: errno {}", -r));
        }
        if let Some(p) = shared {
            m.mprotect(start, PART, p | prot);
        }
        drop(m);
        tell();
    }
    let phdr = elf.phdr_vaddr().map(|v| v + bias);
    Ok(crate::loader::Loaded {
        bias,
        entry: elf.entry + bias,
        phdr,
        phnum: elf.phnum,
        phent: elf.phentsize,
        end: hi + bias,
        load_base: lo + bias,
        stub_arena: crate::prepare::StubArena {
            next: hi + bias,
            end: hi + bias,
            front_start: lo + bias,
            front_end: lo + bias,
        },
        from_image: false,
        translated: Vec::new(),
    })
}

/// The guest's memory over `[addr, addr + len)`, as a guest instruction
/// reaches it: through the second view, checked against the parts'
/// protections.
struct Guest<'a> {
    m: &'a Mem,
}

impl memop::Memory for Guest<'_> {
    fn check(&mut self, addr: u64, len: u64, write: bool) -> Result<(), u64> {
        let end = addr.saturating_add(len);
        let mut at = addr;
        while at < end {
            match self.m.vmas.get(at) {
                // (A shared file's page past its end is none to reach: the
                // guest's fault, as Linux's `SIGBUS`, not the host's in fwe.)
                Some(p)
                    if allows(p.value.prot, write)
                        && p.value.shared.as_ref().is_none_or(|f| {
                            let off = p.value.offset + (at - p.start);
                            file_size(f).is_some_and(|size| off & !(PART - 1) < size)
                        }) =>
                {
                    at = (at & !(PART - 1)) + PART;
                }
                _ => return Err(at),
            }
        }
        Ok(())
    }

    fn read(&mut self, addr: u64, out: &mut [u8]) {
        let at = addr + MIRROR;
        // SAFETY: [guest] the second view, checked mapped and readable; an
        // aligned access of a register's size read as one, as the instruction's
        // own is (single-copy atomic).
        unsafe {
            match out.len() {
                1 => out[0] = (at as *const u8).read_volatile(),
                2 if at.is_multiple_of(2) => {
                    out.copy_from_slice(&(at as *const u16).read_volatile().to_ne_bytes());
                }
                4 if at.is_multiple_of(4) => {
                    out.copy_from_slice(&(at as *const u32).read_volatile().to_ne_bytes());
                }
                8 if at.is_multiple_of(8) => {
                    out.copy_from_slice(&(at as *const u64).read_volatile().to_ne_bytes());
                }
                16 if at.is_multiple_of(16) => {
                    let lo = (at as *const u64).read_volatile();
                    let hi = ((at + 8) as *const u64).read_volatile();
                    out[..8].copy_from_slice(&lo.to_ne_bytes());
                    out[8..].copy_from_slice(&hi.to_ne_bytes());
                }
                _ => out.copy_from_slice(view(addr, out.len() as u64)),
            }
        }
    }

    fn write(&mut self, addr: u64, data: &[u8]) {
        let at = addr + MIRROR;
        // SAFETY: [guest] as for `read`, writable.
        unsafe {
            match data.len() {
                1 => (at as *mut u8).write_volatile(data[0]),
                2 if at.is_multiple_of(2) => {
                    (at as *mut u16).write_volatile(u16::from_ne_bytes([data[0], data[1]]));
                }
                4 if at.is_multiple_of(4) => {
                    let w = u32::from_ne_bytes(data.try_into().expect("4 bytes"));
                    (at as *mut u32).write_volatile(w);
                }
                8 if at.is_multiple_of(8) => {
                    let w = u64::from_ne_bytes(data.try_into().expect("8 bytes"));
                    (at as *mut u64).write_volatile(w);
                }
                16 if at.is_multiple_of(16) => {
                    let lo = u64::from_ne_bytes(data[..8].try_into().expect("8 bytes"));
                    let hi = u64::from_ne_bytes(data[8..].try_into().expect("8 bytes"));
                    (at as *mut u64).write_volatile(lo);
                    ((at + 8) as *mut u64).write_volatile(hi);
                }
                _ => view(addr, data.len() as u64).copy_from_slice(data),
            }
        }
    }

    fn rmw(&mut self, addr: u64, size: usize, op: memop::AtomicOp, operand: u64) -> u64 {
        atomic(addr, size, |old| op.apply(old, operand, size))
    }

    fn cas(&mut self, addr: u64, size: usize, expected: u128, new: u128) -> u128 {
        let at = addr + MIRROR;
        // SAFETY: [guest] the second view, checked mapped and writable, aligned
        // as the instruction's own access is (it faulted only for its page).
        unsafe {
            match size {
                1 => cas_word::<std::sync::atomic::AtomicU8, u8>(at, expected as u8, new as u8)
                    as u128,
                2 => cas_word::<std::sync::atomic::AtomicU16, u16>(at, expected as u16, new as u16)
                    as u128,
                4 => cas_word::<std::sync::atomic::AtomicU32, u32>(at, expected as u32, new as u32)
                    as u128,
                8 => cas_word::<std::sync::atomic::AtomicU64, u64>(at, expected as u64, new as u64)
                    as u128,
                _ => pair::compare_exchange(at, expected, new),
            }
        }
    }
}

/// An atomic read-modify-write of `size` bytes at guest address `addr`
/// (through the second view): the old value.
fn atomic(addr: u64, size: usize, f: impl Fn(u64) -> u64) -> u64 {
    let at = addr + MIRROR;
    macro_rules! rmw {
        ($a:ty, $t:ty) => {{
            // SAFETY: [guest] the second view, checked mapped and writable.
            let a = unsafe { &*(at as *const $a) };
            let mut old = a.load(Ordering::SeqCst);
            loop {
                let new = f(old as u64) as $t;
                match a.compare_exchange(old, new, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(_) => return old as u64,
                    Err(o) => old = o,
                }
            }
        }};
    }
    match size {
        1 => rmw!(std::sync::atomic::AtomicU8, u8),
        2 => rmw!(std::sync::atomic::AtomicU16, u16),
        4 => rmw!(std::sync::atomic::AtomicU32, u32),
        _ => rmw!(std::sync::atomic::AtomicU64, u64),
    }
}

/// A compare-and-swap on an atomic of type `A` holding `T` at `at`.
///
/// # Safety
///
/// `at` MUST be mapped, writable and aligned for `A`.
unsafe fn cas_word<A: AtomicWord<T>, T: Copy>(at: u64, expected: T, new: T) -> T {
    // SAFETY: [guest] the caller's.
    let a = unsafe { &*(at as *const A) };
    a.cas(expected, new)
}

trait AtomicWord<T> {
    fn cas(&self, expected: T, new: T) -> T;
}

macro_rules! atomic_word {
    ($a:ty, $t:ty) => {
        impl AtomicWord<$t> for $a {
            fn cas(&self, expected: $t, new: $t) -> $t {
                match self.compare_exchange(expected, new, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(v) | Err(v) => v,
                }
            }
        }
    };
}
atomic_word!(std::sync::atomic::AtomicU8, u8);
atomic_word!(std::sync::atomic::AtomicU16, u16);
atomic_word!(std::sync::atomic::AtomicU32, u32);
atomic_word!(std::sync::atomic::AtomicU64, u64);

/// A 16-byte compare-and-swap (a pair's, `casp`'s), by `caspal` itself.
mod pair {
    /// The 16 bytes at `at` (aligned, writable): their old value, `new`
    /// stored if that was `expected`.
    #[cfg(target_arch = "aarch64")]
    pub fn compare_exchange(at: u64, expected: u128, new: u128) -> u128 {
        let (mut lo, mut hi) = (expected as u64, (expected >> 64) as u64);
        // SAFETY: [asm] a 16-byte aligned pair of words the caller holds
        // writable.
        unsafe {
            std::arch::asm!(
                "caspal x4, x5, x6, x7, [{at}]",
                at = in(reg) at,
                inout("x4") lo,
                inout("x5") hi,
                in("x6") new as u64,
                in("x7") (new >> 64) as u64,
                options(nostack),
            );
        }
        (lo as u128) | ((hi as u128) << 64)
    }
}

thread_local! {
    /// The thread's exclusive monitor, as fwe keeps it for the exclusive
    /// loads and stores it completes.
    static MONITOR: std::cell::RefCell<memop::Monitor> =
        const { std::cell::RefCell::new(memop::Monitor { held: None }) };
}

/// What became of a fault [`fault`] was asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completed {
    /// Carried out: the guest goes on past the instruction.
    Done,
    /// Another thread is changing the guest's memory: the instruction runs
    /// again, and faults again if it still does.
    Again,
    /// The guest's own fault.
    No,
}

/// A fault at `addr` in a guest page whose host page refuses an access one
/// of its parts allows: the instruction `insn` (at `regs.pc`) carried out
/// by fwe, `regs` updated past it.
pub fn fault(addr: u64, insn: u32, regs: &mut fwe_kernel::Regs, zva: u64) -> Completed {
    if !active() || addr >= GUEST_TOP {
        return Completed::No;
    }
    // (A guest thread holds no lock of fwe's: one held is another
    // thread's, for the moment its memory call takes.)
    let Ok(mut guard) = MEM.try_lock() else { return Completed::Again };
    let Some(m) = guard.as_mut() else { return Completed::No };
    // (An access across host pages can be reported at either: the one
    // before and after count too.)
    let page = page_down(addr);
    if ![page.wrapping_sub(HOST), page, page + HOST].iter().any(|&p| p < GUEST_TOP && mixed(m, p)) {
        return Completed::No;
    }
    // Completed on the second view of those pages (an access spans two at
    // most).
    if m.reach(page.saturating_sub(HOST), page + 2 * HOST).is_err() {
        return Completed::No;
    }
    // An exclusive store to a page of read-only and writable parts, which
    // the host reads: its exclusive load ran on the host, unseen, so the
    // page is made inaccessible until an exclusive store to it succeeds,
    // the program's next try's exclusive load completed by fwe; this store
    // fails ([`memop`]'s monitor holds no load for it).
    let exclusive = store_exclusive(insn);
    if exclusive && fwe_pageprot::exclusive(&m.parts(page)) && m.exclusive.insert(page) {
        // SAFETY: [guest] a guest page of fwe's making.
        unsafe { libc::mprotect(page as *mut libc::c_void, HOST as usize, libc::PROT_NONE) };
    }
    if let Some(done) = cache_maintenance(m, insn, regs) {
        return done;
    }
    if fwe_kernel::timing::on() {
        note_fault(m, addr, insn, regs.pc);
    }
    let mut g = Guest { m: &*m };
    let done = MONITOR.with(|mon| memop::emulate(insn, regs, &mut g, &mut mon.borrow_mut(), zva));
    if done != Ok(true) {
        return Completed::No;
    }
    // An exclusive store that succeeded (its status register 0) ends the
    // pair: the page is read on the host again.
    let status = ((insn >> 16) & 0x1f) as usize;
    if exclusive && (status == 31 || regs.x[status] == 0) && m.exclusive.remove(&page) {
        let prot = m.page_prot(page);
        // SAFETY: [guest] a guest page of fwe's making.
        unsafe { libc::mprotect(page as *mut libc::c_void, HOST as usize, prot) };
    }
    Completed::Done
}

/// Whether `insn` is an exclusive store (`STXR`, `STLXR`, `STXP`,
/// `STLXP`): the load/store exclusive class with `L` and `o2` clear.
fn store_exclusive(insn: u32) -> bool {
    insn & 0x3fc0_0000 == 0x0800_0000
}

/// `insn` if it is a cache maintenance instruction by address (`dc cvau`,
/// `cvac`, `civac`, `cvap`, `cvadp`, `ic ivau`) a part allows (one it can
/// read, as the processor asks): carried out on the second view, the same
/// memory, and `regs` moved past it. `None` for any other instruction.
fn cache_maintenance(m: &Mem, insn: u32, regs: &mut fwe_kernel::Regs) -> Option<Completed> {
    // SYS #3, C7, Cm, #1, Xt: the line of the address in Xt.
    const OPS: [u32; 6] =
        [0xd50b_7b20, 0xd50b_7a20, 0xd50b_7e20, 0xd50b_7c20, 0xd50b_7d20, 0xd50b_7520];
    let op = insn & !0x1f;
    if !OPS.contains(&op) {
        return None;
    }
    let rt = (insn & 0x1f) as usize;
    let addr = if rt == 31 { 0 } else { regs.x[rt] };
    if !m.vmas.get(addr).is_some_and(|p| allows(p.value.prot, false)) {
        return Some(Completed::No);
    }
    let at = addr + MIRROR;
    // SAFETY: [asm] cache maintenance of the second view's line, mapped; it
    // changes no memory's contents.
    unsafe {
        if op == 0xd50b_7520 {
            std::arch::asm!("ic ivau, {0}", in(reg) at, options(nostack, preserves_flags));
        } else {
            std::arch::asm!("dc civac, {0}", in(reg) at, options(nostack, preserves_flags));
        }
    }
    regs.pc += 4;
    Some(Completed::Done)
}

/// The host pages the guest's memory is in, as runs `(start, len)`: what
/// a child sharing the address space for its `vfork` shares.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn host_ranges() -> Vec<(u64, u64)> {
    if !active() {
        return Vec::new();
    }
    ranges_of_mem()
}

/// [`host_ranges`], with 4 KiB pages in use.
#[inline(never)]
fn ranges_of_mem() -> Vec<(u64, u64)> {
    let m = mem();
    let mut pages = Vec::new();
    let mut last = 0;
    for p in m.vmas.iter() {
        let mut page = page_down(p.start).max(last);
        while page < p.end {
            pages.push(page);
            page += HOST;
        }
        last = page;
    }
    runs(&pages).collect()
}

/// In a fork child: no second view, its place held inaccessible again
/// where the parent had one (the host gives a child none of it, leaving
/// a hole there), made as fwe reaches into the memory ([`Mem::reach`]).
/// A child that touches little of the memory remaps little. The guest's
/// memory was held across the fork with the kernel's locks
/// ([`fwe_kernel::forklock::register`]).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn forked() {
    if !active() {
        return;
    }
    let mut m = mem();
    // By spans of views no range the host keeps lies between (whose
    // second view's place is not fwe's): one host call each, the place
    // between views held again with them.
    let mut span: Option<(u64, u64)> = None;
    for p in m.viewed.iter() {
        match &mut span {
            Some((_, e)) if !m.kept.iter().any(|&(s, _)| *e <= s && s < p.start) => *e = p.end,
            _ => {
                if let Some((s, e)) = span {
                    unmirror(s, e - s);
                }
                span = Some((p.start, p.end));
            }
        }
    }
    if let Some((s, e)) = span {
        unmirror(s, e - s);
    }
    // The record is the parent's memory: freeing it would write
    // `malloc`'s lists, pages the child does not touch otherwise.
    std::mem::forget(std::mem::take(&mut m.viewed));
    if fwe_kernel::timing::on() {
        forget_parents_counts();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area(prot: u64) -> Area {
        Area { prot, shared: None, offset: 0, source: None }
    }

    /// A host page's protection: the parts' own where they agree, the
    /// strictest where they differ; of read-only and writable parts,
    /// readable, until an exclusive store is made to it.
    #[test]
    fn a_host_page_takes_its_parts_strictest_protection() {
        let mut m = Mem::default();
        let (r, rw, rx) = (
            mman::PROT_READ,
            mman::PROT_READ | mman::PROT_WRITE,
            mman::PROT_READ | mman::PROT_EXEC,
        );
        let page = 0x10_0000_0000;
        m.vmas.insert(page, page + HOST, area(rw));
        assert_eq!(m.page_prot(page), libc::PROT_READ | libc::PROT_WRITE);
        assert!(!mixed(&m, page));
        m.vmas.insert(page, page + PART, area(r));
        assert_eq!(m.page_prot(page), libc::PROT_READ);
        assert!(mixed(&m, page));
        m.exclusive.insert(page);
        assert_eq!(m.page_prot(page), libc::PROT_NONE);
        m.exclusive.clear();
        m.vmas.insert(page, page + HOST, area(r));
        m.vmas.insert(page + PART, page + 2 * PART, area(rx));
        assert_eq!(m.page_prot(page), libc::PROT_READ);
        m.vmas.remove(page + 3 * PART, page + HOST);
        assert_eq!(m.page_prot(page), libc::PROT_NONE);
        assert_eq!(m.backing(page), Ok(Backing::Own));
        m.vmas.remove(page, page + HOST);
        assert_eq!(m.backing(page), Ok(Backing::None));
    }

    /// One walk of the mappings over a range gives each host page what its
    /// parts looked up one by one give: mappings over several pages, parts
    /// apart, none, shared ones on and off the host's page.
    #[test]
    fn a_ranges_layout_is_each_of_its_pages() {
        let mut m = Mem::default();
        let file = Arc::new(OwnedFd::from(std::fs::File::open("/dev/null").expect("/dev/null")));
        let shared = |offset| Area {
            prot: mman::PROT_READ,
            shared: Some(file.clone()),
            offset,
            source: None,
        };
        let (r, rw, rx) = (
            mman::PROT_READ,
            mman::PROT_READ | mman::PROT_WRITE,
            mman::PROT_READ | mman::PROT_EXEC,
        );
        let lo = 0x10_0000_0000;
        let p = |k: u64| lo + k * HOST;
        // 0: one mapping; 1: parts apart, one unmapped; 2: none; 3: shared
        // on the host's page; 4: shared off it; 5: shared and private; 6-8:
        // one mapping over three, the middle one's store exclusive.
        m.vmas.insert(p(0), p(1), area(rw));
        m.vmas.insert(p(1), p(1) + PART, area(r));
        m.vmas.insert(p(1) + 2 * PART, p(1) + 3 * PART, area(rx));
        m.vmas.insert(p(1) + 3 * PART, p(2), area(rw));
        m.vmas.insert(p(3), p(4), shared(2 * HOST));
        m.vmas.insert(p(4), p(5), shared(PART));
        m.vmas.insert(p(5), p(5) + PART, shared(0));
        m.vmas.insert(p(5) + PART, p(6), area(rw));
        m.vmas.insert(p(6), p(9), area(rw));
        m.exclusive.insert(p(7));
        let pages = m.layout(p(0), p(10));
        assert_eq!(pages.len(), 10);
        for (k, page) in pages.iter().enumerate() {
            let at = p(k as u64);
            assert_eq!(page.at, at);
            assert_eq!(page.backing, m.backing(at), "page {k}");
            assert_eq!(page.prot, m.page_prot(at), "page {k}");
        }
        assert_eq!(pages[2].backing, Ok(Backing::None));
        assert!(matches!(pages[3].backing, Ok(Backing::Shared(_, o)) if o == 2 * HOST));
        assert!(pages[4].backing.is_err() && pages[5].backing.is_err());
        assert_eq!(pages[8].prot, libc::PROT_READ | libc::PROT_WRITE);
        // From inside a mapping: the one before the range's start is found.
        let inner = m.layout(p(7), p(8));
        assert_eq!(inner.len(), 1);
        assert_eq!(inner[0].backing, Ok(Backing::Own));
        // What one mapping holds, or none does, as the walk has it: inside
        // a mapping, over all of one, a gap and part of one, shared ones,
        // and what several hold.
        for (s, e) in [
            (p(6) + PART, p(9) - PART),
            (p(6), p(9)),
            (p(2), p(3)),
            (p(2) + PART, p(3) - PART),
            (p(3) + PART, p(4)),
            (p(4), p(4) + 3 * PART),
            (p(0), p(2)),
        ] {
            let walked = m.layout(page_down(s), page_up(e));
            assert!(same_layout(&m.backings(s, e), &walked), "{s:#x}-{e:#x}");
        }
        assert_eq!(
            runs(&[p(0), p(1), p(3), p(5), p(6)]).collect::<Vec<_>>(),
            [(p(0), 2 * HOST), (p(3), HOST), (p(5), 2 * HOST)]
        );
    }

    /// A mapping's host pages are taken from the room by fwe's index of it
    /// and held back as the guest lets them go, a few at most, the room's
    /// again past them; a mapping over memory that
    /// is not the room's (fwe's own) fails with `ENOMEM`, the guest's
    /// memory beside it as it was.
    #[test]
    fn a_mapping_takes_its_host_pages_from_the_room_or_changes_nothing() {
        if !fwe_kernel::alone::in_own_process(
            module_path!(),
            "a_mapping_takes_its_host_pages_from_the_room_or_changes_nothing",
        ) {
            return;
        }
        fwe_kernel::room::hold();
        start().expect("4 KiB pages on");
        let rw = mman::PROT_READ | mman::PROT_WRITE;
        let anon = mman::MAP_PRIVATE | mman::MAP_ANONYMOUS;
        let fixed = anon | mman::MAP_FIXED;
        let mut m = mem();
        // Placed by fwe, written by the guest, read through the second view.
        let len = 64 << 10;
        let a = m.mmap(0, len, rw, anon, -1, 0);
        assert!(a > 0 && (a as u64) < GUEST_TOP, "placed at {a:#x}");
        let a = a as u64;
        let (lo, hi) = (page_down(a), page_up(a + len));
        assert!(!fwe_kernel::room::free(lo, hi - lo), "the room's still");
        // SAFETY: [guest] the mapping just made, readable and writable.
        unsafe { ((a + len - 1) as *mut u8).write(7) };
        assert!(!m.viewed.any(lo, hi), "no second view until fwe reaches in");
        m.reach(a + len - 1, a + len).expect("the second view");
        assert!(m.viewed.covered(page_down(a + len - 1), hi) && !m.viewed.any(lo, hi - HOST));
        assert_eq!(view(a + len - 1, 1)[0], 7);
        // A signal handler's access (another process's read of this one's
        // memory): not while `MEM` is held, else through a second view made
        // for it alone.
        assert_eq!(reached(a, 1, &mut || true), None);
        drop(m);
        assert_eq!(reached(a, 1, &mut || view(a, 1)[0] == 0), Some(true));
        let mut m = mem();
        assert!(!m.viewed.any(lo, hi - HOST), "none kept for it");
        assert_eq!(m.munmap(a, len), 0);
        assert!(!fwe_kernel::room::free(lo, hi - lo), "held back");
        assert_eq!(m.held_back, (lo..hi).step_by(HOST as usize).collect::<Vec<_>>());
        assert!(m.free(a, a + len) && m.free(a + PART, a + len - PART), "free again");
        assert!(!m.viewed.any(lo, hi), "the second view gone with the memory");
        // Host pages a, b, c, of which fwe holds b.
        let p = fwe_kernel::room::place(1 << 38, 3 * HOST, HOST).expect("a place");
        assert!(p + 3 * HOST <= GUEST_TOP, "{p:#x}");
        // SAFETY: [ptr] the place just taken, nothing else.
        unsafe {
            assert_eq!(fwe_kernel::room::unmap(p, HOST), 0);
            assert_eq!(fwe_kernel::room::unmap(p + 2 * HOST, HOST), 0);
        }
        assert_eq!(m.mmap(p, HOST, rw, fixed, -1, 0), p as i64);
        // SAFETY: [guest] the mapping just made, readable and writable.
        unsafe { (p as *mut u8).write(9) };
        assert_eq!(m.mmap(p, 3 * HOST, rw, fixed, -1, 0), -(errno::ENOMEM as i64));
        assert!(m.vmas.covered(p, p + HOST) && !m.vmas.any(p + HOST, p + 3 * HOST));
        m.reach(p, p + 1).expect("the second view");
        assert_eq!(view(p, 1)[0], 9, "the guest's memory as it was");
        assert!(fwe_kernel::room::free(p + 2 * HOST, HOST), "nothing taken");
        assert!(!fwe_kernel::room::free(p + HOST, HOST), "fwe's still");
        // Free for the guest: not what is mapped or fwe's, but the rest of
        // a host page part of which is mapped.
        assert!(!m.free(p + PART, p + 2 * PART) && !m.free(p + HOST + PART, p + 2 * HOST));
        assert_eq!(m.mmap(p + 2 * HOST, PART, rw, fixed, -1, 0), (p + 2 * HOST) as i64);
        assert!(m.free(p + 2 * HOST + PART, p + 3 * HOST) && !m.free(p + 2 * HOST, p + 3 * HOST));
        assert_eq!(m.mmap(p + 2 * HOST, HOST, rw, fixed, -1, 0), (p + 2 * HOST) as i64);
        assert_eq!(m.munmap(p, 3 * HOST), 0);
        assert!(m.held_back.ends_with(&[p, p + 2 * HOST]), "held back");
        assert!(m.free(p, p + HOST) && m.free(p + 2 * HOST, p + 3 * HOST), "free for the guest");
        // More pages let go at once than are held: the room's again at once.
        let big = (HELD_BACK as u64 + 1) * HOST;
        let b = m.mmap(0, big, rw, anon, -1, 0);
        assert!(b > 0, "placed at {b:#x}");
        let b = b as u64;
        assert_eq!(m.munmap(b, big), 0);
        let (lo, hi) = (page_down(b), page_up(b + big));
        assert!(fwe_kernel::room::free(lo, hi - lo), "given back");
        // Past as many held as are held at most: the oldest the room's again.
        let more: Vec<i64> = (0..HELD_BACK).map(|_| m.mmap(0, HOST, rw, anon, -1, 0)).collect();
        for &c in &more {
            assert!(c > 0, "placed at {c:#x}");
            assert_eq!(m.munmap(c as u64, HOST), 0);
        }
        assert_eq!(m.held_back.len(), HELD_BACK);
        assert!(!m.held_back.contains(&p) && !m.held_back.contains(&(p + 2 * HOST)));
        assert!(fwe_kernel::room::free(p, HOST) && fwe_kernel::room::free(p + 2 * HOST, HOST));
        drop(m);
        // SAFETY: [ptr] fwe's place, nothing else.
        assert_eq!(unsafe { fwe_kernel::room::unmap(p + HOST, HOST) }, 0);
    }
}
