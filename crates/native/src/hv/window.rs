//! The slab: the one host range all of a VM process's private guest memory
//! lives in, mapped into the VM once, whole, when the VM is made
//! ([`super::vm`]). Nothing ever replaces host memory inside it — the
//! framework keeps the host pages it found at mapping time — so it is plain
//! zero-fill memory from start to end of the process, and what the guest
//! sees is decided by the guest's own page tables, not by the host's
//! mappings.
//!
//! It sits at the same host address in every VM process (from 512 GiB up),
//! reserved first thing, so a fork child can take its parent's memory at
//! the same addresses. It is a memory object of its own, named (a Mach
//! memory entry), never memory a process inherits: the processes that
//! share an address space ([`super::group`]) map the one object, each into
//! its own VM, as processes share a `MAP_SHARED` file's pages; a fork
//! child makes a new one and is given a copy. (macOS's compressor keeps an
//! index sized to each memory object, about 1.75 MiB for 448 GiB once a
//! page of it is compressed, as it does for the anonymous memory a slab
//! would be otherwise.) Within it, this module hands out ranges: a guest
//! mapping placed where the guest did not ask for an address uses the same
//! address as guest address and host address; a guest mapping at a fixed
//! address outside the slab (a program image linked low, say) is backed by
//! a range of the slab and translated. A range given back has held data,
//! so it is zeroed before it is handed out again — the host's own
//! `madvise` is not used on memory the VM maps.

use crate::mach::Port;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};

/// Where the slab starts.
pub const LO: u64 = 512 << 30;
/// The page size ranges are handed out in (the guest's).
const PAGE: u64 = 4 << 10;

static SIZE: AtomicU64 = AtomicU64::new(0);
/// The slab's memory object (a send right to it).
static ENTRY: AtomicU32 = AtomicU32::new(0);

/// The end of the slab.
pub fn hi() -> u64 {
    LO + SIZE.load(SeqCst)
}

/// What the slab's ranges are doing.
struct State {
    /// In use, `start -> end`.
    used: BTreeMap<u64, u64>,
    /// Free but holding old data, `start -> end`: zeroed before reuse.
    dirty: BTreeMap<u64, u64>,
}

static STATE: Mutex<State> = Mutex::new(State { used: BTreeMap::new(), dirty: BTreeMap::new() });

/// What a change of a shared address space did to the slab's ranges, in
/// order: the other members do the same ([`replay`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `[start, end)` taken into use (zeroed where it held data).
    Claim(u64, u64),
    /// `[start, end)` given back.
    Release(u64, u64),
}

/// The slab's ranges' changes since [`take_ops`] last took them, kept while
/// the process shares its address space.
static OPS: Mutex<Vec<Op>> = Mutex::new(Vec::new());

/// Note `op` for the other members, in a group: a change of the slab's
/// ranges is made under the group's lock, so that they make the changes in
/// the order this process did. One made without it is fwe's bug, which
/// would leave the members' records apart: fatal.
fn log(op: Op) {
    if fwe_kernel::mmgroup::group() != 0 {
        if !fwe_kernel::mmgroup::holding() {
            super::backend::fatal(&format!("{op:?} of the slab outside the group's lock"));
        }
        OPS.lock().unwrap_or_else(|e| e.into_inner()).push(op);
    }
}

/// Whether changes of the slab's ranges wait to be passed on ([`take_ops`]).
pub fn has_ops() -> bool {
    !OPS.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
}

/// The changes of the slab's ranges made since this was last called.
pub fn take_ops() -> Vec<Op> {
    std::mem::take(&mut *OPS.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Make the slab's ranges so as another member's change did: its memory
/// is this process's too, zeroed already where it was claimed.
pub fn replay(ops: &[Op]) {
    let mut st = state();
    for &op in ops {
        match op {
            Op::Claim(a, b) => {
                take(&mut st.dirty, a, b);
                add(&mut st.used, a, b);
            }
            Op::Release(a, b) => {
                for (x, y) in take(&mut st.used, a, b) {
                    add(&mut st.dirty, x, y);
                }
            }
        }
    }
}

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Reserve the slab, `size` bytes of fresh zero-fill memory at [`LO`], a
/// new memory object. Called once, early, in every VM process but a fork
/// child ([`hold`]).
pub fn reserve(size: u64) -> Result<(), String> {
    map_object(new_object(size)?, size, false)
}

/// Keep the slab's addresses, `size` bytes at [`LO`], for the slab a fork
/// child learns of later ([`take_held`]): first thing in it, so nothing
/// else takes them meanwhile.
pub fn hold(size: u64) -> Result<(), String> {
    unsafe extern "C" {
        fn mach_vm_allocate(task: Port, addr: *mut u64, size: u64, flags: i32) -> i32;
    }
    let mut at = LO;
    // SAFETY: [ffi] a fixed allocation in our own task that fails rather than
    // replace anything (no VM_FLAGS_OVERWRITE); replaced by `take_held`.
    let kr = unsafe { mach_vm_allocate(crate::mach::task(), &mut at, size, 0) };
    if kr != crate::mach::KERN_SUCCESS {
        return Err(format!("reserving guest memory at {LO:#x}+{size:#x} failed ({kr:#x})"));
    }
    Ok(())
}

/// Make the addresses [`hold`] kept the slab: the memory object `shared`
/// (a send right, kept), another process's, for a child that shares its
/// maker's address space; else a new one.
pub fn take_held(size: u64, shared: Option<Port>) -> Result<(), String> {
    let entry = match shared {
        Some(e) => e,
        None => new_object(size)?,
    };
    map_object(entry, size, true)
}

/// A new memory object of `size` bytes (a send right to it).
fn new_object(size: u64) -> Result<Port, String> {
    use crate::mach::{MAP_MEM_NAMED_CREATE, VM_PROT_DEFAULT, mach_make_memory_entry_64, task};
    let (mut len, mut entry) = (size, 0);
    // SAFETY: [ffi] a new memory object of `size` bytes, its send right ours.
    let kr = unsafe {
        mach_make_memory_entry_64(
            task(),
            &mut len,
            0,
            MAP_MEM_NAMED_CREATE | VM_PROT_DEFAULT,
            &mut entry,
            0,
        )
    };
    if kr != crate::mach::KERN_SUCCESS || len < size {
        return Err(format!("making guest memory of {size:#x} bytes failed ({kr:#x})"));
    }
    Ok(entry)
}

/// Map memory object `entry` (a send right, kept) at [`LO`] as the slab:
/// over what [`hold`] kept there (`over`), else where nothing is.
fn map_object(entry: Port, size: u64, over: bool) -> Result<(), String> {
    use crate::mach::{
        VM_FLAGS_FIXED, VM_FLAGS_OVERWRITE, VM_INHERIT_NONE, VM_PROT_DEFAULT, mach_port_deallocate,
        mach_vm_map, task,
    };
    let mut at = LO;
    // SAFETY: [ffi] a fixed mapping in our own task, replacing only the
    // placeholder `hold` made (`over`), never inherited (a VM process never
    // forks on the host).
    let kr = unsafe {
        mach_vm_map(
            task(),
            &mut at,
            size,
            0,
            VM_FLAGS_FIXED | if over { VM_FLAGS_OVERWRITE } else { 0 },
            entry,
            0,
            0,
            VM_PROT_DEFAULT,
            VM_PROT_DEFAULT,
            VM_INHERIT_NONE,
        )
    };
    if kr != crate::mach::KERN_SUCCESS {
        // SAFETY: [ffi] the send right this call was given, used no more.
        unsafe { mach_port_deallocate(task(), entry) };
        return Err(format!("reserving guest memory at {LO:#x}+{size:#x} failed ({kr:#x})"));
    }
    ENTRY.store(entry, SeqCst);
    SIZE.store(size, SeqCst);
    Ok(())
}

/// The slab's memory object, for a process that joins this one's address
/// space (a send right of this process's, kept).
pub fn object() -> Port {
    ENTRY.load(SeqCst)
}

/// Whether `[addr, addr + len)` lies inside the slab.
pub fn contains(addr: u64, len: u64) -> bool {
    addr >= LO && addr.checked_add(len).is_some_and(|end| end <= hi())
}

fn add(map: &mut BTreeMap<u64, u64>, start: u64, end: u64) {
    let (mut s, mut e) = (start, end);
    let touching: Vec<(u64, u64)> =
        map.range(..=e).rev().take_while(|&(_, &x)| x >= s).map(|(&a, &b)| (a, b)).collect();
    for (a, b) in touching {
        map.remove(&a);
        s = s.min(a);
        e = e.max(b);
    }
    map.insert(s, e);
}

/// Take `[start, end)` out of `map`, returning the parts that were in it.
fn take(map: &mut BTreeMap<u64, u64>, start: u64, end: u64) -> Vec<(u64, u64)> {
    let hit: Vec<(u64, u64)> =
        map.range(..end).rev().take_while(|&(_, &x)| x > start).map(|(&a, &b)| (a, b)).collect();
    let mut out = Vec::new();
    for (a, b) in hit {
        map.remove(&a);
        if a < start {
            map.insert(a, start);
        }
        if b > end {
            map.insert(end, b);
        }
        out.push((a.max(start), b.min(end)));
    }
    out
}

/// Mark `[start, end)` used, zeroing whatever of it held old data.
fn claim(st: &mut State, start: u64, end: u64) {
    log(Op::Claim(start, end));
    for (a, b) in take(&mut st.dirty, start, end) {
        // SAFETY: [guest] slab memory, now in use by the caller, which no one
        // else reaches (it was free; any translation of it was flushed before
        // it was given back).
        unsafe { zero(a, b) };
    }
    add(&mut st.used, start, end);
}

/// The host's page size, which the host tells of pages in.
pub const HOST_PAGE: u64 = 16 << 10;

/// For each host page from `addr` on (one per entry of `out`), whether it
/// exists: 0 for one never touched, which reads as zero, else the host's
/// disposition of it (resident, paged out, ...). Where the host does not
/// answer, every page is taken to exist.
pub fn page_dispositions(addr: u64, out: &mut [i32]) {
    unsafe extern "C" {
        static mach_task_self_: u32;
        fn mach_vm_page_range_query(
            task: u32,
            addr: u64,
            size: u64,
            dispositions: u64,
            count: *mut u64,
        ) -> i32;
    }
    let mut n = out.len() as u64;
    // SAFETY: [ffi] the task port the runtime set up at startup; room for `n`
    // dispositions, one per host page of the range.
    let ok = unsafe {
        mach_vm_page_range_query(
            mach_task_self_,
            addr,
            n * HOST_PAGE,
            out.as_mut_ptr() as u64,
            &mut n,
        ) == 0
    };
    if !ok {
        out.iter_mut().for_each(|d| *d = 1);
    }
}

/// Make slab memory `[start, end)` read as zero, writing zeros only over
/// the host pages that ever held data ([`page_dispositions`]): a page never
/// touched reads as zero already, and writing to it would make the host
/// commit it (a program that reserves gigabytes and maps over them, such as
/// Wine, would have all of it committed). What is written might have held
/// code: the caches are told.
///
/// # Safety
///
/// `[start, end)` MUST be slab memory the caller can write, which no vCPU
/// reaches through a translation the caller has not accounted for.
pub unsafe fn zero(start: u64, end: u64) {
    if end <= start {
        return;
    }
    let host = HOST_PAGE;
    let mut disp = vec![0i32; 4096];
    let mut at = start / host * host;
    let mut wrote = false;
    while at < end {
        let pages = ((end - at).div_ceil(host)).min(disp.len() as u64);
        page_dispositions(at, &mut disp[..pages as usize]);
        for i in 0..pages {
            let page = at + i * host;
            if disp[i as usize] == 0 {
                continue;
            }
            let (a, b) = (page.max(start), (page + host).min(end));
            // SAFETY: [guest] the caller's memory, as the function's contract
            // says.
            unsafe { std::ptr::write_bytes(a as *mut u8, 0, (b - a) as usize) };
            // It might have held code.
            super::mem::invalidate_icache(a, b - a);
            wrote = true;
        }
        at += pages * host;
    }
    if wrote && super::standin::active() {
        super::standin::code_written();
    }
}

/// A free range of `len` bytes (page-rounded), now in use and zeroed.
pub fn alloc(len: u64) -> Option<u64> {
    let len = len.div_ceil(PAGE) * PAGE;
    let mut st = state();
    let mut at = LO;
    for (&s, &e) in st.used.iter() {
        if s >= at + len {
            break;
        }
        at = at.max(e);
    }
    if at.checked_add(len)? > hi() {
        return None;
    }
    claim(&mut st, at, at + len);
    Some(at)
}

/// Use `[addr, addr + len)` (a mapping the guest placed itself), zeroing
/// what of it held old data. False if any of it is in use, or it is not in
/// the slab.
pub fn take_fixed(addr: u64, len: u64) -> bool {
    if !is_free(addr, len) {
        return false;
    }
    let mut st = state();
    claim(&mut st, addr, addr + len);
    true
}

/// Whether `[addr, addr + len)` is in the slab and none of it in use.
pub fn is_free(addr: u64, len: u64) -> bool {
    if !contains(addr, len) {
        return false;
    }
    let st = state();
    let end = addr + len;
    !st.used.range(..end).next_back().is_some_and(|(_, &e)| e > addr)
}

/// Give back `[addr, addr + len)`: free, and zeroed when reused. The
/// caller has made sure no translation of it is left in any TLB.
pub fn release(addr: u64, len: u64) {
    let mut st = state();
    let end = addr + len;
    log(Op::Release(addr, end));
    for (a, b) in take(&mut st.used, addr, end) {
        add(&mut st.dirty, a, b);
    }
}

/// The ranges in use, `start -> end`.
pub fn used_ranges() -> BTreeMap<u64, u64> {
    state().used.clone()
}

/// The ranges free but holding old data, `start -> end`.
pub fn dirty_ranges() -> BTreeMap<u64, u64> {
    state().dirty.clone()
}

/// Take the parent's ranges in use, in a fork child that holds their
/// contents, and those free but holding old data (none for a child given
/// a copy of only the memory in use; the parent's, for one that shares its
/// memory).
pub fn set_used(ranges: BTreeMap<u64, u64>, dirty: BTreeMap<u64, u64>) {
    let mut st = state();
    st.used = ranges;
    st.dirty = dirty;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_split_and_merge() {
        let mut m = BTreeMap::new();
        add(&mut m, 0x1000, 0x3000);
        add(&mut m, 0x3000, 0x5000);
        assert_eq!(m.iter().map(|(&a, &b)| (a, b)).collect::<Vec<_>>(), vec![(0x1000, 0x5000)]);
        assert_eq!(take(&mut m, 0x2000, 0x4000), vec![(0x2000, 0x4000)]);
        assert_eq!(
            m.iter().map(|(&a, &b)| (a, b)).collect::<Vec<_>>(),
            vec![(0x1000, 0x2000), (0x4000, 0x5000)]
        );
    }
}
