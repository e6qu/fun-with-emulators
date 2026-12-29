//! Memory management system calls.

use crate::host::{last_error, ret};
use crate::maps::Area;
use crate::vmas::Piece;
use crate::{Kernel, MemCall, Platform};
use fwe_abi::{err, errno, mman};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The program break: a reserved region after the executable image that
/// `brk` commits and releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Brk {
    pub start: u64,
    pub current: u64,
    /// End of the reservation; the break cannot grow past it.
    pub limit: u64,
}

/// What fwe keeps of the guest's address space besides its mappings
/// ([`crate::maps`]): sets of ranges, `start -> end`, under one lock, so a
/// memory call takes it once for all of them.
pub(crate) struct Ranges {
    /// Every range of address space that belongs to the guest program, at
    /// host addresses: its images, stack, break, code stubs and everything
    /// it maps. `execve` unmaps them all before loading the new program, as
    /// Linux discards the old address space; fwe's own memory is never in
    /// the set.
    guest: BTreeMap<u64, u64>,
    /// Pages of private mappings of files with no name (a memfd, or a file
    /// unlinked once opened: memory shared through it) not yet written,
    /// host addresses. Linux shows such a page what is written to the file
    /// until the page is itself written; the host's private mapping is a
    /// copy from the start. So the host maps them shared and never
    /// writable, and a page becomes a copy of itself when first written: by
    /// the guest ([`Kernel::view_fault`]) or by fwe for it
    /// ([`views_written`]).
    file_views: BTreeMap<u64, u64>,
    /// Host ranges given `MADV_WIPEONFORK`: a fork child finds them zero
    /// ([`forked_child`]), and so does its own child.
    wipe_on_fork: BTreeMap<u64, u64>,
    /// `MAP_GROWSDOWN` mappings, guest addresses: a fault in the space just
    /// below one grows it down ([`Kernel::stack_fault`]; the native
    /// backend's, whose guest addresses are host addresses).
    grows_down: BTreeMap<u64, u64>,
    /// Guest ranges `MADV_HWPOISON` poisoned: inaccessible, and an access
    /// to them is a `SIGBUS` ([`poisoned`]), as Linux reports a memory
    /// failure.
    poisoned: BTreeMap<u64, u64>,
    /// Guest ranges given `MADV_DONTDUMP` (until `MADV_DODUMP`): left out
    /// of a core dump ([`dont_dump`]).
    dont_dump: BTreeMap<u64, u64>,
    /// Guest ranges given `MADV_DONTFORK` (until `MADV_DOFORK`): a fork
    /// child has nothing mapped there ([`Kernel::unmap_dont_fork`]).
    dont_fork: BTreeMap<u64, u64>,
    /// Guard pages (`MADV_GUARD_INSTALL`, until `MADV_GUARD_REMOVE`), guest
    /// addresses: inaccessible on the host whatever the mapping's
    /// protection, so an access is a `SIGSEGV`.
    guard: BTreeMap<u64, u64>,
}

impl Ranges {
    const NONE: Ranges = Ranges {
        guest: BTreeMap::new(),
        file_views: BTreeMap::new(),
        wipe_on_fork: BTreeMap::new(),
        grows_down: BTreeMap::new(),
        poisoned: BTreeMap::new(),
        dont_dump: BTreeMap::new(),
        dont_fork: BTreeMap::new(),
        guard: BTreeMap::new(),
    };

    /// Forget unmapped memory, `len` bytes at host address `host` and guest
    /// address `guest`, in every set.
    fn forget(&mut self, host: u64, guest: u64, len: u64) {
        self.forget_host(host, len);
        remove_range(&mut self.wipe_on_fork, host, len);
        for set in [
            &mut self.grows_down,
            &mut self.poisoned,
            &mut self.dont_dump,
            &mut self.dont_fork,
            &mut self.guard,
        ] {
            remove_range(set, guest, len);
        }
    }

    /// Forget host range `[host, host + len)` of a mapping just made that
    /// failed (`mmap_call`), as its making added it.
    fn forget_host(&mut self, host: u64, len: u64) {
        for set in [&mut self.guest, &mut self.file_views] {
            remove_range(set, host, len);
        }
    }

    /// Whether any range is marked: a file view, or a range given a
    /// property by `madvise` or `MAP_GROWSDOWN`.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn marks_any(&self) -> bool {
        [
            &self.file_views,
            &self.wipe_on_fork,
            &self.grows_down,
            &self.poisoned,
            &self.dont_dump,
            &self.dont_fork,
            &self.guard,
        ]
        .iter()
        .any(|set| !set.is_empty())
    }
}

/// Whether a `MAP_GROWSDOWN` mapping was ever made: until one is, a
/// mapping looks for none to replace. (Set under the kernel lock, which
/// every mapping call holds.)
static ANY_GROWS_DOWN: AtomicBool = AtomicBool::new(false);

/// The latest mapping the guest made, kept apart from [`Ranges::guest`].
#[derive(Clone, Copy)]
struct Latest {
    /// Its host range.
    host: u64,
    len: u64,
    /// Placed where nothing was (not `MAP_FIXED`): it replaced nothing.
    fresh: bool,
}

/// The address space's ranges, and the latest mapping kept apart from them
/// without their lock until anything else changes or reads them, so that a
/// mapping unmapped at once, as an allocator's often is, costs neither the
/// lock nor the set.
struct Space {
    ranges: Mutex<Ranges>,
    latest: crate::deferred::Deferred<Latest>,
    /// Whether any range was marked ([`Ranges::marks_any`]) as the lock was
    /// last let go: until one is, a mapping and its unmapping have nothing
    /// to look for in the sets but the guest's.
    marked: AtomicBool,
}

impl Space {
    const fn new() -> Space {
        Space {
            ranges: Mutex::new(Ranges::NONE),
            latest: crate::deferred::Deferred::new(Latest { host: 0, len: 0, fresh: false }),
            marked: AtomicBool::new(false),
        }
    }

    /// The ranges, the latest mapping among them.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn lock(&self) -> RangesHeld<'_> {
        let mut r = self.lock_as_they_are();
        if let Some(l) = self.latest.take() {
            add_range(&mut r.guest, l.host, l.len);
        }
        r
    }

    /// The ranges, the latest mapping still apart.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn lock_as_they_are(&self) -> RangesHeld<'_> {
        RangesHeld { space: self, ranges: self.ranges.lock().unwrap_or_else(|e| e.into_inner()) }
    }

    /// The guest mapped `latest`, a file view (`view`) or not: kept apart,
    /// without the lock where nothing is marked (a view among the marks,
    /// which it can replace), the one before it put in the set.
    fn mapped(&self, latest: Latest, view: bool) {
        if !view && !self.marked.load(Ordering::Acquire) && self.latest.put(latest) {
            return;
        }
        let mut r = self.lock();
        if view {
            ANY_VIEWS.store(true, std::sync::atomic::Ordering::SeqCst);
            add_range(&mut r.file_views, latest.host, latest.len);
        } else {
            remove_range(&mut r.file_views, latest.host, latest.len);
        }
        if !self.latest.put(latest) {
            add_range(&mut r.guest, latest.host, latest.len);
        }
    }

    /// The guest unmapped `len` bytes at host address `host` and guest
    /// address `guest`: forgotten in every set. The latest mapping, unmapped
    /// whole, never goes in; placed where nothing was, with nothing
    /// marked, it is in no set, and the lock is not taken. (`munmap` takes
    /// the latest mapping back first, to know the memory it unmaps:
    /// [`Space::take_latest`], [`Space::unmapped_after`].)
    #[cfg(all(test, target_os = "macos"))]
    fn unmapped(&self, host: u64, guest: u64, len: u64) {
        let taken = self.take_latest(host, len);
        self.unmapped_after(host, guest, len, taken);
    }

    /// The latest mapping taken back, without the lock, if it is `len`
    /// bytes at host address `host`, about to be unmapped whole: whether
    /// it was placed where nothing was ([`Latest::fresh`]). The range is
    /// then the guest's memory, all of it.
    fn take_latest(&self, host: u64, len: u64) -> Option<bool> {
        let mut fresh = false;
        let taken = self.latest.take_back(|l| {
            fresh = l.fresh;
            (l.host, l.len) == (host, len)
        });
        taken.then_some(fresh)
    }

    /// The guest unmapped `len` bytes at host address `host` and guest
    /// address `guest`, the latest mapping already taken back (`taken`, as
    /// [`Space::take_latest`] gave it): forgotten in every set; the latest
    /// mapping, placed where nothing was, with nothing marked, in none,
    /// and the lock not taken.
    fn unmapped_after(&self, host: u64, guest: u64, len: u64, taken: Option<bool>) {
        if taken == Some(true) && !self.marked.load(Ordering::Acquire) {
            return;
        }
        // (What it replaced goes all the same, as it would with it put in
        // and taken out.)
        let mut r = if taken.is_some() { self.lock_as_they_are() } else { self.lock() };
        r.forget(host, guest, len);
    }
}

/// The ranges, locked; whether any is marked published as the lock is let
/// go ([`Space::marked`]).
#[must_use = "dropped at once, it lets go at once"]
struct RangesHeld<'a> {
    space: &'a Space,
    ranges: std::sync::MutexGuard<'a, Ranges>,
}

impl std::ops::Deref for RangesHeld<'_> {
    type Target = Ranges;

    fn deref(&self) -> &Ranges {
        &self.ranges
    }
}

impl std::ops::DerefMut for RangesHeld<'_> {
    fn deref_mut(&mut self) -> &mut Ranges {
        &mut self.ranges
    }
}

impl Drop for RangesHeld<'_> {
    #[inline]
    fn drop(&mut self) {
        self.space.marked.store(self.ranges.marks_any(), Ordering::Release);
    }
}

/// This process's address space; a fork takes its lock with the others
/// ([`hold`]).
static SPACE: Space = Space::new();

/// The ranges, the latest mapping among them.
fn lock_ranges() -> RangesHeld<'static> {
    SPACE.lock()
}

/// Every range of guest memory, `start -> end`.
pub fn guest_ranges() -> BTreeMap<u64, u64> {
    lock_ranges().guest.clone()
}

/// Take the guest memory ranges of the parent, in a fork child that has
/// mapped them.
pub fn set_guest_ranges(ranges: BTreeMap<u64, u64>) {
    lock_ranges().guest = ranges;
}

/// Record `[addr, addr + len)` as guest memory.
pub fn track(addr: u64, len: u64) {
    add_range(&mut lock_ranges().guest, addr, len);
}

/// Forget `[addr, addr + len)` (the guest unmapped it).
pub fn untrack(addr: u64, len: u64) {
    remove_range(&mut lock_ranges().guest, addr, len);
}

/// Add `[addr, addr + len)` to a set of ranges `start -> end`, in place of
/// what it overlaps. Ranges that touch are left apart: a mapping is added
/// and later removed whole, one entry each time, where merged ranges would
/// be cut apart again.
fn add_range(maps: &mut BTreeMap<u64, u64>, addr: u64, len: u64) {
    if len == 0 {
        return;
    }
    remove_range(maps, addr, len);
    maps.insert(addr, addr.saturating_add(len));
}

/// Remove `[addr, addr + len)` from a set of ranges, splitting any range it
/// covers part of.
fn remove_range(maps: &mut BTreeMap<u64, u64>, addr: u64, len: u64) {
    if len == 0 || maps.is_empty() {
        return;
    }
    let end = addr.saturating_add(len);
    // Most often nothing overlaps the range, or it is one of the set,
    // whole (a mapping unmapped as it was made): one look, at the last
    // range that starts before its end.
    match maps.range(..end).next_back() {
        Some((&s, &e)) if e > addr => {
            if (s, e) == (addr, end) {
                maps.remove(&s);
                return;
            }
        }
        _ => return,
    }
    // From the last range that overlaps down to the first: what is put
    // back of one is outside the range, and not taken again.
    while let Some((&s, &e)) = maps.range(..end).next_back().filter(|&(_, &e)| e > addr) {
        maps.remove(&s);
        if s < addr {
            maps.insert(s, addr);
        }
        if e > end {
            maps.insert(end, e);
        }
    }
}

/// The guest memory ranges, in address order, those that touch merged.
pub fn tracked() -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (&s, &e) in &lock_ranges().guest {
        match out.last_mut() {
            Some((start, len)) if *start + *len == s => *len = e - *start,
            _ => out.push((s, e - s)),
        }
    }
    out
}

/// Whether any of guest range `[start, end)` is `MADV_HWPOISON` poisoned.
#[cfg(target_os = "macos")]
fn any_poisoned(start: u64, end: u64) -> bool {
    let r = lock_ranges();
    !r.poisoned.is_empty() && r.poisoned.range(..end).next_back().is_some_and(|(_, &e)| e > start)
}

/// The pieces of the ranges of `set` within `[start, end)`. The ranges of
/// a set do not overlap ([`add_range`]), so those within it
/// are found from its end down, as far as the first that ends at or below
/// its start: as many looks as there are pieces, whatever the set holds
/// below. Most often there are none or one, held with no allocation.
fn pieces_of(set: &BTreeMap<u64, u64>, start: u64, end: u64) -> Pieces {
    let mut down = set
        .range(..end)
        .rev()
        .take_while(|&(_, &e)| e > start)
        .map(|(&s, &e)| (s.max(start), e.min(end)));
    let Some(last) = down.next() else { return Pieces::One(None) };
    let Some(before) = down.next() else { return Pieces::One(Some(last)) };
    let mut all: Vec<(u64, u64)> = [last, before].into_iter().chain(down).collect();
    all.reverse();
    Pieces::Many(all)
}

/// Pieces of a set of ranges within a range ([`pieces_of`]), in address
/// order: none or one held in place, more in a vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Pieces {
    One(Option<(u64, u64)>),
    Many(Vec<(u64, u64)>),
}

impl Pieces {
    /// They, as a slice.
    pub(crate) fn as_slice(&self) -> &[(u64, u64)] {
        match self {
            Pieces::One(one) => one.as_slice(),
            Pieces::Many(v) => v,
        }
    }

    /// They, as a vector.
    pub(crate) fn into_vec(self) -> Vec<(u64, u64)> {
        match self {
            Pieces::One(one) => one.into_iter().collect(),
            Pieces::Many(v) => v,
        }
    }
}

impl IntoIterator for Pieces {
    type Item = (u64, u64);
    type IntoIter =
        std::iter::Chain<std::option::IntoIter<(u64, u64)>, std::vec::IntoIter<(u64, u64)>>;

    fn into_iter(self) -> Self::IntoIter {
        match self {
            Pieces::One(one) => one.into_iter().chain(Vec::new()),
            Pieces::Many(v) => None.into_iter().chain(v),
        }
    }
}

/// Whether guest address `addr` is in memory `MADV_HWPOISON` poisoned.
pub fn poisoned(addr: u64) -> bool {
    lock_ranges().poisoned.range(..=addr).next_back().is_some_and(|(_, &end)| addr < end)
}

/// Whether guest address `addr` is in memory given `MADV_DONTDUMP`.
pub fn dont_dump(addr: u64) -> bool {
    lock_ranges().dont_dump.range(..=addr).next_back().is_some_and(|(_, &end)| addr < end)
}

/// Zero guest memory `[start, start + len)` in place, made writable for
/// the moment if it is not.
fn zero_guest(start: u64, len: u64) {
    let host = crate::uaccess::g2h(start);
    let prot = region_prot(host);
    // SAFETY: [guest] guest memory, made writable for the zeroing and given
    // back its protection.
    unsafe {
        let p = host as *mut libc::c_void;
        if prot & libc::PROT_WRITE == 0 {
            libc::mprotect(p, len as usize, libc::PROT_READ | libc::PROT_WRITE);
        }
        std::ptr::write_bytes(host as *mut u8, 0, len as usize);
        if prot & libc::PROT_WRITE == 0 {
            libc::mprotect(p, len as usize, prot);
        }
    }
}

/// Linux's arm64 default `vm.mmap_min_addr`.
pub const MMAP_MIN_ADDR: u64 = 65536;

/// `vm.mmap_min_addr` ([`Platform::mmap_min_addr`]), set as the kernel is
/// made.
static MMAP_MIN: AtomicU64 = AtomicU64::new(MMAP_MIN_ADDR);

/// Set `vm.mmap_min_addr`.
pub fn set_mmap_min_addr(addr: u64) {
    MMAP_MIN.store(addr, Ordering::Relaxed);
}

/// `vm.mmap_min_addr`: the lowest address a mapping can be made at
/// without `CAP_SYS_RAWIO`. Linux's default, or the backend's lowest
/// (4 GiB natively, which macOS reserves on arm64).
pub fn mmap_min_addr() -> u64 {
    MMAP_MIN.load(Ordering::Relaxed)
}

impl<P: Platform> Kernel<P> {
    /// In a fork child (not one sharing the memory): the ranges given
    /// `MADV_DONTFORK` are not its, as Linux maps nothing there in the
    /// child. (The host's own `VM_INHERIT_NONE` would do the same, but
    /// fwe reads a region's inheritance to tell private memory from
    /// shared.)
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub fn unmap_dont_fork(&mut self) {
        let ranges: Vec<(u64, u64)> =
            lock_ranges().dont_fork.iter().map(|(&a, &e)| (a, e - a)).collect();
        for (addr, len) in ranges {
            self.sys_munmap(addr, len);
        }
    }
}

/// In a fork child: the ranges given `MADV_WIPEONFORK` are zero, as Linux
/// gives the child new memory there. They are zeroed in place, the
/// mappings left as they are (a backend can map the memory itself),
/// writable for the moment if they are not.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn forked_child() {
    // Kept as start and end.
    let ranges: Vec<(u64, u64)> =
        lock_ranges().wipe_on_fork.iter().map(|(&a, &e)| (a, e - a)).collect();
    for (addr, len) in ranges {
        let prot = region_prot(addr);
        // SAFETY: [ffi] memory of the process's own that it mapped, made
        // writable for the zeroing and given back its protection.
        unsafe {
            let p = addr as *mut libc::c_void;
            if prot & libc::PROT_WRITE == 0 {
                libc::mprotect(p, len as usize, libc::PROT_READ | libc::PROT_WRITE);
            }
            std::ptr::write_bytes(addr as *mut u8, 0, len as usize);
            if prot & libc::PROT_WRITE == 0 {
                libc::mprotect(p, len as usize, prot);
            }
        }
    }
}

/// Calls that change mappings or protections, each counted as it starts
/// and as it ends: a thread whose access faulted, but which the page's
/// protection now allows, can tell whether another thread changed it
/// meanwhile (the access is then tried again) from a fault that stands.
static PROTECTION_CHANGES: AtomicU64 = AtomicU64::new(0);

/// See [`PROTECTION_CHANGES`].
pub fn count_protection_change() {
    PROTECTION_CHANGES.fetch_add(1, Ordering::SeqCst);
}

/// See [`PROTECTION_CHANGES`]. Async-signal-safe.
pub fn protection_changes() -> u64 {
    PROTECTION_CHANGES.load(Ordering::SeqCst)
}

/// The guest's address space size ([`Platform::task_size`]), set as the
/// kernel is made.
static TASK_SIZE: AtomicU64 = AtomicU64::new(1 << 47);

/// Set the guest's address space size.
pub fn set_task_size(size: u64) {
    TASK_SIZE.store(size, Ordering::Relaxed);
}

/// The guest's address space size (Linux's `TASK_SIZE`).
pub fn task_size() -> u64 {
    TASK_SIZE.load(Ordering::Relaxed)
}

/// The host's page size.
pub fn host_page_size() -> u64 {
    // Read once (0: not yet); every thread reads the same value.
    static SIZE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let size = SIZE.load(std::sync::atomic::Ordering::Relaxed);
    if size != 0 {
        return size;
    }
    let size = crate::host::sys::sysconf(libc::_SC_PAGESIZE).max(4096) as u64;
    SIZE.store(size, std::sync::atomic::Ordering::Relaxed);
    size
}

/// The host protection of the memory at host address `addr`.
pub fn host_prot_at(addr: u64) -> libc::c_int {
    region_prot(addr)
}

fn region_prot(addr: u64) -> libc::c_int {
    #[cfg(target_os = "macos")]
    {
        region::protection(addr).unwrap_or(libc::PROT_READ | libc::PROT_WRITE)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = addr;
        libc::PROT_READ | libc::PROT_WRITE
    }
}

/// Whether a file view was ever made: until one is, a write for the guest
/// takes no lock to look for one.
static ANY_VIEWS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Both `PROT_WRITE` and `PROT_EXEC`.
fn wants_write_exec(prot: u64) -> bool {
    prot & (mman::PROT_WRITE | mman::PROT_EXEC) == mman::PROT_WRITE | mman::PROT_EXEC
}

/// Unmap all guest memory (the old program, at `execve`).
pub fn release_guest_memory() {
    let ranges = {
        let mut r = lock_ranges();
        let guest = std::mem::take(&mut r.guest);
        *r = Ranges::NONE;
        guest
    };
    crate::maps::clear();
    for (start, end) in ranges {
        // SAFETY: [guest] only guest memory is tracked, and the old program is
        // discarded; fwe runs on its own stacks.
        unsafe { crate::room::unmap(start, end - start) };
    }
}

/// The memory fwe mapped for the guest that `record` does not have (code
/// stubs, a guard page), as `(start, end, Linux prot)` by the host's
/// protections: the native backend's, whose guest addresses are host
/// addresses (the VM's guest memory is not tracked here). Only the parts
/// of the tracked ranges the record leaves are looked at, region by
/// region: the rest is the record's, and a program's thousands of
/// mappings would be as many host calls a read of its `maps`.
#[cfg(target_os = "macos")]
pub(crate) fn host_guest_memory(record: &crate::maps::Record) -> Vec<(u64, u64, u64)> {
    let mut out = Vec::new();
    let gaps = tracked().into_iter().flat_map(|(start, len)| record.unrecorded(start, start + len));
    for (start, end) in gaps {
        let mut at = start;
        while at < end {
            let Some(r) = region::query(at) else { break };
            if r.start >= end {
                break;
            }
            let (lo, hi) = (r.start.max(at), (r.start + r.size).min(end));
            let mut prot = 0;
            for (host, linux) in [
                (libc::PROT_READ, mman::PROT_READ),
                (libc::PROT_WRITE, mman::PROT_WRITE),
                (libc::PROT_EXEC, mman::PROT_EXEC),
            ] {
                if r.protection & host != 0 {
                    prot |= linux;
                }
            }
            out.push((lo, hi, prot));
            at = hi;
        }
    }
    out
}

/// No backend runs guests on other hosts (the kernel's unit tests do).
#[cfg(not(target_os = "macos"))]
pub(crate) fn host_guest_memory(_record: &crate::maps::Record) -> Vec<(u64, u64, u64)> {
    Vec::new()
}

/// The memory regions of host process `pid` over its host range `[start,
/// end)`, as `(start, end, Linux prot, bytes resident)`, cut to the range.
/// The host counts a region's resident pages, not which they are: a part
/// of a larger region is counted as resident up to what the region has in
/// memory.
#[cfg(target_os = "macos")]
pub(crate) fn regions_of(pid: i32, start: u64, end: u64) -> Vec<(u64, u64, u64, u64)> {
    /// `struct proc_regioninfo` (`sys/proc_info.h`).
    #[repr(C)]
    #[derive(Default)]
    struct RegionInfo {
        protection: u32,
        max_protection: u32,
        inheritance: u32,
        flags: u32,
        offset: u64,
        behavior: u32,
        user_wired_count: u32,
        user_tag: u32,
        pages_resident: u32,
        pages_shared_now_private: u32,
        pages_swapped_out: u32,
        pages_dirtied: u32,
        ref_count: u32,
        shadow_depth: u32,
        share_mode: u32,
        private_pages_resident: u32,
        shared_pages_resident: u32,
        obj_id: u32,
        depth: u32,
        address: u64,
        size: u64,
    }
    const _: () =
        assert!(size_of::<RegionInfo>() == 96 && std::mem::offset_of!(RegionInfo, address) == 80);
    const PROC_PIDREGIONINFO: libc::c_int = 7;
    let page = crate::host::sys::sysconf(libc::_SC_PAGESIZE).max(4096) as u64;
    let mut out = Vec::new();
    let mut at = start;
    while at < end {
        let mut r = RegionInfo::default();
        let size = std::mem::size_of::<RegionInfo>() as libc::c_int;
        // SAFETY: [ffi] a valid out-buffer of `size` bytes.
        let n = unsafe {
            libc::proc_pidinfo(
                pid,
                PROC_PIDREGIONINFO,
                at,
                (&mut r as *mut RegionInfo).cast(),
                size,
            )
        };
        if n != size || r.size == 0 || r.address >= end {
            break;
        }
        let (lo, hi) = (r.address.max(at), (r.address + r.size).min(end));
        if hi <= lo {
            break;
        }
        let mut prot = 0;
        for (host, linux) in [
            (libc::PROT_READ as u32, mman::PROT_READ),
            (libc::PROT_WRITE as u32, mman::PROT_WRITE),
            (libc::PROT_EXEC as u32, mman::PROT_EXEC),
        ] {
            if r.protection & host != 0 {
                prot |= linux;
            }
        }
        // Exact where the region is the range; where it is larger, as much
        // of the range as the region has in memory (the host counts a
        // region's pages, not which they are).
        let resident = (r.pages_resident as u64).saturating_mul(page);
        out.push((lo, hi, prot, resident.min(hi - lo)));
        at = hi;
    }
    out
}

/// Another host than macOS has no fwe processes to ask about.
#[cfg(not(target_os = "macos"))]
pub(crate) fn regions_of(_pid: i32, _start: u64, _end: u64) -> Vec<(u64, u64, u64, u64)> {
    Vec::new()
}

/// The mappings of host process `pid` (this one's, or another fwe
/// process's as it published them), with the memory fwe mapped for its
/// guest, the record, and how many bytes of a range of it are resident.
pub(crate) struct MapsView {
    pub areas: Vec<crate::vmas::Piece<crate::maps::Area>>,
    pub record: crate::maps::Record,
    pub page: u64,
    /// The guest ranges the host keeps ([`kept_guest`]).
    kept: Vec<(u64, u64)>,
    other: Option<(crate::ids::HostPid, crate::maps::Published)>,
}

/// The guest ranges whose host memory the host keeps (`kept`, host ranges,
/// [`crate::room::kept`]): a guest address is its own host address but
/// where a translation backs it elsewhere (`translations`, as
/// [`crate::uaccess::translations`] gives them), whose range is the
/// guest's to map.
fn kept_guest(kept: &[(u64, u64)], translations: &[(u64, u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for &(start, end) in kept {
        let mut at = start;
        let mut cuts: Vec<(u64, u64)> = translations
            .iter()
            .map(|&(g, l, _)| (g, g.saturating_add(l)))
            .filter(|&(g, e)| g < end && e > start)
            .collect();
        cuts.sort_unstable();
        for (g, e) in cuts {
            if g > at {
                out.push((at, g));
            }
            at = at.max(e);
        }
        if at < end {
            out.push((at, end));
        }
    }
    out
}

impl MapsView {
    pub(crate) fn of(pid: crate::ids::HostPid) -> Option<MapsView> {
        if pid == crate::host::pid() {
            // (The tracked ranges are copied out under their lock, then the
            // record under its own: neither is held taking the other.)
            let record = crate::maps::record().clone();
            let kept =
                kept_guest(&crate::room::kept(mmap_min_addr()), &crate::uaccess::translations());
            let mut extra = host_guest_memory(&record);
            extra.extend(kept.iter().map(|&(s, e)| (s, e, 0)));
            let areas = record.with_extra(&extra);
            let page = crate::maps::page_size();
            return Some(MapsView { areas, record, page, kept, other: None });
        }
        let p = crate::maps::of_process(pid)?;
        let kept = kept_guest(&p.kept, &p.translations);
        let extra: Vec<(u64, u64, u64)> = p
            .tracked
            .iter()
            .flat_map(|&(s, l)| regions_of(pid.get(), s, s + l))
            .map(|(lo, hi, prot, _)| (lo, hi, prot))
            .chain(kept.iter().map(|&(s, e)| (s, e, 0)))
            .collect();
        let areas = p.record.with_extra(&extra);
        Some(MapsView {
            areas,
            record: p.record.clone(),
            page: p.page,
            kept,
            other: Some((pid, p)),
        })
    }

    /// Bytes of guest range `[start, end)` resident.
    pub(crate) fn resident(&self, start: u64, end: u64) -> u64 {
        // What the host keeps holds none of the guest's memory (and is not
        // asked about page by page: it spans TiBs): only the parts of the
        // range outside it are, an area listed being a kept range and a
        // guest mapping beside it alike.
        let mut cuts: Vec<(u64, u64)> =
            self.kept.iter().copied().filter(|&(s, e)| s < end && e > start).collect();
        if !cuts.is_empty() {
            cuts.sort_unstable();
            let mut total = 0;
            let mut at = start;
            for (s, e) in cuts.into_iter().chain([(end, end)]) {
                if s > at {
                    total += self.resident_of(at, s.min(end));
                }
                at = at.max(e);
            }
            return total;
        }
        self.resident_of(start, end)
    }

    /// Bytes of guest range `[start, end)`, none of it kept, resident.
    fn resident_of(&self, start: u64, end: u64) -> u64 {
        match &self.other {
            None => resident(start, end),
            Some((pid, p)) => {
                let host = p.host_of(start);
                regions_of(pid.get(), host, host + (end - start)).iter().map(|r| r.3).sum()
            }
        }
    }

    /// The listing (`/proc/<pid>/maps`, or with `smaps` `smaps`).
    pub(crate) fn render(&self, smaps: bool) -> Vec<u8> {
        let usage = |s: u64, e: u64| crate::maps::Usage { resident: self.resident(s, e) };
        crate::maps::render(&self.areas, &self.record.exe(), self.page, smaps.then_some(&usage))
    }
}

/// How many bytes of guest memory `[start, end)` are in memory, by the
/// host's pages.
pub(crate) fn resident(start: u64, end: u64) -> u64 {
    let page = crate::host::sys::sysconf(libc::_SC_PAGESIZE).max(4096) as u64;
    let mut total = 0;
    let mut at = start;
    while at < end {
        let host = crate::uaccess::g2h(at) & !(page - 1);
        let next = ((at & !(page - 1)) + page).min(end);
        let mut byte = 0u8;
        // SAFETY: [ffi] one byte of residency for one host page; a page not
        // mapped fails, and nothing else changes.
        let ok = unsafe {
            libc::mincore(host as *mut libc::c_void, page as usize, (&mut byte as *mut u8).cast())
        } == 0;
        if ok && byte & 1 != 0 {
            total += next - at;
        }
        at = next;
    }
    total
}

/// Run `f` holding the tracking lock (see [`crate::fork_locked`]).
pub(crate) fn hold<R>(f: impl FnOnce() -> R) -> R {
    let _g = lock_ranges();
    f()
}

impl Brk {
    /// Default size of the reservation.
    pub const RESERVATION: u64 = 1 << 30;

    /// Reserve up to `size` bytes of address space at page-aligned
    /// `start`, held as a place never itself accessible
    /// ([`crate::host::Kept::Held`]), the break's pages mapped over it as
    /// it grows: as much of it as is free, halving the size while
    /// something the host mapped is in the way (the break grows up to the
    /// next mapping, as on Linux).
    ///
    /// If none is free the break cannot grow; allocators then fall back to
    /// `mmap`, as they do on Linux when `brk` fails.
    pub fn reserve(start: u64, size: u64) -> Brk {
        let mut size = size;
        while size >= 1 << 16 {
            match crate::host::reserve_fixed(start, size, crate::host::Kept::Held) {
                Ok(()) => {
                    track(start, size);
                    return Brk { start, current: start, limit: start + size };
                }
                Err(crate::host::ReserveError::Occupied) => size /= 2,
                Err(_) => break,
            }
        }
        Brk { start, current: start, limit: start }
    }
}

/// Map anonymous memory at a fixed address, replacing what is there.
fn map_fixed_anon(addr: u64, len: u64, prot: libc::c_int) -> bool {
    // SAFETY: [guest] callers only pass ranges owned by the guest.
    let p = unsafe {
        libc::mmap(
            addr as *mut libc::c_void,
            len as usize,
            prot,
            libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
            -1,
            0,
        )
    };
    p != libc::MAP_FAILED
}

/// The pieces of host range `[host, host + len)` that are guest memory
/// ([`Ranges::guest`]), in address order.
fn guest_pieces(host: u64, len: u64) -> Pieces {
    pieces_of(&lock_ranges().guest, host, host.saturating_add(len))
}

/// [`guest_pieces`], for the tests of other modules.
#[cfg(test)]
pub(crate) fn tests_guest_pieces(host: u64, len: u64) -> Vec<(u64, u64)> {
    guest_pieces(host, len).into_vec()
}

/// Whether any of host range `[host, host + len)` is host memory that is
/// not the guest's: fwe's own, which no guest call maps over (to the
/// guest, that place is taken), or the low 4 GiB macOS keeps on arm64,
/// below every mapping a process can make there.
fn foreign(host: u64, len: u64) -> bool {
    #[cfg(target_os = "macos")]
    if host < crate::room::floor() {
        return true;
    }
    let end = host.saturating_add(len);
    let mut at = host;
    for (s, e) in guest_pieces(host, len).into_iter().chain([(end, end)]) {
        if s > at && host_any_mapped(at, s - at) {
            return true;
        }
        at = at.max(e);
    }
    false
}

/// What the host has in `[host, host + len)` (guest `[addr, addr + len)`)
/// besides the guest's mappings, for a trace: each piece, its memory tag, and each memory object behind
/// it (Mach's id, share mode, whether a file backs it); then what the
/// guest's record holds there, and the address space's group: memory a
/// member adopted from another without its record would show so.
fn host_occupants(addr: u64, host: u64, len: u64) -> String {
    #[cfg(target_os = "macos")]
    if host < crate::room::floor() {
        return format!("below {:#x}, which macOS keeps", crate::room::floor());
    }
    let end = host.saturating_add(len);
    let mut gaps = Vec::new();
    let mut at = host;
    for (s, e) in guest_pieces(host, len).into_iter().chain([(end, end)]) {
        if s > at {
            gaps.push((at, s));
        }
        at = at.max(e);
    }
    let mut out = Vec::new();
    for (s, e) in gaps {
        #[cfg(target_os = "macos")]
        for (a, b, tag) in crate::room::others_in(s, e - s) {
            let objects: Vec<String> = region::objects(a, b - a)
                .iter()
                .map(|o| {
                    let file = if o.file_backed { " file" } else { "" };
                    format!("object {:#x} share {}{file}", o.id, o.share_mode)
                })
                .collect();
            // The whole region, past the range asked for, its protections,
            // and whether the host had it as the room was taken.
            let whole = region::query(a).map_or(String::new(), |r| {
                format!(
                    " (region {:#x}..{:#x} prot {} max {})",
                    r.start,
                    r.start + r.size,
                    r.protection,
                    r.max_protection
                )
            });
            let before = if crate::room::the_hosts_before(a, b - a) {
                ", the host's before the room"
            } else {
                ""
            };
            out.push(format!("{a:#x}..{b:#x} tag {tag}{whole}{before}: {}", objects.join(", ")));
        }
        #[cfg(not(target_os = "macos"))]
        out.push(format!("{s:#x}..{e:#x}"));
    }
    let recorded = crate::maps::record().areas_in(addr, addr.saturating_add(len)).len();
    format!(
        "{}; the record has {recorded} mappings there; group {:#x}",
        out.join(", "),
        crate::mmgroup::group()
    )
}

/// The first guest address of `[start, start + len)` that no mapping of
/// the guest's covers (Linux's view: its `vma`s), if any.
fn first_hole(start: u64, len: u64) -> Option<u64> {
    let end = start.saturating_add(len);
    let mut at = start;
    for p in crate::maps::record().areas_in(start, end) {
        if p.start > at {
            return Some(at);
        }
        at = at.max(p.end);
    }
    (at < end).then_some(at)
}

/// Whether any of guest range `[start, start + len)` is mapped (what
/// `shmat` without `SHM_REMAP` refuses to map over).
pub(crate) fn any_mapped(start: u64, len: u64) -> bool {
    host_any_mapped(crate::uaccess::g2h(start), len)
}

/// Whether any of host range `[host, host + len)` is mapped: the guest's
/// room ([`crate::room`]) is not.
fn host_any_mapped(host: u64, len: u64) -> bool {
    #[cfg(target_os = "macos")]
    {
        crate::room::taken(host, len)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let page = crate::host::sys::sysconf(libc::_SC_PAGESIZE).max(4096) as u64;
        let mut at = host & !(page - 1);
        let mut byte = 0u8;
        while at < host.saturating_add(len) {
            // SAFETY: [ffi] one byte of residency for one page.
            if unsafe {
                libc::mincore(at as *mut libc::c_void, page as usize, (&mut byte as *mut u8).cast())
            } == 0
            {
                return true;
            }
            at += page;
        }
        false
    }
}

/// Whether all of guest range `[start, start + len)` is mapped.
pub(crate) fn mapped(start: u64, len: u64) -> bool {
    // A backend that knows the guest's memory says (the VM's); the host
    // knows what it has mapped.
    if !crate::uaccess::valid(start, len, false) {
        return false;
    }
    host_mapped(crate::uaccess::g2h(start), len)
}

/// Whether all of host range `[host, host + len)` is mapped, as Mach's
/// regions say (`mincore` does not fail for a hole on macOS).
#[cfg(target_os = "macos")]
pub(crate) fn host_mapped(host: u64, len: u64) -> bool {
    let end = host.saturating_add(len);
    let mut at = host;
    while at < end {
        match region::query(at) {
            // (The guest's room is unmapped space to it.)
            Some(r) if r.start <= at && r.tag != crate::room::TAG => at = r.start + r.size,
            _ => return false,
        }
    }
    true
}

/// Whether all of host range `[host, host + len)` is mapped: `mincore`
/// fails with `ENOMEM` for a hole, and has no other effect.
#[cfg(not(target_os = "macos"))]
pub(crate) fn host_mapped(host: u64, len: u64) -> bool {
    let page = crate::host::sys::sysconf(libc::_SC_PAGESIZE).max(4096) as u64;
    let mut vec = [0u8; 4096];
    let end = host.saturating_add(len);
    let mut at = host & !(page - 1);
    while at < end {
        let n = (end - at).min(vec.len() as u64 * page);
        // SAFETY: [ffi] `vec` has room for one byte per page of `n` bytes.
        if unsafe { libc::mincore(at as *mut libc::c_void, n as usize, vec.as_mut_ptr().cast()) }
            != 0
        {
            return false;
        }
        at += n;
    }
    true
}

/// The range of a `madvise` call, checked: whether it has a hole, and the
/// mappings in it.
struct Checked {
    hole: bool,
    areas: Vec<Piece<Area>>,
}

/// A piece of the memory `MADV_DONTNEED` is given, at host addresses:
/// `fresh` is the host protection of private anonymous memory, which
/// reads back as zero afterwards; `None` for memory with other backing.
pub(crate) struct Discard {
    host: u64,
    len: u64,
    #[cfg(target_os = "macos")]
    fresh: Option<libc::c_int>,
}

/// `MADV_DONTNEED` on a Linux host is the real thing.
#[cfg(not(target_os = "macos"))]
fn dontneed(pieces: impl IntoIterator<Item = Discard>) -> i64 {
    for d in pieces {
        // SAFETY: [guest] advisory call on guest memory.
        let r = ret(unsafe {
            libc::madvise(d.host as *mut libc::c_void, d.len as usize, libc::MADV_DONTNEED)
        });
        if r < 0 {
            return r;
        }
    }
    0
}

/// `MADV_DONTNEED`: Linux zero-fills private anonymous pages on their next
/// touch, and drops shared or file-backed pages to be refilled from their
/// backing. macOS's own `MADV_DONTNEED` keeps the contents, so each private
/// anonymous piece is replaced with a fresh mapping of its protection
/// (which gives the memory back, as Linux does). Memory with other backing
/// is left alone: replacing it would sever the sharing or the file, and
/// host `MADV_FREE` could lose shared data. (A private file mapping
/// therefore keeps its modified pages, where Linux would restore the
/// file's.)
#[cfg(target_os = "macos")]
fn dontneed(pieces: impl IntoIterator<Item = Discard>) -> i64 {
    for d in pieces {
        if let Some(prot) = d.fresh
            && !map_fixed_anon(d.host, d.len, prot)
        {
            return last_error();
        }
    }
    0
}

/// What backs a range of the host address space, from Mach.
#[cfg(target_os = "macos")]
pub mod region {
    use std::os::raw::{c_int, c_uchar, c_uint, c_ushort};

    /// `vm_region_basic_info_64`, laid out as `<mach/vm_region.h>` lays
    /// it out (`#pragma pack(4)`: `offset` at byte 20).
    #[repr(C, packed(4))]
    #[derive(Debug, Default, Clone, Copy)]
    struct BasicInfo {
        protection: c_int,
        max_protection: c_int,
        inheritance: c_uint,
        shared: c_uint,
        reserved: c_uint,
        offset: u64,
        behavior: c_int,
        user_wired_count: c_ushort,
    }
    const _: () = assert!(size_of::<BasicInfo>() == 36);

    /// `vm_region_submap_short_info_64` (`#pragma pack(4)`): what a region
    /// is, its memory tag and pager among it, told from its map entry and
    /// object alone. (`VM_REGION_EXTENDED_INFO` tells the same and counts
    /// the region's pages besides, looking up every page of its range: a
    /// second or more for a region of hundreds of GiB.)
    #[repr(C, packed(4))]
    #[derive(Debug, Default, Clone, Copy)]
    struct ShortInfo {
        protection: c_int,
        max_protection: c_int,
        inheritance: c_uint,
        offset: u64,
        user_tag: c_uint,
        ref_count: c_uint,
        shadow_depth: c_ushort,
        external_pager: c_uchar,
        share_mode: c_uchar,
        is_submap: c_uint,
        behavior: c_int,
        object_id: c_uint,
        user_wired_count: c_ushort,
    }
    const _: () = assert!(size_of::<ShortInfo>() == 48);

    /// `vm_region_top_info`.
    #[repr(C)]
    #[derive(Debug, Default, Clone, Copy)]
    struct TopInfo {
        obj_id: c_uint,
        ref_count: c_uint,
        private_pages_resident: c_uint,
        shared_pages_resident: c_uint,
        share_mode: c_uchar,
    }
    const _: () = assert!(size_of::<TopInfo>() == 20);

    const VM_REGION_BASIC_INFO_64: c_int = 9;
    const VM_REGION_TOP_INFO: c_int = 12;
    /// `VM_INHERIT_COPY`: what a `MAP_PRIVATE` mapping gets; `MAP_SHARED`
    /// mappings inherit by sharing (`VM_INHERIT_SHARE`, 0).
    const VM_INHERIT_COPY: c_uint = 1;
    const VM_INHERIT_SHARE: c_uint = 0;

    unsafe extern "C" {
        fn minherit(addr: *mut libc::c_void, len: usize, inherit: c_int) -> c_int;
        /// This task's port (`mach_task_self()` is a macro over it).
        static mach_task_self_: libc::mach_port_t;
        fn mach_vm_region(
            task: libc::mach_port_t,
            address: *mut u64,
            size: *mut u64,
            flavor: c_int,
            info: *mut c_int,
            count: *mut u32,
            object_name: *mut libc::mach_port_t,
        ) -> libc::kern_return_t;
        fn mach_vm_region_recurse(
            task: libc::mach_port_t,
            address: *mut u64,
            size: *mut u64,
            depth: *mut c_uint,
            info: *mut c_int,
            count: *mut u32,
        ) -> libc::kern_return_t;
    }

    /// One query for `flavor` at `addr`, into a `T`-shaped info record.
    fn query_flavor<T: Default>(addr: u64, flavor: c_int) -> Option<(u64, u64, T)> {
        // SAFETY: [ffi] this task's own port.
        query_flavor_in(unsafe { mach_task_self_ }, addr, flavor)
    }

    /// [`query_flavor`] in task `task`'s address space.
    fn query_flavor_in<T: Default>(
        task: libc::mach_port_t,
        addr: u64,
        flavor: c_int,
    ) -> Option<(u64, u64, T)> {
        let mut start = addr;
        let mut size = 0u64;
        let mut info = T::default();
        let mut count = (size_of::<T>() / size_of::<c_int>()) as u32;
        let mut name: libc::mach_port_t = 0;
        // SAFETY: [ffi] querying a task's address space with valid
        // out-parameters; `count` bounds what the kernel writes into `info`.
        let kr = unsafe {
            mach_vm_region(
                task,
                &mut start,
                &mut size,
                flavor,
                (&mut info as *mut T).cast(),
                &mut count,
                &mut name,
            )
        };
        (kr == 0).then_some((start, size, info))
    }

    /// The region of task `task` containing `addr`, or the next one above
    /// it, as its map entry tells it ([`ShortInfo`]): a submap (the shared
    /// cache) as one region, not looked into.
    fn short_in(task: libc::mach_port_t, addr: u64) -> Option<(u64, u64, ShortInfo)> {
        let mut start = addr;
        let mut size = 0u64;
        let mut depth: c_uint = 0;
        let mut info = ShortInfo::default();
        let mut count = (size_of::<ShortInfo>() / size_of::<c_int>()) as u32;
        // SAFETY: [ffi] querying a task's address space with valid
        // out-parameters; `count` bounds what the kernel writes into `info`.
        let kr = unsafe {
            mach_vm_region_recurse(
                task,
                &mut start,
                &mut size,
                &mut depth,
                (&mut info as *mut ShortInfo).cast(),
                &mut count,
            )
        };
        (kr == 0).then_some((start, size, info))
    }

    /// The regions of task `task` (a port this process holds a send right
    /// to) in `[start, start + len)`, as `(start, end, protection, shared)`
    /// (`shared`: a fork shares it, as a `MAP_SHARED` mapping), each
    /// clipped to the range.
    pub fn regions_of(
        task: libc::mach_port_t,
        start: u64,
        len: u64,
    ) -> Vec<(u64, u64, c_int, bool)> {
        let end = start.saturating_add(len);
        let mut at = start;
        let mut out = Vec::new();
        while at < end {
            let Some((s, size, b)) =
                query_flavor_in::<BasicInfo>(task, at, VM_REGION_BASIC_INFO_64)
            else {
                break;
            };
            if s >= end {
                break;
            }
            let shared = b.inheritance == VM_INHERIT_SHARE;
            out.push((s.max(at), (s + size).min(end), b.protection, shared));
            at = s + size;
        }
        out
    }

    /// The region containing `addr`, or the next one above it.
    #[derive(Debug, Clone, Copy)]
    pub struct Region {
        pub start: u64,
        pub size: u64,
        pub protection: c_int,
        /// The most `protection` can become.
        pub max_protection: c_int,
        /// A file (an external pager) backs the region.
        pub file_backed: bool,
        /// The mapping is `MAP_PRIVATE` (inherits by copy). A `MAP_SHARED`
        /// anonymous mapping with a single reference looks private in every
        /// other respect, so this is what tells them apart.
        pub private: bool,
        /// Its memory tag (`vmmap`'s "Memory Tag"): [`crate::room::TAG`]
        /// for the guest's room.
        pub tag: u32,
    }

    impl Region {
        /// The mapping is `MAP_PRIVATE`: a child gets a copy, not a share.
        pub fn private(&self) -> bool {
            self.private
        }

        /// Private anonymous memory: what Linux zero-fills on `MADV_DONTNEED`.
        pub fn private_anonymous(&self) -> bool {
            self.private && !self.file_backed
        }
    }

    /// A region's memory ([`objects`]).
    #[derive(Debug, Clone, Copy)]
    pub struct Object {
        pub start: u64,
        pub end: u64,
        /// Mach's id of its memory object (0 for none yet: anonymous
        /// memory never touched), the same in every task that maps it.
        pub id: u32,
        /// Mach's share mode (`SM_*`) as `VM_REGION_TOP_INFO` tells it: a
        /// named entry mapped once is private (`SM_PRIVATE`).
        pub share_mode: u8,
        /// A file (an external pager) backs it.
        pub file_backed: bool,
    }

    /// The parts of `ranges` (`(start, len)` pairs) mapped `MAP_PRIVATE`,
    /// as `(start, len)` in address order.
    pub fn private_parts(ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
        let mut parts = Vec::new();
        for &(start, len) in ranges {
            let end = start + len;
            let mut at = start;
            while at < end {
                let Some(r) = query(at) else { break };
                if r.start >= end {
                    break;
                }
                let (lo, hi) = (r.start.max(at), (r.start + r.size).min(end));
                if r.private {
                    parts.push((lo, hi - lo));
                }
                at = hi;
            }
        }
        parts
    }

    /// Make a host `fork` share `[start, start + len)` with the child
    /// (`share`) or give it a copy, as `MAP_PRIVATE` memory normally is.
    pub fn set_shared_on_fork(start: u64, len: u64, share: bool) {
        let how = if share { VM_INHERIT_SHARE } else { VM_INHERIT_COPY };
        // SAFETY: [ffi] changes only what a later fork does with this task's
        // own memory; the mapping itself is untouched.
        unsafe { minherit(start as *mut libc::c_void, len as usize, how as c_int) };
    }

    /// What memory host address `addr` is, as Linux tells futexes apart:
    /// `Some(None)` for private memory (a futex there is this process's,
    /// at this address), `Some(Some((object, offset)))` for shared memory,
    /// the same pair in every process that maps it, wherever (Mach's id of
    /// the memory object, the same for the system's life, and the offset
    /// into it); `None` where nothing is mapped.
    pub fn sharing(addr: u64) -> Option<Option<(u32, u64)>> {
        let (start, _, basic) = query_flavor::<BasicInfo>(addr, VM_REGION_BASIC_INFO_64)?;
        if start > addr {
            return None;
        }
        if basic.inheritance == VM_INHERIT_COPY {
            return Some(None);
        }
        let (_, _, top) = query_flavor::<TopInfo>(start, VM_REGION_TOP_INFO)?;
        Some(Some((top.obj_id, basic.offset + (addr - start))))
    }

    /// Move the pages of `[from, from + len)` to `to`, over whatever is
    /// there, contents and all (Mach's remap of the same memory, not a
    /// copy), inherited by a fork as they were. The old range is left
    /// mapped, for the caller to let go. Whether it moved.
    pub fn move_pages(from: u64, to: u64, len: u64) -> bool {
        unsafe extern "C" {
            fn mach_vm_remap(
                target: libc::mach_port_t,
                address: *mut u64,
                size: u64,
                mask: u64,
                flags: c_int,
                source: libc::mach_port_t,
                source_address: u64,
                copy: libc::boolean_t,
                cur: *mut c_int,
                max: *mut c_int,
                inheritance: c_uint,
            ) -> libc::kern_return_t;
        }
        // VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE
        const FIXED_OVERWRITE: c_int = 0x4000;
        let inherit =
            if query(from).is_some_and(|r| r.private) { VM_INHERIT_COPY } else { VM_INHERIT_SHARE };
        let mut at = to;
        let (mut cur, mut max) = (0, 0);
        // SAFETY: [ffi] this task's own memory, a range the caller owns at both
        // ends; the protections come back through valid out-parameters.
        let kr = unsafe {
            mach_vm_remap(
                mach_task_self_,
                &mut at,
                len,
                0,
                FIXED_OVERWRITE,
                mach_task_self_,
                from,
                0,
                &mut cur,
                &mut max,
                inherit,
            )
        };
        kr == 0 && at == to
    }

    /// The protection of the region containing `addr`, or of the next
    /// one above it.
    pub fn protection(addr: u64) -> Option<c_int> {
        query_flavor::<BasicInfo>(addr, VM_REGION_BASIC_INFO_64).map(|(_, _, b)| b.protection)
    }

    pub fn query(addr: u64) -> Option<Region> {
        // SAFETY: [ffi] this task's own port.
        let (start, size, info) = short_in(unsafe { mach_task_self_ }, addr)?;
        Some(Region {
            start,
            size,
            protection: info.protection,
            max_protection: info.max_protection,
            file_backed: info.external_pager != 0,
            private: info.inheritance == VM_INHERIT_COPY,
            tag: info.user_tag,
        })
    }

    /// The memory behind `[host, host + len)` of this task, region by
    /// region, each clipped to the range.
    pub fn objects(host: u64, len: u64) -> Vec<Object> {
        let end = host.saturating_add(len);
        let mut at = host;
        let mut out = Vec::new();
        while at < end {
            let Some((s, size, top)) = query_flavor::<TopInfo>(at, VM_REGION_TOP_INFO) else {
                break;
            };
            if s >= end {
                break;
            }
            // SAFETY: [ffi] this task's own port.
            let file_backed = short_in(unsafe { mach_task_self_ }, s)
                .is_some_and(|(s2, _, i)| s2 == s && i.external_pager != 0);
            out.push(Object {
                start: s.max(at),
                end: (s + size).min(end),
                id: top.obj_id,
                share_mode: top.share_mode,
                file_backed,
            });
            at = s + size;
        }
        out
    }

    /// The regions of task `task` (a port this process holds a send right
    /// to) in `[start, start + len)`, as `(start, end, tag)`, each clipped
    /// to the range.
    pub fn tags_of(task: libc::mach_port_t, start: u64, len: u64) -> Vec<(u64, u64, u32)> {
        let end = start.saturating_add(len);
        let mut at = start;
        let mut out = Vec::new();
        while at < end {
            let Some((s, size, e)) = short_in(task, at) else {
                break;
            };
            if s >= end {
                break;
            }
            out.push((s.max(at), (s + size).min(end), e.user_tag));
            at = s + size;
        }
        out
    }
}

/// The executable sections of the ELF file open at `fd`, as file-offset
/// ranges (its executable segments' without section headers), or `None` if
/// it is not a readable regular ELF (then the caller translates the whole
/// mapped region instead), with the file-offset ranges its unwind table says
/// are code, if it has a usable one. Maps the file to read it, so the
/// guest's file position is untouched.
type ExecFile = (Vec<(u64, u64)>, Option<Vec<(u64, u64)>>);
fn exec_file_ranges(fd: i32, file: Option<crate::prepcache::FileId>) -> Option<ExecFile> {
    if fd < 0 {
        return None;
    }
    // Parsed once per file ([`crate::prepcache`]).
    if let Some(kept) = file.and_then(crate::prepcache::exec_ranges) {
        return kept;
    }
    let ranges = parse_exec_ranges(fd);
    if let Some(id) = file {
        crate::prepcache::keep_exec_ranges(id, ranges.as_ref());
    }
    ranges
}

/// [`exec_file_ranges`], read from the file.
fn parse_exec_ranges(fd: i32) -> Option<ExecFile> {
    let mut st: libc::stat = crate::host::sys::zeroed();
    let fstat_ok = crate::host::sys::fstat(fd, &mut st) == 0;
    if !fstat_ok || st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return None;
    }
    let size = st.st_size as usize;
    if size < 64 {
        return None;
    }
    // Mapped for the parse and unmapped at once, rather than read into a
    // buffer: a library can be 100 MB, and a freed buffer that size stays
    // reserved by the host's allocator, right beside the code, where the
    // rewrite's stubs need to be placed.
    let map = crate::hostmap::HostMap::file(fd, 0, size, libc::PROT_READ, false).ok()?;
    // SAFETY: [ptr] a private copy of the file, read-only, which nothing
    // writes.
    let data = unsafe { map.bytes() };
    fwe_elf::Elf::parse(data)
        .ok()
        .map(|elf| (elf.exec_file_ranges(), elf.unwind_code_file_ranges()))
}

/// Whether a write the host makes for the guest has anything to do first
/// ([`host_writes`]).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn host_writes_watched() -> bool {
    any_views()
}

/// The host is about to write guest `[addr, addr + len)` itself (a `read`
/// into it, a result fwe copies): pages of file views there become copies
/// first, as the guest's own write would make them.
pub fn host_writes(addr: u64, len: u64) {
    if len == 0 {
        return;
    }
    views_written(addr, len);
}

/// Whether any page of a private file view waits to be written (see
/// [`Ranges::file_views`]).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn any_views() -> bool {
    ANY_VIEWS.load(std::sync::atomic::Ordering::SeqCst) && !lock_ranges().file_views.is_empty()
}

/// fwe is about to write guest range `[addr, addr + len)` for the guest:
/// pages of a file view in it become copies of themselves first (see
/// [`Ranges::file_views`]), as the guest's own write would make them. Cheap
/// where there are none: inlined, its caller runs only [`any_views`] (the
/// fork section's) then.
#[inline(always)]
pub fn views_written(addr: u64, len: u64) {
    if len != 0 && any_views() {
        copy_views(addr, len);
    }
}

/// [`views_written`]'s copies, of the views in `[addr, addr + len)`.
#[inline(never)]
fn copy_views(addr: u64, len: u64) {
    let (start, end) = (crate::uaccess::g2h(addr), crate::uaccess::g2h(addr).saturating_add(len));
    let page = crate::maps::page_size();
    let pages: Vec<(u64, u64)> = lock_ranges()
        .file_views
        .range(..end)
        .rev()
        .take_while(|&(_, &e)| e > start)
        .map(|(&s, &e)| (s.max(start & !(page - 1)), e.min(end.div_ceil(page) * page)))
        .collect();
    for (s, e) in pages {
        let guest = crate::uaccess::guest_of(s);
        let prot = crate::maps::record()
            .areas_in(guest, guest + 1)
            .into_iter()
            .next()
            .map_or(0, |p| p.value.prot);
        if prot & mman::PROT_WRITE == 0 || own_copy(s, e - s).is_err() {
            continue;
        }
        // SAFETY: [guest] the pages just copied, guest memory; their
        // protections as the guest set them.
        unsafe { libc::mprotect(s as *mut libc::c_void, (e - s) as usize, final_prot(prot)) };
        remove_range(&mut lock_ranges().file_views, s, e - s);
    }
}

/// This process's address space is to be a group's ([`crate::mmgroup`]),
/// which keeps no file views: each page of one becomes a copy of what it
/// shows now, with its mapping's protections. A view's copy made outside
/// the group's lock (a write fwe makes for the guest, a `read` into it)
/// could reach no other member; so a group's private mappings of files
/// with no name are copies from the start ([`Kernel::sys_mmap`]). Run with
/// the kernel lock held, so no call maps a view meanwhile.
pub fn own_all_views() -> Result<(), i32> {
    let views: Vec<(u64, u64)> = lock_ranges().file_views.iter().map(|(&s, &e)| (s, e)).collect();
    for (s, e) in views {
        // Readable to be copied, whatever the guest made it.
        // SAFETY: [guest] guest memory of a file view, made readable.
        unsafe { libc::mprotect(s as *mut libc::c_void, (e - s) as usize, libc::PROT_READ) };
        own_copy(s, e - s).map_err(|r| -r as i32)?;
        let guest = crate::uaccess::guest_of(s);
        for p in crate::maps::record().areas_in(guest, guest + (e - s)) {
            let (ps, pe) = (p.start.max(guest), p.end.min(guest + (e - s)));
            // SAFETY: [guest] the pages just copied, guest memory; their
            // protections as the guest set them.
            unsafe {
                libc::mprotect(
                    crate::uaccess::g2h(ps) as *mut libc::c_void,
                    (pe - ps) as usize,
                    final_prot(p.value.prot),
                )
            };
        }
        remove_range(&mut lock_ranges().file_views, s, e - s);
    }
    Ok(())
}

/// Make host memory `[addr, addr + len)`, a shared view of a file, a
/// private copy of what it shows now, readable (the caller then sets its
/// protections).
fn own_copy(addr: u64, len: u64) -> Result<(), i64> {
    // SAFETY: [guest] guest memory of a readable mapping, copied out, then
    // replaced at the same place by fresh memory the copy is written back into.
    unsafe {
        let data = std::slice::from_raw_parts(addr as *const u8, len as usize).to_vec();
        let p = libc::mmap(
            addr as *mut libc::c_void,
            len as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
            -1,
            0,
        );
        if p == libc::MAP_FAILED {
            return Err(last_error());
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), addr as *mut u8, data.len());
    }
    Ok(())
}

fn host_prot(prot: u64) -> libc::c_int {
    let mut p = libc::PROT_NONE;
    if prot & mman::PROT_READ != 0 {
        p |= libc::PROT_READ;
    }
    if prot & mman::PROT_WRITE != 0 {
        p |= libc::PROT_WRITE;
    }
    if prot & mman::PROT_EXEC != 0 {
        p |= libc::PROT_EXEC;
    }
    p
}

/// The host protections guest protections `prot` end up as: writable and
/// executable memory is only writable (the native backend runs it by
/// translation, the VM as it is).
fn final_prot(prot: u64) -> libc::c_int {
    let p = host_prot(prot);
    if wants_write_exec(prot) { p & !libc::PROT_EXEC } else { p }
}

/// The memory system calls, recorded for `/proc/self/maps` once they
/// succeed, whichever backend carried them out, and published for other
/// processes (see [`crate::maps`]).
impl<P: Platform> Kernel<P> {
    pub(crate) fn sys_brk(&mut self, addr: u64) -> i64 {
        // Within `RLIMIT_DATA`, the program's data with the break
        // (`check_data_rlimit`), and grown as a mapping of data would be.
        let limits = crate::rlimits::memory();
        if !limits.none() && addr >= self.brk.start {
            let l = self.layout();
            let used = (addr - l.start_brk).saturating_add(l.end_data - l.start_data);
            let grows = self.page_up(addr).saturating_sub(self.page_up(self.brk.current));
            if limits.data != fwe_abi::resource::RLIM_INFINITY && used > limits.data
                || !self.may_expand(grows, true, None)
            {
                return self.brk.current as i64;
            }
        }
        let r = self.brk_call(addr);
        let b = self.brk;
        crate::maps::record().set_heap(b.start, self.page_up(b.current), b.limit);
        if r >= 0 {
            crate::maps::publish();
        }
        r
    }

    /// Whether `len` more bytes of mappings, `data` if they are data
    /// ([`crate::maps::Area::data`]), fit the memory limits with
    /// `[start, end)` (`replaced`) unmapped first, as Linux's
    /// `may_expand_vm` (`ENOMEM` past them).
    fn may_expand(&self, len: u64, data: bool, replaced: Option<(u64, u64)>) -> bool {
        let limits = crate::rlimits::memory();
        if limits.none() {
            return true;
        }
        let record = crate::maps::record();
        let (all, data_now) = record.sizes(None);
        let (gone, _) = replaced.map_or((0, 0), |r| record.sizes(Some(r)));
        fits(limits, self.page_size, all, data_now, len.saturating_sub(gone), data)
    }

    /// Whether making `[addr, addr + len)` writable fits `RLIMIT_DATA`: what
    /// of it becomes data (private, not the stack, not writable yet), as
    /// Linux's `mprotect_fixup` checks.
    fn may_become_data(&self, addr: u64, len: u64) -> bool {
        let limits = crate::rlimits::memory();
        if limits.data == fwe_abi::resource::RLIM_INFINITY {
            return true;
        }
        let record = crate::maps::record();
        let (all, data_now) = record.sizes(None);
        let end = addr.saturating_add(self.page_up(len));
        let more: u64 = record
            .areas_in(addr, end)
            .iter()
            .filter(|p| {
                let a = &p.value;
                !a.data()
                    && crate::maps::Area { prot: a.prot | mman::PROT_WRITE, ..a.clone() }.data()
            })
            .map(|p| p.end - p.start)
            .sum();
        more == 0
            || fits(
                crate::rlimits::Memory { space: fwe_abi::resource::RLIM_INFINITY, ..limits },
                self.page_size,
                all,
                data_now,
                more,
                true,
            )
    }

    /// Whether the caller can map at fixed address `addr`: at or above
    /// `vm.mmap_min_addr`, or with `CAP_SYS_RAWIO` in the initial user
    /// namespace, as Linux's `cap_mmap_addr` (`EPERM` otherwise).
    fn may_map_at(&self, addr: u64) -> bool {
        addr >= mmap_min_addr() || self.creds.has(crate::caps::CAP_SYS_RAWIO)
    }

    pub(crate) fn sys_mmap(
        &mut self,
        addr: u64,
        len: u64,
        prot: u64,
        flags: u64,
        fd: u64,
        offset: u64,
    ) -> i64 {
        // A file's offset is checked, then its descriptor, before anything
        // else, as Linux checks them.
        if flags & mman::MAP_ANONYMOUS == 0 {
            if offset & (self.page_size - 1) != 0 {
                return err(errno::EINVAL);
            }
            // (A guest's call never names fwe's own descriptors, which its
            // System V segments are mapped through.)
            if crate::host::sys::fcntl(fd as i32, libc::F_GETFD, 0) < 0 {
                return err(errno::EBADF);
            }
            // Huge pages are a hugetlbfs file's, which no file here is.
            if flags & mman::MAP_HUGETLB != 0 {
                return err(errno::EINVAL);
            }
            // `MAP_SHARED_VALIDATE`: a flag past Linux's legacy ones (and
            // its huge-page size bits) is one no file here supports, not
            // even `MAP_SYNC`, which needs DAX.
            const LEGACY: u64 = mman::MAP_TYPE
                | mman::MAP_FIXED
                | mman::MAP_ANONYMOUS
                | mman::MAP_DENYWRITE
                | mman::MAP_EXECUTABLE
                | mman::MAP_GROWSDOWN
                | mman::MAP_LOCKED
                | mman::MAP_NORESERVE
                | mman::MAP_POPULATE
                | mman::MAP_NONBLOCK
                | mman::MAP_STACK
                | mman::MAP_HUGETLB
                | mman::MAP_FIXED_NOREPLACE
                | 0x3f << 26;
            if flags & mman::MAP_TYPE == mman::MAP_SHARED_VALIDATE && flags & !LEGACY != 0 {
                return err(errno::EOPNOTSUPP);
            }
        }
        // Anonymous huge pages: of a size the hardware has (`EINVAL`), and
        // reserved from the pool, which is empty (`vm.nr_hugepages` is 0:
        // fwe has no huge pages to give), so `ENOMEM` unless the mapping
        // reserves none (`MAP_NORESERVE`), when it is made of ordinary
        // pages.
        if flags & mman::MAP_HUGETLB != 0 && flags & mman::MAP_ANONYMOUS != 0 {
            if !huge_page_size_known(flags >> mman::MAP_HUGE_SHIFT) {
                return err(errno::EINVAL);
            }
            // (After the checks of the rest, which an empty length or an
            // unknown type fails first.)
            let typed = matches!(
                flags & mman::MAP_TYPE,
                mman::MAP_PRIVATE | mman::MAP_SHARED | mman::MAP_SHARED_VALIDATE
            );
            if flags & mman::MAP_NORESERVE == 0 && len != 0 && typed {
                return err(errno::ENOMEM);
            }
        }
        // No more mappings than `vm.max_map_count` allows.
        if too_many_maps(0) {
            return err(errno::ENOMEM);
        }
        // As Linux's `__get_unmapped_area` takes the place: no longer than
        // the address space; a fixed one inside it (`ENOMEM`), then on a
        // page (`EINVAL`); a hint past it, none.
        let fixed = flags & (mman::MAP_FIXED | mman::MAP_FIXED_NOREPLACE) != 0;
        let top = task_size();
        let addr = match self.pages(len) {
            // (An empty length is refused first, as `EINVAL`.)
            Some(0) => addr,
            Some(l) if l > top => return err(errno::ENOMEM),
            Some(l) if fixed && addr > top - l => return err(errno::ENOMEM),
            Some(_) if fixed && addr & (self.page_size - 1) != 0 => return err(errno::EINVAL),
            Some(l) if !fixed && addr > top - l => 0,
            _ => addr,
        };
        // Not below `vm.mmap_min_addr`, in either backend.
        if fixed && !self.may_map_at(addr) {
            return err(errno::EPERM);
        }
        // A mapping made locked (`MAP_LOCKED`, or after `MCL_FUTURE`) needs to
        // fit `RLIMIT_MEMLOCK` with what is locked already (`EAGAIN`);
        // `MAP_LOCKED` with a limit of 0 is refused outright (`EPERM`).
        let map_locked = flags & mman::MAP_LOCKED != 0;
        if (map_locked || crate::maps::locks_future()) && !self.creds.has(crate::caps::CAP_IPC_LOCK)
        {
            let soft = crate::syscalls::own_limit_of(fwe_abi::resource::RLIMIT_MEMLOCK);
            if map_locked && soft == 0 {
                return err(errno::EPERM);
            }
            if crate::maps::record().locked_bytes().saturating_add(self.page_up(len)) > soft {
                return err(errno::EAGAIN);
            }
        }
        // Within `RLIMIT_AS` and, for data, `RLIMIT_DATA`.
        let data = prot & mman::PROT_WRITE != 0
            && flags & mman::MAP_TYPE == mman::MAP_PRIVATE
            && flags & mman::MAP_GROWSDOWN == 0;
        let replaced =
            (flags & mman::MAP_FIXED != 0).then(|| (addr, addr.saturating_add(self.page_up(len))));
        if !self.may_expand(self.page_up(len), data, replaced) {
            return err(errno::ENOMEM);
        }
        // Nothing of a mount that runs nothing is mapped to run, then or
        // later.
        let noexec = flags & mman::MAP_ANONYMOUS == 0
            && crate::fdmarks::origin(fd as i32)
                .is_some_and(|o| o.flags & crate::mounts::ms::NOEXEC != 0);
        if noexec && prot & mman::PROT_EXEC != 0 {
            return err(errno::EPERM);
        }
        // Not over a sealed mapping.
        if flags & mman::MAP_FIXED != 0 && self.sealed(addr, len) {
            return err(errno::EPERM);
        }
        // A file of fwe's store maps its data (host shared memory objects,
        // each at the file's own offsets), which can never be made writable
        // once its contents are sealed; a loop device maps the file it
        // shows.
        let stored = if flags & mman::MAP_ANONYMOUS == 0 {
            crate::filestore::io::map_source(fd as i32, prot, flags, offset, self.page_up(len))
        } else {
            None
        };
        let object = stored.is_some();
        let (source, sealed) = match stored {
            Some(Ok((pieces, sealed))) => {
                let pieces = pieces
                    .into_iter()
                    .map(|(fd, start, end)| FilePart {
                        fd,
                        from: start,
                        len: end - start,
                        at: start,
                    })
                    .collect();
                (Some(Ok(pieces)), sealed)
            }
            Some(Err(e)) => (Some(Err(e)), false),
            None if flags & mman::MAP_ANONYMOUS == 0 => {
                let shown = crate::loopdev::map_source(fd as i32, self.page_size).map(|r| {
                    let (fd, start) = r?;
                    let at = offset.checked_add(start).ok_or(errno::EOVERFLOW)?;
                    Ok(vec![FilePart { fd, from: offset, len: self.page_up(len), at }])
                });
                (shown, false)
            }
            None => (None, false),
        };
        // A shared mapping of a file open only for reading cannot be made
        // writable later.
        let nowrite = flags & mman::MAP_ANONYMOUS == 0
            && flags & mman::MAP_TYPE != mman::MAP_PRIVATE
            && (sealed
                || crate::host::sys::fcntl(fd as i32, libc::F_GETFL, 0) & libc::O_ACCMODE
                    == libc::O_RDONLY);
        // `/dev/zero` maps new memory, shared between the processes that
        // share the mapping (the host has no mapping of the device).
        let flags = if flags & mman::MAP_ANONYMOUS == 0 && is_dev_zero(fd as i32) {
            flags | mman::MAP_ANONYMOUS
        } else {
            flags
        };
        // The file's metadata, and the file itself held where it has no
        // name (`maps::HeldFile`): each piece's object for a file of the
        // store, whose data has no name to map it by again; with no room
        // for it, the mapping fails as for want of memory.
        let st = (flags & mman::MAP_ANONYMOUS == 0)
            .then(|| crate::fsops::linux_fstat(fd as i32).ok())
            .flatten();
        let hold = |held_fd: i32| -> Result<Option<crate::maps::HeldFile>, i32> {
            match &st {
                Some(st) if st.st_nlink == 0 || object => {
                    match crate::fdtable::dup_reserved(held_fd) {
                        // SAFETY: [ffi] a descriptor just made, owned here.
                        Ok(d) => Ok(Some(crate::maps::HeldFile(std::sync::Arc::new(unsafe {
                            <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(d)
                        })))),
                        Err(errno::EMFILE) => Err(errno::ENOMEM),
                        Err(e) => Err(e),
                    }
                }
                _ => Ok(None),
            }
        };
        // Memory of no file has nothing to hold or record by piece.
        let held: Vec<Option<crate::maps::HeldFile>> = match &source {
            _ if st.is_none() => Vec::new(),
            Some(Ok(pieces)) => {
                let mut held = Vec::with_capacity(pieces.len());
                for p in pieces {
                    let source_fd =
                        if object { std::os::fd::AsRawFd::as_raw_fd(&p.fd) } else { fd as i32 };
                    match hold(source_fd) {
                        Ok(h) => held.push(h),
                        Err(e) => return err(e),
                    }
                }
                held
            }
            _ => match hold(fd as i32) {
                Ok(h) => vec![h],
                Err(e) => return err(e),
            },
        };
        let r = match &source {
            Some(Ok(pieces)) => {
                let ids = st.as_ref().map(|st| (st.st_dev, st.st_ino));
                self.map_pieces(addr, len, prot, flags, offset, pieces, object, ids)
            }
            Some(Err(e)) => err(*e),
            None => {
                let file =
                    st.as_ref().map(|st| crate::FileId { dev: st.st_dev, ino: st.st_ino, offset });
                self.mmap_call(addr, len, prot, flags, fd, offset, false, file)
            }
        };
        let pieces: Vec<(u64, u64)> = match source {
            _ if st.is_none() => Vec::new(),
            Some(Ok(pieces)) => pieces.into_iter().map(|p| (p.from, p.len)).collect(),
            _ => vec![(offset, self.page_up(len))],
        };
        if r < 0 {
            return r;
        }
        let shared = flags & mman::MAP_TYPE != mman::MAP_PRIVATE;
        let len = self.page_up(len);
        let prot = prot & (mman::PROT_READ | mman::PROT_WRITE | mman::PROT_EXEC);
        let locked = match st {
            None => {
                crate::maps::mapped_plain(r as u64, len, prot, shared, flags & mman::MAP_FIXED == 0)
            }
            Some(st) => {
                let path = self.fs_opt().map_or_else(Vec::new, |f| f.fd_target(fd as i32));
                let open = crate::fdmarks::open_file(fd as i32);
                let mut record = crate::maps::record();
                let mut locked = false;
                for ((from, plen), held) in pieces.into_iter().zip(held) {
                    let object = crate::maps::Object {
                        held,
                        ..crate::maps::Object::file(path.clone(), &st, open, from)
                    };
                    let at = r as u64 + (from - offset);
                    locked = record.mapped(at, plen, prot, shared, Some(object));
                }
                locked
            }
        };
        if noexec {
            crate::maps::record().no_exec(r as u64, len);
        }
        if nowrite {
            crate::maps::record().no_write(r as u64, len);
        }
        if shared && self.platform.translates_jit() {
            self.platform.jit_mapped(r as u64, len);
        }
        // Writes through a shared writable mapping are not seen one by one:
        // a set-ID file mapped so loses its bits as it is mapped, as one
        // written does.
        if shared && prot & mman::PROT_WRITE != 0 && flags & mman::MAP_ANONYMOUS == 0 {
            crate::modes::wrote(fd as i32);
        }
        if flags & mman::MAP_GROWSDOWN != 0 || ANY_GROWS_DOWN.load(Ordering::Relaxed) {
            let mut g = lock_ranges();
            remove_range(&mut g.grows_down, r as u64, len);
            if flags & mman::MAP_GROWSDOWN != 0 {
                ANY_GROWS_DOWN.store(true, Ordering::Relaxed);
                g.grows_down.insert(r as u64, r as u64 + len);
            }
        }
        if flags & mman::MAP_LOCKED != 0 {
            crate::maps::record().lock(r as u64, len, true);
            populate(r as u64, len, self.page_size);
            wire(r as u64, len, true);
        } else if locked {
            populate(r as u64, len, self.page_size);
            wire(r as u64, len, true);
        }
        if r >= 0 {
            crate::maps::publish();
        }
        r
    }

    /// Map `len` bytes of a file from `offset` at `addr` (as `mmap` would,
    /// with Linux's `prot` and `flags`) from `pieces`, each a host
    /// descriptor holding a part of the range: one mapped as it is, several
    /// over a range reserved for them where the mapping goes.
    #[allow(clippy::too_many_arguments)]
    fn map_pieces(
        &mut self,
        addr: u64,
        len: u64,
        prot: u64,
        flags: u64,
        offset: u64,
        pieces: &[FilePart],
        object: bool,
        ids: Option<(u64, u64)>,
    ) -> i64 {
        use std::os::fd::AsRawFd;
        let file = |p: &FilePart| ids.map(|(dev, ino)| crate::FileId { dev, ino, offset: p.from });
        if let [p] = pieces {
            let fd = p.fd.as_raw_fd() as u64;
            return self.mmap_call(addr, len, prot, flags, fd, p.at, object, file(p));
        }
        let place = mman::MAP_FIXED | mman::MAP_FIXED_NOREPLACE;
        let shared =
            flags & mman::MAP_TYPE != mman::MAP_PRIVATE && self.platform.shared_reservations();
        let (kind, at) = if shared { (mman::MAP_SHARED, offset) } else { (mman::MAP_PRIVATE, 0) };
        let reserve = kind | mman::MAP_ANONYMOUS | (flags & place);
        let r = self.mmap_call(addr, len, mman::PROT_NONE, reserve, u64::MAX, at, false, None);
        if r < 0 {
            return r;
        }
        for p in pieces {
            let at = r as u64 + (p.from - offset);
            let each = (flags & !place) | mman::MAP_FIXED;
            let fd = p.fd.as_raw_fd() as u64;
            let m = self.mmap_call(at, p.len, prot, each, fd, p.at, object, file(p));
            if m < 0 {
                self.munmap_call(r as u64, len);
                return m;
            }
        }
        r
    }

    /// Map `len` bytes of host shared memory `fd`, `object`, shared, at
    /// `addr` (with `flags` Linux's `MAP_FIXED`, or none for anywhere),
    /// with `prot`, `nowrite` if it cannot be made writable: a System V
    /// segment's attachment, which needs none of what a guest's mapping of
    /// a file of its own looks at.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn map_shared_memory(
        &mut self,
        addr: u64,
        len: u64,
        prot: u64,
        flags: u64,
        nowrite: bool,
        fd: i32,
        object: crate::maps::Object,
    ) -> i64 {
        if too_many_maps(0) {
            return err(errno::ENOMEM);
        }
        if flags & mman::MAP_FIXED != 0 && (!self.may_map_at(addr) || self.sealed(addr, len)) {
            return err(errno::EPERM);
        }
        if crate::maps::locks_future() && !self.creds.has(crate::caps::CAP_IPC_LOCK) {
            let soft = crate::syscalls::own_limit_of(fwe_abi::resource::RLIMIT_MEMLOCK);
            if crate::maps::record().locked_bytes().saturating_add(self.page_up(len)) > soft {
                return err(errno::EAGAIN);
            }
        }
        let replaced =
            (flags & mman::MAP_FIXED != 0).then(|| (addr, addr.saturating_add(self.page_up(len))));
        if !self.may_expand(self.page_up(len), false, replaced) {
            return err(errno::ENOMEM);
        }
        let r =
            self.mmap_call(addr, len, prot, flags | mman::MAP_SHARED, fd as u64, 0, false, None);
        if r < 0 {
            return r;
        }
        let len = self.page_up(len);
        let prot = prot & (mman::PROT_READ | mman::PROT_WRITE | mman::PROT_EXEC);
        let locked = crate::maps::record().mapped(r as u64, len, prot, true, Some(object));
        if nowrite {
            crate::maps::record().no_write(r as u64, len);
        }
        if self.platform.translates_jit() {
            self.platform.jit_mapped(r as u64, len);
        }
        if locked {
            populate(r as u64, len, self.page_size);
            wire(r as u64, len, true);
        }
        crate::maps::publish();
        r
    }

    /// Whether `[addr, addr + len)` (page-aligned `addr`) has a sealed
    /// mapping (`mseal`), which most changes cannot touch (`EPERM`).
    fn sealed(&self, addr: u64, len: u64) -> bool {
        addr & (self.page_size - 1) == 0
            && crate::maps::may_be_sealed()
            && crate::maps::record().any_sealed(addr, addr.saturating_add(self.page_up(len)))
    }

    /// `mseal(addr, len, flags)`: seal the mappings of the range, every
    /// page of which needs to be mapped.
    pub(crate) fn sys_mseal(&mut self, addr: u64, len: u64, flags: u64) -> i64 {
        if flags != 0 || addr & (self.page_size - 1) != 0 {
            return err(errno::EINVAL);
        }
        // A length that rounds past the end of the address space.
        if len.checked_add(self.page_size - 1).is_none() {
            return err(errno::EINVAL);
        }
        let len = self.page_up(len);
        if len == 0 {
            return 0;
        }
        let Some(end) = addr.checked_add(len) else { return err(errno::EINVAL) };
        let r = crate::maps::record().seal(addr, end);
        match r {
            Ok(()) => {
                crate::maps::publish();
                0
            }
            Err(e) => err(e),
        }
    }

    /// `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, addr, len, name)`: name the
    /// anonymous memory of the range (`name` 0: unname it), as `/proc`'s
    /// `maps` shows it. The name, up to 79 bytes, takes no control
    /// character or any of `\`, `` ` ``, `$`, `[` and `]` (`EINVAL`).
    pub(crate) fn set_vma_name(&mut self, addr: u64, len: u64, name: u64) -> i64 {
        let name = if name == 0 {
            None
        } else {
            let n = match crate::uaccess::read_cstr(name, 80) {
                Ok(n) if n.len() < 80 => n,
                Ok(_) => return err(errno::EINVAL),
                Err(e) => return err(e),
            };
            if n.iter().any(|&c| !(0x20..0x7f).contains(&c) || b"\\`$[]".contains(&c)) {
                return err(errno::EINVAL);
            }
            Some(n)
        };
        if addr & (self.page_size - 1) != 0 || len.checked_add(self.page_size - 1).is_none() {
            return err(errno::EINVAL);
        }
        let len = self.page_up(len);
        let Some(end) = addr.checked_add(len) else { return err(errno::EINVAL) };
        if len == 0 {
            return 0;
        }
        let r = crate::maps::record().set_anon_name(addr, end, name.as_deref());
        crate::maps::publish();
        match r {
            Ok(()) => 0,
            Err(e) => err(e),
        }
    }

    /// `remap_file_pages(start, size, prot, pgoff, flags)`, as Linux
    /// emulates it without non-linear mappings: the range of a shared file
    /// mapping mapped afresh at page `pgoff` of its file.
    pub(crate) fn sys_remap_file_pages(
        &mut self,
        start: u64,
        size: u64,
        prot: u64,
        pgoff: u64,
        flags: u64,
    ) -> i64 {
        let mask = !(self.page_size - 1);
        let (start, size) = (start & mask, size & mask);
        if prot != 0 || flags & !mman::MAP_NONBLOCK != 0 {
            return err(errno::EINVAL);
        }
        let (Some(end), Some(offset)) =
            (start.checked_add(size), pgoff.checked_mul(self.page_size))
        else {
            return err(errno::EINVAL);
        };
        if end <= start {
            return err(errno::EINVAL);
        }
        // One shared mapping of a file, the whole range in it.
        let areas = crate::maps::record().areas_in(start, end);
        let area = match &areas[..] {
            [p] if p.start <= start && p.end >= end && p.value.shared => p.value.clone(),
            _ => return err(errno::EINVAL),
        };
        if !matches!(area.object.name, crate::maps::Name::Exe | crate::maps::Name::Path(_)) {
            return err(errno::EINVAL);
        }
        let locked = if area.locked { mman::MAP_LOCKED } else { 0 };
        let flags = mman::MAP_SHARED | mman::MAP_FIXED | mman::MAP_POPULATE | locked;
        // A file of fwe's store: each part from the object of its extent.
        let parts = match store_data(&area) {
            Some(id) => {
                let read_only = area.prot & mman::PROT_WRITE == 0;
                match crate::filestore::data::pieces(id, offset, size, read_only) {
                    Ok(p) => p,
                    Err(e) => return err(e),
                }
            }
            None => match mapped_file(&area, crate::uaccess::g2h(start)) {
                Ok(fd) => vec![(fd, offset, offset + size)],
                Err(e) => return err(e),
            },
        };
        for (fd, from, to) in &parts {
            let raw = std::os::fd::AsRawFd::as_raw_fd(fd);
            let at = start + (from - offset);
            let r = self.sys_mmap(at, to - from, area.prot, flags, raw as u64, *from);
            if r < 0 {
                return r;
            }
        }
        0
    }

    pub(crate) fn sys_munmap(&mut self, addr: u64, len: u64) -> i64 {
        // As Linux's `do_vmi_munmap` takes them: the start on a page, in
        // the address space, and a length that is not 0 once rounded up to
        // pages and does not reach past it (in a page mode larger than the
        // host's, the host would take more).
        let top = task_size();
        if addr & (self.page_size - 1) != 0
            || addr > top
            || self.pages(len).is_none_or(|l| l == 0 || l > top - addr)
        {
            return err(errno::EINVAL);
        }
        // Unmapping the middle of a mapping makes two of it: not past
        // `vm.max_map_count`.
        let end = addr.saturating_add(self.page_up(len));
        let near_max = too_many_maps(1);
        let maybe_sealed = addr & (self.page_size - 1) == 0 && crate::maps::may_be_sealed();
        if near_max || maybe_sealed {
            let record = crate::maps::record();
            let splits =
                record.span_at(addr).is_some_and(|(start, stop)| start < addr && stop > end);
            if near_max && splits {
                return err(errno::ENOMEM);
            }
            if maybe_sealed && record.any_sealed(addr, end) {
                return err(errno::EPERM);
            }
        }
        let r = self.munmap_call(addr, len);
        if r == 0 {
            crate::maps::unmapped(addr, self.page_up(len));
        }
        if r >= 0 {
            crate::maps::publish();
        }
        r
    }

    pub(crate) fn sys_mprotect(&mut self, addr: u64, len: u64, prot: u64) -> i64 {
        // As Linux checks them: `PROT_GROWSDOWN` takes the range down to
        // the start of the grows-down mapping it is in, `PROT_GROWSUP`
        // finds no grows-up mapping on arm64, and the other bits are those
        // the CPU offers.
        let grows = prot & (mman::PROT_GROWSDOWN | mman::PROT_GROWSUP);
        let prot = prot & !grows;
        // As Linux's `do_mprotect_pkey` checks them first: both directions,
        // a start off a page, an empty range (nothing to do), one past the
        // end of the address space.
        if grows == mman::PROT_GROWSDOWN | mman::PROT_GROWSUP || addr & (self.page_size - 1) != 0 {
            return err(errno::EINVAL);
        }
        if len == 0 {
            return 0;
        }
        if self.pages(len).is_none_or(|l| addr.checked_add(l).is_none()) {
            return err(errno::ENOMEM);
        }
        let supported = mman::PROT_READ
            | mman::PROT_WRITE
            | mman::PROT_EXEC
            | mman::PROT_SEM
            | self.platform.cpu_prot();
        if grows == mman::PROT_GROWSDOWN | mman::PROT_GROWSUP
            || grows == mman::PROT_GROWSUP
            || prot & !supported != 0
        {
            return err(errno::EINVAL);
        }
        let (addr, len) = if grows == mman::PROT_GROWSDOWN {
            let end = addr.saturating_add(self.page_up(len));
            let start = lock_ranges()
                .grows_down
                .range(..=addr)
                .next_back()
                .and_then(|(&s, &e)| (e > addr).then_some(s));
            match start {
                Some(s) => (s, end - s),
                None => return err(errno::EINVAL),
            }
        } else {
            (addr, len)
        };
        // As Linux walks the mappings: those before a hole change, then
        // the call fails (`ENOMEM`); unmapped space (fwe's own memory, to
        // the guest) is never changed.
        if let Some(hole) = first_hole(addr, self.page_up(len)) {
            if hole > addr {
                let r = self.sys_mprotect(addr, hole - addr, prot);
                if r < 0 {
                    return r;
                }
            }
            return err(errno::ENOMEM);
        }
        if self.sealed(addr, len) {
            return err(errno::EPERM);
        }
        if prot & mman::PROT_EXEC != 0 && crate::maps::record().any_noexec(addr, self.page_up(len))
            || prot & mman::PROT_WRITE != 0
                && crate::maps::record().any_nowrite(addr, self.page_up(len))
        {
            return err(errno::EACCES);
        }
        if prot & mman::PROT_WRITE != 0 && !self.may_become_data(addr, len) {
            return err(errno::ENOMEM);
        }
        let r = self.mprotect_call(addr, len, prot);
        if r == 0 {
            // Guard pages stay guards whatever the mapping's protection, as
            // Linux keeps their markers.
            let end = addr.saturating_add(self.page_up(len));
            let guards = pieces_of(&lock_ranges().guard, addr, end);
            for (s, e) in guards {
                // SAFETY: [guest] guest memory the guest made guard pages of.
                unsafe {
                    libc::mprotect(
                        crate::uaccess::g2h(s) as *mut libc::c_void,
                        (e - s) as usize,
                        libc::PROT_NONE,
                    )
                };
            }
        }
        if r == 0 {
            let prot = prot & (mman::PROT_READ | mman::PROT_WRITE | mman::PROT_EXEC);
            crate::maps::record().protected(addr, self.page_up(len), prot);
            if self.platform.translates_jit() {
                self.platform.jit_mapped(addr, self.page_up(len));
            }
        }
        if r >= 0 {
            crate::maps::publish();
        }
        r
    }

    pub(crate) fn sys_mremap(
        &mut self,
        old: u64,
        old_len: u64,
        new_len: u64,
        flags: u64,
        new_addr: u64,
    ) -> i64 {
        if let Err(e) = self.mremap_check(old, old_len, new_len, flags, new_addr) {
            return err(e);
        }
        if self.sealed(old, old_len)
            || (flags & mman::MREMAP_FIXED != 0 && self.sealed(new_addr, new_len))
            || (flags & mman::MREMAP_FIXED != 0 && !self.may_map_at(new_addr))
        {
            return err(errno::EPERM);
        }
        // What it grows by (and with `MREMAP_DONTUNMAP`, the old range
        // kept), within the memory limits, as the mapping it extends.
        let dont_unmap = flags & mman::MREMAP_DONTUNMAP != 0;
        let more = self.page_up(new_len).saturating_sub(self.page_up(old_len))
            + if dont_unmap { self.page_up(old_len) } else { 0 };
        if more > 0 {
            let data = crate::maps::record()
                .areas_in(old, old + 1)
                .first()
                .is_some_and(|p| p.value.data());
            let replaced = (flags & mman::MREMAP_FIXED != 0)
                .then(|| (new_addr, new_addr.saturating_add(self.page_up(new_len))));
            if !self.may_expand(more, data, replaced) {
                return err(errno::ENOMEM);
            }
        }
        let kept = if dont_unmap {
            crate::maps::record().areas_in(old, old + self.page_up(old_len))
        } else {
            Vec::new()
        };
        let r = self.mremap_call(old, old_len, new_len, flags, new_addr);
        if r >= 0 {
            crate::maps::record().remapped(
                old,
                self.page_up(old_len),
                r as u64,
                self.page_up(new_len),
            );
            // The old range stays mapped, emptied, with `MREMAP_DONTUNMAP`.
            for p in kept {
                let a = p.value;
                crate::maps::record().mapped(
                    p.start,
                    p.end - p.start,
                    a.prot,
                    a.shared,
                    Some(a.object),
                );
            }
        }
        if r >= 0 {
            crate::maps::publish();
            // What was there moved (or the old range was emptied).
            if r as u64 != old {
                self.platform.code_gone(crate::uaccess::g2h(old), self.page_up(old_len));
            }
            // Code a JIT moved: translated anew from where it is now.
            if self.platform.translates_jit() {
                let moved =
                    self.platform.jit_changed(crate::uaccess::g2h(old), self.page_up(old_len));
                let host = crate::uaccess::g2h(r as u64);
                let _ = self.platform.jit_changed(host, self.page_up(new_len));
                if moved {
                    self.platform.jit_code(host, self.page_up(new_len));
                }
                self.platform.jit_mapped(host, self.page_up(new_len));
            }
        }
        r
    }

    /// `mlock`, `mlock2` and `munlock`: locked memory is brought in
    /// (unless `MLOCK_ONFAULT`) and listed as locked.
    pub(crate) fn sys_mlock(&mut self, addr: u64, len: u64, flags: u64, lock: bool) -> i64 {
        let r = self.mlock_call(addr, len, flags, lock);
        if r == 0 && len > 0 {
            let start = addr & !(self.page_size - 1);
            let len = self.page_up(addr + len) - start;
            crate::maps::record().lock(start, len, lock);
            if lock && flags & mman::MLOCK_ONFAULT == 0 {
                populate(start, len, self.page_size);
                wire(start, len, true);
            } else if !lock {
                wire(start, len, false);
            }
        }
        if r >= 0 {
            crate::maps::publish();
        }
        r
    }

    /// `mincore(addr, len, vec)`: a byte for each page of the range, bit 0
    /// set if the page is in memory.
    pub(crate) fn sys_mincore(&mut self, addr: u64, len: u64, vec: u64) -> i64 {
        if addr & (self.page_size - 1) != 0 {
            return err(errno::EINVAL);
        }
        let Some(end) = addr.checked_add(len).map(|e| self.page_up(e)) else {
            return err(errno::ENOMEM);
        };
        if end == addr {
            return 0;
        }
        if !mapped(addr, end - addr) {
            return err(errno::ENOMEM);
        }
        let pages = (end - addr) / self.page_size;
        let mut out = Vec::with_capacity(pages as usize);
        for i in 0..pages {
            let at = addr + i * self.page_size;
            out.push(u8::from(resident(at, at + self.page_size) > 0));
        }
        match crate::uaccess::write_from(vec, &out) {
            Ok(()) => 0,
            Err(e) => err(e),
        }
    }

    /// `ioctl(fd, PROCMAP_QUERY, arg)` on a descriptor of host process
    /// `pid`'s `/proc/<pid>/maps`: the mapping `arg` asks about, described
    /// in it.
    pub(crate) fn procmap_query(&mut self, pid: crate::ids::HostPid, arg: u64) -> i64 {
        use fwe_abi::procmap::*;
        let size_of = std::mem::size_of::<Query>() as u64;
        let usize = match crate::uaccess::read::<u64>(arg) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        if usize > self.page_size {
            return err(errno::E2BIG);
        }
        if usize < size_of {
            return err(errno::EINVAL);
        }
        // A larger structure's extra bytes need to be zero.
        match crate::uaccess::read_bytes(arg + size_of, (usize - size_of) as usize) {
            Ok(rest) if rest.iter().any(|&b| b != 0) => return err(errno::E2BIG),
            Ok(_) => {}
            Err(e) => return err(e),
        }
        let mut q: Query = match crate::uaccess::read(arg) {
            Ok(q) => q,
            Err(e) => return err(e),
        };
        let valid = VMA_READABLE
            | VMA_WRITABLE
            | VMA_EXECUTABLE
            | VMA_SHARED
            | COVERING_OR_NEXT_VMA
            | FILE_BACKED_VMA;
        if q.query_flags & !valid != 0
            || (q.vma_name_size == 0) != (q.vma_name_addr == 0)
            || (q.build_id_size == 0) != (q.build_id_addr == 0)
        {
            return err(errno::EINVAL);
        }
        let Some(view) = MapsView::of(pid) else { return err(errno::ESRCH) };
        let Some(p) = crate::maps::query(&view.areas, q.query_addr, q.query_flags) else {
            return err(errno::ENOENT);
        };
        let exe = view.record.exe();
        let a = &p.value;
        let (name, (dev, ino)) = crate::maps::name_of(a, &exe);
        q.vma_start = p.start;
        q.vma_end = p.end;
        q.vma_flags = [
            (mman::PROT_READ, VMA_READABLE),
            (mman::PROT_WRITE, VMA_WRITABLE),
            (mman::PROT_EXEC, VMA_EXECUTABLE),
        ]
        .iter()
        .filter(|(prot, _)| a.prot & prot != 0)
        .fold(if a.shared { VMA_SHARED } else { 0 }, |f, (_, flag)| f | flag);
        q.vma_page_size = view.page;
        q.vma_offset = a.file_offset();
        q.inode = ino;
        q.dev_major = crate::devnodes::major(dev);
        q.dev_minor = crate::devnodes::minor(dev);
        // The file's build ID, read from its start as Linux reads it.
        if q.build_id_size != 0 {
            let file_backed =
                matches!(a.object.name, crate::maps::Name::Exe | crate::maps::Name::Path(_));
            let head = if file_backed { self.fs().read_head(name, 1 << 16).ok() } else { None };
            match head.as_deref().and_then(fwe_elf::build_id) {
                Some(id) => {
                    if (q.build_id_size as usize) < id.len() {
                        return err(errno::ENAMETOOLONG);
                    }
                    if let Err(e) = crate::uaccess::write_from(q.build_id_addr, id) {
                        return err(e);
                    }
                    q.build_id_size = id.len() as u32;
                }
                None => q.build_id_size = 0,
            }
        }
        if q.vma_name_size != 0 {
            if name.is_empty() {
                q.vma_name_size = 0;
            } else {
                if (q.vma_name_size as usize) < name.len() + 1 {
                    return err(errno::ENAMETOOLONG);
                }
                let named = [name, b"\0"].concat();
                if let Err(e) = crate::uaccess::write_from(q.vma_name_addr, &named) {
                    return err(e);
                }
                q.vma_name_size = named.len() as u32;
            }
        }
        match crate::uaccess::write(arg, q) {
            Ok(()) => 0,
            Err(e) => err(e),
        }
    }

    /// `mlockall` and `munlockall` (`flags` `None`).
    pub(crate) fn sys_mlockall(&mut self, flags: Option<u64>) -> i64 {
        let r = self.mlockall_call(flags);
        if r == 0 {
            match flags {
                Some(f) => {
                    let current = f & mman::MCL_CURRENT != 0;
                    crate::maps::record().lock_all(Some((current, f & mman::MCL_FUTURE != 0)));
                    if current && f & mman::MCL_ONFAULT == 0 {
                        let all = crate::maps::record().areas();
                        for p in all {
                            populate(p.start, p.end - p.start, self.page_size);
                            wire(p.start, p.end - p.start, true);
                        }
                    }
                }
                None => {
                    let all = crate::maps::record().areas();
                    for p in all.iter().filter(|p| p.value.locked) {
                        wire(p.start, p.end - p.start, false);
                    }
                    crate::maps::record().lock_all(None);
                }
            }
        }
        if r >= 0 {
            crate::maps::publish();
        }
        r
    }
}

/// Wire (`on`) or unwire the host's memory behind the accessible mappings
/// of guest memory `[start, start + len)`, as Linux's locked memory is
/// kept in: as far as the host lets a user process (its
/// `vm.user_wire_limit`). Linux's result is the guest's whatever the
/// host's: root can lock more than the host lets fwe wire. Whether the
/// host wired (or unwired) all of it.
fn wire(start: u64, len: u64, on: bool) -> bool {
    let mut all = true;
    for p in crate::maps::record().areas_in(start, start + len) {
        if p.value.prot & (mman::PROT_READ | mman::PROT_WRITE | mman::PROT_EXEC) == 0 {
            continue;
        }
        let (s, n) = (p.start, p.end - p.start);
        if crate::uaccess::crosses(s, n) {
            all = false;
            continue;
        }
        let host = crate::uaccess::g2h(s) as *const libc::c_void;
        // SAFETY: [guest] guest memory, mapped; wiring changes no contents.
        let r = unsafe {
            if on { libc::mlock(host, n as usize) } else { libc::munlock(host, n as usize) }
        };
        all &= r == 0;
    }
    all
}

/// Whether a process with `all` bytes mapped, `data` of them data, can map
/// `more`, data if `is_data`, within `limits`, counted in pages of
/// `page` bytes, as Linux's `may_expand_vm`: a soft `RLIMIT_DATA` of 0
/// lets data up to the hard limit through, as Linux lets Valgrind's.
fn fits(
    limits: crate::rlimits::Memory,
    page: u64,
    all: u64,
    data: u64,
    more: u64,
    is_data: bool,
) -> bool {
    let pages = |b: u64| b / page;
    if pages(all.saturating_add(more)) > pages(limits.space) {
        return false;
    }
    let data_after = pages(data.saturating_add(more));
    !is_data
        || data_after <= pages(limits.data)
        || limits.data == 0 && data_after <= pages(limits.data_hard)
}

/// Whether `log` (`MAP_HUGE_*`, `SHM_HUGE_*`, `MFD_HUGE_*`: the log2 of a
/// size, or 0 for the default) names a huge page size the guest's page
/// size has, as Linux arm64 registers them ([`huge_page_logs`]).
pub fn huge_page_size_known(log: u64) -> bool {
    let log = log & 0x3f;
    log == 0 || huge_page_logs(crate::maps::page_size()).contains(&log)
}

/// The log2 of each huge page size Linux arm64 has with pages of `page`
/// bytes (`hugetlbpage_init`: contiguous last-level entries, a block of
/// the level above, contiguous blocks, and with 4 KiB pages a block of the
/// level above that).
pub fn huge_page_logs(page: u64) -> &'static [u64] {
    match page {
        4096 => &[16, 21, 25, 30],
        0x4000 => &[21, 25, 30],
        _ => &[21, 29, 34],
    }
}

/// The default huge page (`HPAGE_SIZE`, a block of the level above the
/// last: `Hugepagesize` in `/proc/meminfo`) with pages of `page` bytes.
pub fn huge_page(page: u64) -> u64 {
    // A table holds a page's worth of 8-byte entries.
    page * (page / 8)
}

/// Wire (`on`) or unwire this process's attachments of System V segment
/// `id`, as `SHM_LOCK` keeps a segment's pages in memory ([`wire`]).
pub(crate) fn wire_segment(id: i32, on: bool) {
    let ranges: Vec<(u64, u64)> = crate::sysvipc::ATTACHED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|(_, v)| v.0 == id)
        .map(|(&a, &(_, n))| (a, n))
        .collect();
    for (addr, len) in ranges {
        wire(addr, len, on);
    }
}

/// Bring the accessible pages of guest memory `[start, start + len)` in,
/// as locking memory does: a read of each (of `page` bytes).
fn populate(start: u64, len: u64, page: u64) {
    let areas = crate::maps::record().areas_in(start, start + len);
    for p in areas {
        // Writable memory is readable on the host (arm64 has no
        // write-only pages), and the VM's memory is the host's.
        if p.value.prot & (mman::PROT_READ | mman::PROT_WRITE) == 0 {
            continue;
        }
        let mut at = p.start;
        while at < p.end {
            let _ = crate::uaccess::read::<u8>(at);
            at += page;
        }
    }
}

/// Where a mapping the guest left to fwe goes, the first place free from
/// here up (just past 4 TiB, [`crate::room::HOST_END`]): above the
/// program, its break and the host's window, below the top of the address
/// space a guest can use, beside the page the window ends with
/// ([`crate::room::ANCHOR`]).
const MMAP_HINT: u64 = crate::room::HOST_END;

/// The descriptor argument of an anonymous `mmap` of a place fwe holds
/// for a mapping it is about to make: on macOS its memory tag
/// ([`crate::room::PLACE_TAG`]), elsewhere none.
#[cfg(target_os = "macos")]
const PLACE_FD: libc::c_int = (crate::room::PLACE_TAG << 24) as libc::c_int;
#[cfg(not(target_os = "macos"))]
const PLACE_FD: libc::c_int = -1;

/// The size from which a mapping left to fwe is placed with room on both
/// sides ([`Kernel::roomy_place`]): code within it can be longer than a
/// branch reaches, once its stubs' reach is counted.
const ROOMY_FROM: u64 = 64 << 20;

impl<P: Platform> Kernel<P> {
    /// `a` rounded up to a page; past the last page, the last page's start
    /// (what no range fits in, so a call given it fails as too long).
    fn page_up(&self, a: u64) -> u64 {
        a.saturating_add(self.page_size - 1) & !(self.page_size - 1)
    }

    /// Length `len` in whole pages, as Linux's `PAGE_ALIGN`: `None` past
    /// the last page (where Linux's wraps to 0).
    fn pages(&self, len: u64) -> Option<u64> {
        len.checked_add(self.page_size - 1).map(|l| l & !(self.page_size - 1))
    }

    fn brk_call(&mut self, addr: u64) -> i64 {
        if let Some(r) = self.platform.memory(MemCall::Brk { addr }, &mut self.brk) {
            return r;
        }
        let b = self.brk;
        if addr < b.start || addr > b.limit {
            return b.current as i64;
        }
        let old_end = self.page_up(b.current);
        let new_end = self.page_up(addr);
        let rw = mman::PROT_READ | mman::PROT_WRITE;
        let ok = if new_end > old_end {
            map_fixed_anon(old_end, new_end - old_end, libc::PROT_READ | libc::PROT_WRITE)
                && self.platform.map_guest(old_end, new_end - old_end, rw).is_ok()
        } else if new_end < old_end {
            // Released pages need to read as zero if the break grows again.
            self.platform.unmap_guest(new_end, old_end - new_end);
            map_fixed_anon(new_end, old_end - new_end, libc::PROT_NONE)
        } else {
            true
        };
        if ok {
            self.brk.current = addr;
        }
        self.brk.current as i64
    }

    /// The host's `mmap` for a guest's, `object` if `fd` is a host shared
    /// memory object (a file of fwe's store's data), which the host maps
    /// only shared; `file` the guest's file and where `offset` is in it.
    #[allow(clippy::too_many_arguments)]
    fn mmap_call(
        &mut self,
        addr: u64,
        len: u64,
        prot: u64,
        flags: u64,
        fd: u64,
        offset: u64,
        object: bool,
        file: Option<crate::FileId>,
    ) -> i64 {
        let call = MemCall::Mmap { addr, len, prot, flags, fd: fd as i32, offset, file };
        if let Some(r) = self.platform.memory(call, &mut self.brk) {
            return r;
        }
        if len == 0 || offset & (self.page_size - 1) != 0 {
            return err(errno::EINVAL);
        }
        let fixed = flags & (mman::MAP_FIXED | mman::MAP_FIXED_NOREPLACE) != 0;
        // A fixed address on a page, as Linux's `get_unmapped_area` takes
        // it; whole pages, past the last of which is `ENOMEM`. (The host
        // checks only its own, smaller pages.)
        if fixed && addr & (self.page_size - 1) != 0 {
            return err(errno::EINVAL);
        }
        // (An object's private copy takes as much as asked: the object can
        // end before the last page.)
        let asked = len;
        let Some(len) = self.pages(len) else { return err(errno::ENOMEM) };
        let anonymous = flags & mman::MAP_ANONYMOUS != 0;
        let mut hflags = match flags & mman::MAP_TYPE {
            mman::MAP_SHARED | mman::MAP_SHARED_VALIDATE => libc::MAP_SHARED,
            mman::MAP_PRIVATE => libc::MAP_PRIVATE,
            _ => return err(errno::EINVAL),
        };
        if anonymous {
            hflags |= libc::MAP_ANON;
        }
        if flags & mman::MAP_FIXED != 0 {
            hflags |= libc::MAP_FIXED;
        }
        if flags & mman::MAP_NORESERVE != 0 {
            hflags |= libc::MAP_NORESERVE;
        }
        let noreplace = flags & mman::MAP_FIXED_NOREPLACE != 0 && flags & mman::MAP_FIXED == 0;
        // `MAP_FIXED` below 4 GiB, over what macOS keeps there: memory in
        // fwe's shadow of it ([`crate::lowmem`]), not code.
        let low = fixed
            && !noreplace
            && crate::lowmem::low(addr, self.page_up(len))
            && crate::room::held();
        if low {
            let why = if prot & mman::PROT_EXEC != 0 {
                Some("code below 4 GiB is not run".to_string())
            } else if crate::mmgroup::group() != 0 {
                Some("memory below 4 GiB in an address space other processes share".to_string())
            } else {
                crate::lowmem::grant(addr, self.page_up(len)).err().map(str::to_string)
            };
            if let Some(why) = why {
                self.tracer.note(&format!("mmap at {addr:#x}+{len:#x}: {why}"));
                return err(errno::ENOMEM);
            }
        }
        // A fixed address in the translated range is placed at its host
        // address; the guest gets its own address back. (Without a fixed
        // address, `addr` is only a hint.)
        if fixed && crate::uaccess::crosses(addr, self.page_up(len)) {
            return err(errno::EINVAL);
        }
        let mut haddr = if fixed { crate::uaccess::g2h(addr) } else { addr };
        #[cfg(target_os = "macos")]
        if fixed && !low && haddr < crate::room::LOWEST_MAPPABLE {
            low_memory_noted(haddr);
        }
        let mut placed = false;
        let mut placed_roomy = false;
        if !fixed && crate::mmgroup::group() != 0 {
            // Somewhere free in every process the address space is shared
            // with (its code runs by translation, so it needs no room for
            // stubs).
            let hint = if addr == 0 { MMAP_HINT } else { addr & !(self.page_size - 1) };
            match self.place(hint, len, self.page_size) {
                Some(at) => {
                    haddr = at;
                    hflags |= libc::MAP_FIXED;
                    placed_roomy = true;
                }
                None => return err(errno::ENOMEM),
            }
        } else if !fixed && addr != 0 && crate::room::claim(self.page_up(addr), len) {
            // A hint all free in the guest's room is taken, as Linux takes
            // a free hint (the host, which sees the room as taken, would
            // place it elsewhere).
            haddr = self.page_up(addr);
            hflags |= libc::MAP_FIXED;
            placed_roomy = true;
        } else if !fixed {
            if let Some(at) = self.platform.place_mapping(self.page_up(len)) {
                haddr = at;
                hflags |= libc::MAP_FIXED;
                placed = true;
            } else if addr == 0
                && self.page_up(len) >= ROOMY_FROM
                && (!anonymous || prot == mman::PROT_NONE || prot & mman::PROT_EXEC != 0)
            {
                // A large mapping of a file, or an inaccessible one, can be
                // a library's whole span, reserved before its code is
                // mapped over it at a fixed address, as dynamic loaders do;
                // large executable memory is code itself. Code longer than
                // a branch reaches needs room for stubs below it as well as
                // above, which a fixed mapping cannot move to find. So it
                // goes where there is room on both sides. Large data (a
                // heap, an arena) fills upwards with the rest: mappings
                // side by side are one host region, which each fork copies
                // whole, not one each.
                if let Some(at) = Self::roomy_place(self.page_up(len)) {
                    haddr = at;
                    hflags |= libc::MAP_FIXED;
                    placed_roomy = true;
                } else {
                    haddr = MMAP_HINT;
                }
            } else if addr == 0 {
                // Left to the host, a mapping goes in the first gap it fits,
                // among the program's image, its break and fwe's own memory,
                // where code might find no room for its stubs within reach (a
                // library a dynamic loader maps). From a place well above
                // them, mappings fill upwards, the space past the latest one
                // free.
                haddr = MMAP_HINT;
            }
            // The host places on its own pages, and only in its window
            // where the guest's room is held: on the guest's pages, or in
            // the room, a place is reserved, as roomy ones are.
            if !placed && !placed_roomy && crate::room::held() {
                // In the room, where nothing is mapped over the place
                // before this call's own mapping (the kernel's mapping
                // calls are one at a time; this process's address space is
                // its own alone): taken as the room's index and the
                // guest's record have it free, with no host call.
                let guest = |s: u64, e: u64| {
                    // The record has guest addresses: a host range's own,
                    // and those translated to it (a program moved up).
                    let r = crate::maps::record();
                    let mut held = r.held_in(s, e);
                    for (lo, n, host) in crate::uaccess::translations() {
                        let (a, b) = (s.max(host), e.min(host + n));
                        if a < b {
                            let moved = r.held_in(a - host + lo, b - host + lo);
                            held.extend(
                                moved.into_iter().map(|(x, y)| (x - lo + host, y - lo + host)),
                            );
                        }
                    }
                    held
                };
                let align = self.page_size.max(host_page_size());
                match crate::room::take(haddr & !(self.page_size - 1), len, align, guest) {
                    Some(at) => {
                        haddr = at;
                        hflags |= libc::MAP_FIXED;
                        placed_roomy = true;
                    }
                    None => return err(errno::ENOMEM),
                }
            } else if !placed && !placed_roomy && self.page_size > host_page_size() {
                match Self::aligned_place(haddr & !(self.page_size - 1), len, self.page_size) {
                    Some(at) => {
                        haddr = at;
                        hflags |= libc::MAP_FIXED;
                        placed_roomy = true;
                    }
                    None => return err(errno::ENOMEM),
                }
            }
        }

        // Executable mappings are created writable so the backend can prepare
        // the code, then switched to the requested protections. Shared file
        // mappings are made private for this, since the code is modified.
        let exec = prot & mman::PROT_EXEC != 0;
        // A private mapping of a file with no name: shared on the host,
        // never writable there (see [`Ranges::file_views`]); in a group, a
        // copy from the start ([`own_all_views`]).
        let view = !anonymous
            && !exec
            && hflags & libc::MAP_PRIVATE != 0
            && crate::mmgroup::group() == 0
            && crate::host::unlinked(fd as i32);
        if view {
            hflags = (hflags & !libc::MAP_PRIVATE) | libc::MAP_SHARED;
        }
        // Code in a file shared and open for writing (a JIT's code mapped
        // twice through a memfd, writable and executable): it changes
        // through the file's other mappings, so it is mapped shared as it
        // is, never executable on the host, and runs by translation where
        // the backend translates.
        let changing = exec
            && !anonymous
            && hflags & libc::MAP_SHARED != 0
            && self.platform.translates_jit()
            && crate::host::sys::fcntl(fd as i32, libc::F_GETFL, 0) & libc::O_ACCMODE
                == libc::O_RDWR;
        // It, and memory mapped writable and executable (a JIT's), runs by
        // translation: never prepared, its words as the program wrote them.
        // So does code mapped in an address space other processes share
        // ([`crate::mmgroup`]): prepared in place, it would hold each one's
        // stubs.
        let translated = changing
            || ((wants_write_exec(prot) || exec && crate::mmgroup::group() != 0)
                && self.platform.translates_jit());
        let exec = exec && !translated;
        let initial_prot = if translated {
            (host_prot(prot) & !libc::PROT_EXEC) | libc::PROT_READ
        } else if exec {
            if hflags & libc::MAP_SHARED != 0 && !anonymous {
                hflags = (hflags & !libc::MAP_SHARED) | libc::MAP_PRIVATE;
            }
            libc::PROT_READ | libc::PROT_WRITE
        } else if view {
            host_prot(prot) & !libc::PROT_WRITE
        } else {
            host_prot(prot)
        };

        // A private mapping of an object (to run: one not to run is a view,
        // above) is memory of its own, a copy of the object's pages.
        let copied = object && hflags & libc::MAP_PRIVATE != 0;
        if copied {
            hflags |= libc::MAP_ANON;
        }
        let (host_fd, host_offset) =
            if anonymous || copied { (-1, 0) } else { (fd as i32, offset) };
        // A fixed place: none of fwe's own memory in it, which the guest
        // cannot have: `MAP_FIXED` cannot replace it (`ENOMEM`, as for a
        // place past its address space), and to `MAP_FIXED_NOREPLACE` the
        // place is taken (`EEXIST`), as it is where the guest's own memory
        // is; then the place is taken exactly.
        if fixed {
            let taken = if noreplace { errno::EEXIST } else { errno::ENOMEM };
            if noreplace && !crate::maps::record().areas_in(addr, addr + len).is_empty() {
                return err(errno::EEXIST);
            }
            if !low && crate::lowmem::touches_shadow(haddr, len) {
                self.tracer.note(&format!(
                    "mmap at {addr:#x}+{len:#x}: fwe's shadow of memory below 4 GiB there"
                ));
                return err(taken);
            }
            if !low && foreign(haddr, len) {
                self.tracer.note(&format!(
                    "mmap at {addr:#x}+{len:#x}: fwe's own memory there ({})",
                    host_occupants(addr, haddr, len)
                ));
                return err(taken);
            }
            if self.others_hold(haddr, len) {
                self.tracer.note(&format!(
                    "mmap at {addr:#x}+{len:#x}: another process of its address space holds it"
                ));
                return err(taken);
            }
            hflags |= libc::MAP_FIXED;
        }
        if flags & mman::MAP_FIXED != 0 {
            // A fixed mapping replaces what is there: the VM lets go of it
            // before the host frees it, and translations of code there go
            // (their pages' protections given back before the mapping
            // sets its own).
            self.platform.unmap_guest(addr, self.page_up(len));
            let _ = self.platform.jit_changed(haddr, self.page_up(len));
            self.platform.code_gone(haddr, self.page_up(len));
        }
        let mut retried = false;
        let guest = 'map: loop {
            // SAFETY: [guest] guest-requested mapping. MAP_FIXED can replace
            // guest memory, which is the guest's own business, exactly as on
            // Linux.
            let p = unsafe {
                libc::mmap(
                    haddr as *mut libc::c_void,
                    len as usize,
                    initial_prot,
                    hflags,
                    host_fd,
                    host_offset as libc::off_t,
                )
            };
            if p == libc::MAP_FAILED {
                let e = last_error();
                if low {
                    crate::lowmem::release(addr, self.page_up(len));
                }
                if placed {
                    // The range chosen for it goes back to the backend.
                    self.platform.release_host(haddr, self.page_up(len));
                } else if retried || placed_roomy {
                    // SAFETY: [ptr] the place reserved for it, not otherwise
                    // used.
                    unsafe { crate::room::unmap(haddr, len) };
                }
                return e;
            }
            let p = p as u64;
            if noreplace && p != haddr {
                // SAFETY: unmapping the mapping just created.
                self.unmap_host(p, len);
                return err(errno::EEXIST);
            }
            if copied && let Err(e) = copy_object(fd as i32, offset, p, asked, initial_prot) {
                // SAFETY: unmapping the mapping just created.
                self.unmap_host(p, len);
                return err(e);
            }
            let guest = if p == haddr && fixed { addr } else { p };
            // What was owed to the pages replaced goes with them.
            crate::lazycode::unmapped(p, self.page_up(len));
            SPACE.mapped(
                Latest { host: p, len: self.page_up(len), fresh: flags & mman::MAP_FIXED == 0 },
                view,
            );
            // Writable and executable: a JIT's code, run by translation
            // where the backend translates it.
            if translated {
                self.platform.jit_code(p, self.page_up(len));
            }
            if let Err(e) = self.platform.map_guest(guest, self.page_up(len), prot) {
                // SAFETY: unmapping the mapping just created.
                self.unmap_host(p, len);
                lock_ranges().forget_host(p, self.page_up(len));
                return err(e);
            }
            // A file's code prepared before: its image in place of the
            // file's pages ([`crate::prepcache::store_image`]).
            let file =
                if exec && !anonymous { crate::prepcache::FileId::of_fd(host_fd) } else { None };
            // (Of the pages the file holds: past its end, the mapping's
            // pages are not to be read, and stay as mapped.)
            let image_len = file.map_or(0, |id| {
                self.page_up(len).min(self.page_up(id.size().saturating_sub(offset)))
            });
            let image = file
                .filter(|_| image_len > 0)
                .map(|id| crate::prepcache::image_key(id, offset, image_len));
            let mapped = match &image {
                Some(key) => self.platform.map_image(key, p, image_len, final_prot(prot)),
                None => Ok(false),
            };
            if let Err(e) = mapped {
                // SAFETY: unmapping the mapping just created.
                self.unmap_host(p, len);
                lock_ranges().forget_host(p, self.page_up(len));
                return err(e);
            }
            if mapped == Ok(true) {
                self.tracer.note(&format!("code at {p:#x}+{image_len:#x} from its prepared image"));
                if image_len < self.page_up(len) {
                    // SAFETY: [ffi] the mapping's pages past the image, just
                    // made.
                    unsafe {
                        libc::mprotect(
                            (p + image_len) as *mut libc::c_void,
                            (self.page_up(len) - image_len) as usize,
                            final_prot(prot),
                        )
                    };
                }
                break guest;
            }
            if exec {
                // Translate the code. For a file-backed mapping, confine the
                // rewrite to the file's executable sections, so data mapped into
                // the same region — the symbol, string and hash tables that a
                // shared library's code segment can hold, as glibc's `libc.so.6`
                // does — is left untouched. An anonymous mapping, or a file
                // that is not a readable ELF, is translated whole.
                // File ranges in the mapping, as host addresses.
                let in_mapping = |ranges: Vec<(u64, u64)>| -> Vec<(u64, u64)> {
                    ranges
                        .into_iter()
                        .filter_map(|(foff, fsize)| {
                            let start = foff.max(offset);
                            let end = (foff + fsize).min(offset + len);
                            (start < end).then(|| (p + (start - offset), end - start))
                        })
                        .collect()
                };
                if let Some(key) = &image {
                    self.platform.image_begin(key);
                }
                let (prep, known) =
                    match if anonymous { None } else { exec_file_ranges(host_fd, file) } {
                        Some((sections, code)) => (in_mapping(sections), code.map(in_mapping)),
                        None => (vec![(p, self.page_up(len))], None),
                    };
                for (a, l) in prep {
                    // Kept by the file's identity and where the code is in
                    // it, with the known code as offsets from there.
                    let cache = file.map(|id| {
                        let k = known.as_ref().map(|k| {
                            k.iter()
                                .filter_map(|&(ka, kl)| {
                                    let lo = ka.max(a);
                                    let hi = (ka + kl).min(a + l);
                                    (lo < hi).then(|| (lo - a, hi - lo))
                                })
                                .collect::<Vec<_>>()
                        });
                        crate::prepcache::code_key(id, offset + (a - p), l, k.as_deref())
                    });
                    if let Err(e) =
                        self.platform.prepare_exec(a, l, known.as_deref(), cache.as_deref())
                    {
                        // SAFETY: unmapping the mapping just created.
                        self.unmap_host(p, len);
                        lock_ranges().forget_host(p, self.page_up(len));
                        // Where the guest left the place to fwe, and the host
                        // put the code with no room for its stubs within
                        // reach: once more, where there is.
                        if !fixed
                            && !placed
                            && !retried
                            && let Some(at) = Self::roomy_place(self.page_up(len))
                        {
                            self.tracer.note(&format!("code moved for room: {}", e.why));
                            haddr = at;
                            hflags |= libc::MAP_FIXED;
                            retried = true;
                            continue 'map;
                        }
                        return self.prepare_failed(e);
                    }
                }
                if let Some(key) = &image {
                    self.platform.keep_image(key, p, image_len);
                }
                // SAFETY: [ffi] changing protections of the mapping just
                // created.
                if unsafe { libc::mprotect(p as *mut libc::c_void, len as usize, final_prot(prot)) }
                    != 0
                {
                    let e = last_error();
                    // SAFETY: unmapping the mapping just created.
                    self.unmap_host(p, len);
                    lock_ranges().forget_host(p, self.page_up(len));
                    return e;
                }
                // Pages whose writes are owed are not to run yet.
                crate::lazycode::protected(p, self.page_up(len), final_prot(prot));
            }
            break guest;
        };
        guest as i64
    }

    /// Unmap guest host memory, or have the backend take it back
    /// ([`Platform::release_host`]). Returns 0 or a negated Linux errno.
    fn unmap_host(&mut self, addr: u64, len: u64) -> i64 {
        let _ = self.platform.jit_changed(addr, self.page_up(len));
        self.platform.code_gone(addr, self.page_up(len));
        crate::lazycode::unmapped(addr, self.page_up(len));
        if self.platform.release_host(addr, self.page_up(len)) {
            return 0;
        }
        // Low memory's shadow is held for it again.
        if crate::lowmem::in_shadow(addr, self.page_up(len)) {
            if let Some(guest) = crate::lowmem::guest_of(addr) {
                crate::lowmem::release(guest, self.page_up(len));
            }
            return 0;
        }
        // SAFETY: [guest] unmapping guest memory, at the guest's request or a
        // mapping fwe just made for it: whole guest pages.
        ret(unsafe { crate::room::unmap(addr, self.page_up(len)) })
    }

    fn munmap_call(&mut self, addr: u64, len: u64) -> i64 {
        if let Some(r) = self.platform.memory(MemCall::Munmap { addr, len }, &mut self.brk) {
            return r;
        }
        if crate::uaccess::crosses(addr, self.page_up(len)) {
            return err(errno::EINVAL);
        }
        if crate::lowmem::touches_shadow(addr, self.page_up(len)) {
            self.tracer.note(&format!(
                "munmap at {addr:#x}+{len:#x}: fwe's shadow of memory below 4 GiB there"
            ));
            return err(errno::EINVAL);
        }
        let host = crate::uaccess::g2h(addr);
        let len = self.page_up(len);
        // The VM lets go of the memory before the host frees it.
        self.platform.unmap_guest(addr, len);
        // Only the guest's memory goes: the rest of the range is unmapped
        // space to the guest (which Linux unmaps without complaint), or
        // fwe's own, which stays. The latest mapping, unmapped whole (an
        // allocator's, at once), is the guest's, with no set looked at.
        let latest = SPACE.take_latest(host, len);
        let pieces = if latest.is_some() {
            Pieces::One(Some((host, host + len)))
        } else {
            guest_pieces(host, len)
        };
        let mut r = 0;
        for (s, e) in pieces {
            let x = self.unmap_host(s, e - s);
            if x != 0 {
                r = x;
            }
        }
        if r == 0 {
            SPACE.unmapped_after(host, addr, len, latest);
        } else if latest.is_some() {
            // Still mapped: the guest's, in the set.
            track(host, len);
        }
        r
    }

    /// A place for a mapping of `len` bytes with room before and after it
    /// for the stubs its code needs ([`Platform::prepare_exec`]): reserved
    /// (inaccessible), the room left free. Code longer than a branch reaches
    /// (128 MiB) needs both: its first sites reach only room before it.
    /// Asked for at [`MMAP_HINT`], as other mappings left to fwe are, away
    /// from the program's image and the break it grows. None if the host has
    /// no such place.
    fn roomy_place(len: u64) -> Option<u64> {
        const ROOM: u64 = 64 << 20;
        let at = Self::aligned_place(MMAP_HINT, len + 2 * ROOM, host_page_size())?;
        // SAFETY: [ptr] the head and tail of the place just reserved, let go.
        unsafe {
            crate::room::unmap(at, ROOM);
            crate::room::unmap(at + ROOM + len, ROOM);
        }
        Some(at + ROOM)
    }

    /// A place for `len` bytes starting on an `align` boundary (a guest
    /// page, at least the host's), reserved inaccessible, asked for near
    /// `hint`: a mapping is then made over it (`MAP_FIXED`), so no other
    /// thread's can take it meanwhile. None if the host has no such place.
    fn aligned_place(hint: u64, len: u64, align: u64) -> Option<u64> {
        // The guest's room, where it is held: the host would place it in
        // its window, which is the host's.
        if crate::room::held() {
            return crate::room::place(hint, len, align.max(host_page_size()));
        }
        let slack = align.saturating_sub(host_page_size());
        let whole = len.checked_add(slack)?;
        // SAFETY: [ffi] a fresh inaccessible mapping of fwe's; what lies
        // outside the aligned place is let go.
        unsafe {
            let p = libc::mmap(
                hint as *mut libc::c_void,
                whole as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                PLACE_FD,
                0,
            );
            if p == libc::MAP_FAILED {
                return None;
            }
            let p = p as u64;
            let at = p.next_multiple_of(align);
            if at > p {
                crate::room::unmap(p, (at - p) as u64);
            }
            if p + whole > at + len {
                crate::room::unmap(at + len, (p + whole - at - len) as u64);
            }
            Some(at)
        }
    }

    /// The guest's answer to a failed [`Platform::prepare_exec`], with the
    /// reason in the trace.
    fn prepare_failed(&self, e: crate::PrepareFailed) -> i64 {
        self.tracer.note(&format!("code not prepared: {}", e.why));
        err(e.errno)
    }

    fn mprotect_call(&mut self, addr: u64, len: u64, prot: u64) -> i64 {
        if let Some(r) = self.platform.memory(MemCall::Mprotect { addr, len, prot }, &mut self.brk)
        {
            return r;
        }
        if crate::uaccess::crosses(addr, self.page_up(len)) {
            return err(errno::EINVAL);
        }
        if crate::lowmem::touches_shadow(addr, self.page_up(len)) {
            self.tracer.note(&format!(
                "mprotect at {addr:#x}+{len:#x}: fwe's shadow of memory below 4 GiB there"
            ));
            return err(errno::ENOMEM);
        }
        if prot & mman::PROT_EXEC != 0
            && crate::lowmem::low(addr, self.page_up(len))
            && crate::lowmem::in_shadow(crate::uaccess::g2h(addr), self.page_up(len))
        {
            self.tracer
                .note(&format!("mprotect at {addr:#x}+{len:#x}: code below 4 GiB is not run"));
            return err(errno::EACCES);
        }
        let a = crate::uaccess::g2h(addr) as *mut libc::c_void;
        // Not yet written pages of a file view stay unwritable on the host
        // (see [`Ranges::file_views`]); made executable, a copy (code is
        // prepared in place).
        let views: Vec<(u64, u64)> = {
            let len = self.page_up(len);
            lock_ranges()
                .file_views
                .range(..a as u64 + len)
                .rev()
                .take_while(|&(_, &e)| e > a as u64)
                .map(|(&s, &e)| (s.max(a as u64), e.min(a as u64 + len)))
                .collect()
        };
        if prot & mman::PROT_EXEC != 0 {
            for &(s, e) in &views {
                if let Err(e) = own_copy(s, e - s) {
                    return e;
                }
                remove_range(&mut lock_ranges().file_views, s, e - s);
            }
        }
        // Code a JIT makes executable runs by translation where the backend
        // translates it: never executable on the host, nothing written. Not
        // code executable already and unwritten since, made executable
        // again (glibc's dynamic linker adds `PROT_BTI` to every object
        // built for it so): it runs as it did, as prepared.
        let unchanged = prot & (mman::PROT_EXEC | mman::PROT_WRITE) == mman::PROT_EXEC
            && crate::maps::record().all_code(addr, self.page_up(len));
        let translated = self.platform.translates_jit();
        let translated = if translated {
            let held = self.platform.jit_changed(a as u64, self.page_up(len));
            held || !unchanged
        } else {
            false
        };
        // (Readable: fwe reads the code to translate it.)
        let host = if translated && prot & mman::PROT_EXEC != 0 {
            (final_prot(prot) & !libc::PROT_EXEC) | libc::PROT_READ
        } else {
            final_prot(prot)
        };
        // A file view's pages (none once made executable) never writable on
        // the host: its object might be open only for reading, which the host
        // refuses to map writable (`EACCES`).
        let mut views = if prot & mman::PROT_EXEC == 0 { views } else { Vec::new() };
        views.sort_unstable();
        let mut r = 0;
        let mut at = a as u64;
        let end = a as u64 + self.page_up(len);
        for (s, e) in views.iter().copied().chain([(end, end)]) {
            for (from, to, p) in [(at, s, host), (s, e, host & !libc::PROT_WRITE)] {
                if r == 0 && to > from {
                    // SAFETY: [guest] guest-requested protection change of
                    // guest memory, a piece of the range asked for.
                    r = ret(unsafe {
                        libc::mprotect(from as *mut libc::c_void, (to - from) as usize, p)
                    });
                }
            }
            at = e;
        }
        if r == 0 && translated && prot & mman::PROT_EXEC != 0 {
            self.platform.jit_code(a as u64, self.page_up(len));
        }
        if r == 0 {
            // Code with writes owed: made writable, they are made first.
            crate::lazycode::protected(a as u64, self.page_up(len), final_prot(prot));
        }
        if r == 0 {
            self.platform.protect_guest(addr, self.page_up(len), prot);
        }
        r
    }

    /// A fault the guest took at host address `addr`: if it is below a
    /// `MAP_GROWSDOWN` mapping, which nothing else is within Linux's guard
    /// gap (256 pages) of where it would then start, the mapping grows
    /// down to `addr`'s page, as Linux grows a stack, and the access is
    /// retried. Whether it grew.
    pub fn stack_fault(&mut self, addr: u64) -> bool {
        // No stack that grows down above it: nothing to grow, and no
        // group's lock waited for (looked at again under it).
        if lock_ranges().grows_down.range(addr..).next().is_none() {
            return false;
        }
        let held = crate::mmgroup::lock();
        let grown = self.grow_stack(addr);
        if let (Some(held), Some((s, e))) = (held, grown) {
            self.share(&[(s, e, crate::mmgroup::Kind::Memory)]);
            drop(held);
        }
        grown.is_some()
    }

    /// [`Self::stack_fault`]'s growth: the range it mapped, if it grew.
    fn grow_stack(&mut self, addr: u64) -> Option<(u64, u64)> {
        const GAP_PAGES: u64 = 256;
        let page = self.page_size;
        let (start, end) = lock_ranges().grows_down.range(addr..).next().map(|(&s, &e)| (s, e))?;
        let new_start = addr & !(page - 1);
        let gap = GAP_PAGES * page;
        let below = crate::maps::record().areas_in(new_start.saturating_sub(gap), new_start);
        if !below.is_empty() || any_mapped(new_start, start - new_start) {
            return None;
        }
        // Within `RLIMIT_STACK` and `RLIMIT_AS`, as Linux's
        // `acct_stack_growth`.
        let (stack, _) = crate::rlimits::get(fwe_abi::resource::RLIMIT_STACK);
        if end - new_start > stack || !self.may_expand(start - new_start, false, None) {
            return None;
        }
        let area = crate::maps::record().areas_in(start, start + page);
        let top = area.first()?;
        let prot = host_prot(top.value.prot);
        let host = crate::uaccess::g2h(new_start);
        if !map_fixed_anon(host, start - new_start, prot) {
            return None;
        }
        track(host, start - new_start);
        crate::maps::record().mapped(new_start, start - new_start, top.value.prot, false, None);
        let mut r = lock_ranges();
        r.grows_down.remove(&start);
        r.grows_down.insert(new_start, end);
        drop(r);
        crate::maps::publish();
        Some((new_start, start))
    }

    /// A write the guest made at host address `addr` faulted: if it is a
    /// page of a file view not yet written that the guest can write, the
    /// page becomes a copy of itself (see [`Ranges::file_views`]), and the
    /// write is tried again.
    pub fn view_fault(&mut self, addr: u64) -> bool {
        let held = crate::mmgroup::lock();
        let copied = self.copy_view(addr);
        if let (Some(held), Some(page)) = (held, copied) {
            let guest = crate::uaccess::guest_of(page);
            self.share(&[(guest, guest + self.page_size, crate::mmgroup::Kind::Memory)]);
            drop(held);
        }
        copied.is_some()
    }

    /// [`Self::view_fault`]'s copy: the page copied, if it was one.
    fn copy_view(&mut self, addr: u64) -> Option<u64> {
        let page = addr & !(self.page_size - 1);
        if !lock_ranges().file_views.range(..=page).next_back().is_some_and(|(_, &e)| e > page) {
            return None;
        }
        let guest = crate::uaccess::guest_of(page);
        let p = crate::maps::record().areas_in(guest, guest + 1).into_iter().next()?;
        if p.value.prot & mman::PROT_WRITE == 0 {
            return None;
        }
        if own_copy(page, self.page_size).is_err() {
            return None;
        }
        // SAFETY: [guest] the page just copied, guest memory; its protections
        // as the guest set them.
        unsafe {
            libc::mprotect(
                page as *mut libc::c_void,
                self.page_size as usize,
                final_prot(p.value.prot),
            )
        };
        remove_range(&mut lock_ranges().file_views, page, self.page_size);
        Some(page)
    }

    /// `msync(addr, len, flags)`: the host's, on the same memory.
    pub(crate) fn sys_msync(&mut self, addr: u64, len: u64, flags: u64) -> i64 {
        if let Some(r) = self.platform.memory(MemCall::Msync { addr, len, flags }, &mut self.brk) {
            return r;
        }
        if addr & (self.page_size - 1) != 0 {
            return err(errno::EINVAL);
        }
        let Some(flags) = crate::host::msync_flags_to_host(flags) else {
            return err(errno::EINVAL);
        };
        let len = self.page_up(len);
        if crate::uaccess::crosses(addr, len) {
            return err(errno::EINVAL);
        }
        // Each mapping in the range synced; locked memory is not to be
        // invalidated (`EBUSY`), and a hole fails the call (`ENOMEM`) once
        // the rest is synced, as Linux has it.
        let areas = crate::maps::record().areas_in(addr, addr + len);
        if flags & libc::MS_INVALIDATE != 0 && areas.iter().any(|p| p.value.locked) {
            return err(errno::EBUSY);
        }
        let mut at = addr;
        let mut hole = false;
        for p in &areas {
            hole |= p.start > at;
            at = p.end;
            let host = crate::uaccess::g2h(p.start);
            // SAFETY: [guest] syncing guest memory at the guest's request, a
            // range that is mapped.
            let r = ret(unsafe {
                libc::msync(host as *mut libc::c_void, (p.end - p.start) as usize, flags)
            });
            if r < 0 {
                return r;
            }
        }
        if hole || at < addr + len { err(errno::ENOMEM) } else { 0 }
    }

    /// `mlock`, `mlock2` (`flags`) and `munlock` (`lock` false): the range,
    /// widened to whole pages, needs to be mapped, and a caller without
    /// `CAP_IPC_LOCK` can lock no more than its `RLIMIT_MEMLOCK` (none at
    /// all if that is 0). The host wires the pages as far as it lets a
    /// user process ([`wire`]); Linux's root can lock far more, and what a
    /// program sees of a locked page is the same.
    fn mlock_call(&mut self, addr: u64, len: u64, flags: u64, lock: bool) -> i64 {
        if lock && flags & !mman::MLOCK_ONFAULT != 0 {
            return err(errno::EINVAL);
        }
        let start = addr & !(self.page_size - 1);
        let Some(end) = addr.checked_add(len).map(|e| self.page_up(e)) else {
            return err(errno::ENOMEM);
        };
        if end == start {
            return 0;
        }
        if lock && !self.creds.has(crate::caps::CAP_IPC_LOCK) {
            let soft = crate::syscalls::own_limit_of(fwe_abi::resource::RLIMIT_MEMLOCK);
            if soft == 0 {
                return err(errno::EPERM);
            }
            // What it would have locked: this range and what else is.
            let (already, all) = {
                let r = crate::maps::record();
                (r.locked_in(start, end), r.locked_bytes())
            };
            if all - already + (end - start) > soft {
                return err(errno::ENOMEM);
            }
        }
        if mapped(start, end - start) { 0 } else { err(errno::ENOMEM) }
    }

    /// `mlockall(flags)` and `munlockall` (`flags` `None`): checked as Linux
    /// checks them (see [`Kernel::sys_mlock`]).
    fn mlockall_call(&mut self, flags: Option<u64>) -> i64 {
        let Some(flags) = flags else { return 0 };
        let all = mman::MCL_CURRENT | mman::MCL_FUTURE | mman::MCL_ONFAULT;
        if flags == 0 || flags & !all != 0 || flags == mman::MCL_ONFAULT {
            return err(errno::EINVAL);
        }
        if !self.creds.has(crate::caps::CAP_IPC_LOCK) {
            let soft = crate::syscalls::own_limit_of(fwe_abi::resource::RLIMIT_MEMLOCK);
            if soft == 0 {
                return err(errno::EPERM);
            }
            // Locking what is mapped now needs to fit the limit.
            if flags & mman::MCL_CURRENT != 0 && crate::maps::record().total_bytes() > soft {
                return err(errno::ENOMEM);
            }
        }
        0
    }

    pub(crate) fn sys_madvise(&mut self, addr: u64, len: u64, advice: u64) -> i64 {
        // MADV_HWPOISON and MADV_SOFT_OFFLINE are the administrator's.
        if matches!(advice, mman::MADV_HWPOISON | mman::MADV_SOFT_OFFLINE)
            && !self.creds.has(crate::caps::CAP_SYS_ADMIN)
        {
            return err(errno::EPERM);
        }
        let Checked { hole, areas } = match self.madvise_check(addr, len, advice) {
            Ok(None) => return 0,
            Ok(Some(checked)) => checked,
            Err(e) => return err(e),
        };
        if !hole {
            return self.madvise_apply(addr, len, advice, &areas);
        }
        // Given to each mapping in the range, then the hole reported.
        for p in &areas {
            let r = self.madvise_apply(p.start, p.end - p.start, advice, std::slice::from_ref(p));
            if r < 0 {
                return r;
            }
        }
        err(errno::ENOMEM)
    }

    /// `madvise`'s arguments, checked as Linux checks them: advice it
    /// knows (no `MADV_MERGEABLE` without KSM), an aligned start, a range
    /// that does not wrap (`EINVAL`); then each mapping in the range for the
    /// advice: discarding, deactivating or paging out locked memory,
    /// freeing or wiping on fork memory that is not private and anonymous,
    /// removing pages of what is not a shared file (`EINVAL`). `None` for an empty range (nothing to do),
    /// else whether the range has a hole, which fails the call (`ENOMEM`)
    /// once the advice is given to the rest, and the mappings in it.
    fn madvise_check(&self, addr: u64, len: u64, advice: u64) -> Result<Option<Checked>, i32> {
        const KNOWN: [u64; 25] = [
            0, 1, 2, 3, 4, 8, 9, 10, 11, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 100, 101,
            102, 103,
        ];
        let end = addr.checked_add(self.page_up(len)).filter(|_| len <= u64::MAX - self.page_size);
        if !KNOWN.contains(&advice) || addr & (self.page_size - 1) != 0 || end.is_none() {
            return Err(errno::EINVAL);
        }
        if len == 0 {
            return Ok(None);
        }
        let end = end.unwrap_or(addr);
        let areas = crate::maps::record().areas_in(addr, end);
        let mut at = addr;
        let mut hole = false;
        for p in &areas {
            hole |= p.start > at;
            at = p.end;
            let a = &p.value;
            let anonymous = a.private_anonymous();
            let bad = match advice {
                // MADV_DONTNEED, MADV_FREE, MADV_REMOVE, MADV_GUARD_INSTALL:
                // not locked memory.
                4 | 8 | 9 if a.locked => true,
                mman::MADV_GUARD_INSTALL if a.locked => true,
                // MADV_COLD, MADV_PAGEOUT: not locked memory, which stays
                // resident (Linux's `can_madv_lru_vma`).
                20 | 21 if a.locked => true,
                8 | 18 => !anonymous,
                // MADV_REMOVE: a file's pages (shared anonymous memory is
                // one too, as Linux's shmem).
                9 => anonymous,
                _ => false,
            };
            if bad {
                return Err(errno::EINVAL);
            }
            // MADV_REMOVE frees the file's blocks: only through a shared
            // mapping that can write it.
            if advice == mman::MADV_REMOVE && !(a.shared && !a.nowrite) {
                return Err(errno::EACCES);
            }
        }
        Ok(Some(Checked { hole: hole || at < end, areas }))
    }

    /// [`Self::sys_madvise`]'s advice given, the arguments checked, to the
    /// mappings `areas` of the range.
    fn madvise_apply(&mut self, addr: u64, len: u64, advice: u64, areas: &[Piece<Area>]) -> i64 {
        // Sealed memory, read-only and anonymous, is not to be discarded:
        // MADV_DONTNEED, FREE, REMOVE, DONTFORK, WIPEONFORK and
        // DONTNEED_LOCKED.
        if matches!(
            advice,
            mman::MADV_DONTNEED
                | mman::MADV_FREE
                | mman::MADV_REMOVE
                | mman::MADV_DONTFORK
                | mman::MADV_WIPEONFORK
                | mman::MADV_DONTNEED_LOCKED
        ) && addr & (self.page_size - 1) == 0
            && crate::maps::record()
                .any_sealed_read_only(addr, addr.saturating_add(self.page_up(len)))
        {
            return err(errno::EPERM);
        }
        let call = MemCall::Madvise { addr, len, advice };
        if let Some(r) = self.platform.memory(call, &mut self.brk) {
            return r;
        }
        if addr & (self.page_size - 1) != 0 {
            return err(errno::EINVAL);
        }
        let len = self.page_up(len);
        if crate::uaccess::crosses(addr, len) {
            return err(errno::EINVAL);
        }
        let host = crate::uaccess::g2h(addr);
        match advice {
            mman::MADV_DONTNEED => {
                // The VM lets go of the pages before the host replaces them,
                // then maps the new ones (whatever the outcome, so the
                // guest keeps the mappings it had).
                self.platform.replacing_guest(addr, len);
                // Code translated from it goes, its pages writable again
                // (the protection the fresh pages take).
                self.platform.jit_discarded(host, len);
                let r = dontneed(areas.iter().map(|p| {
                    let (start, end) = (p.start.max(addr), p.end.min(addr + len));
                    let host = crate::uaccess::g2h(start);
                    // The guest's protection, unless the host's differs:
                    // code (prepared, or switched for writing) and poisoned
                    // memory.
                    #[cfg(target_os = "macos")]
                    let fresh = p.value.private_anonymous().then(|| {
                        if p.value.prot & mman::PROT_EXEC != 0 || any_poisoned(start, end) {
                            region_prot(host)
                        } else {
                            host_prot(p.value.prot)
                        }
                    });
                    Discard {
                        host,
                        len: end - start,
                        #[cfg(target_os = "macos")]
                        fresh,
                    }
                }));
                self.platform.remapped_guest(addr, len);
                r
            }
            // As MADV_DONTNEED, locked memory too.
            mman::MADV_DONTNEED_LOCKED => self.madvise_apply(addr, len, mman::MADV_DONTNEED, areas),
            // MADV_REMOVE: the file's (or shared memory's) pages read as
            // zeros, in every mapping of it, as when Linux frees them.
            mman::MADV_REMOVE => {
                for p in areas {
                    let (start, end) = (p.start.max(addr), p.end.min(addr + len));
                    zero_guest(start, end - start);
                }
                0
            }
            // What a fork child has mapped.
            mman::MADV_DONTFORK => {
                add_range(&mut lock_ranges().dont_fork, addr, len);
                0
            }
            mman::MADV_DOFORK => {
                remove_range(&mut lock_ranges().dont_fork, addr, len);
                0
            }
            // The pages' contents let go (private memory reads as zero
            // again once the guard goes), and an access a SIGSEGV.
            mman::MADV_GUARD_INSTALL => {
                let private: Vec<Piece<Area>> =
                    areas.iter().filter(|p| p.value.private_anonymous()).cloned().collect();
                for p in &private {
                    let (start, end) = (p.start.max(addr), p.end.min(addr + len));
                    let r = self.madvise_apply(
                        start,
                        end - start,
                        mman::MADV_DONTNEED,
                        std::slice::from_ref(p),
                    );
                    if r < 0 {
                        return r;
                    }
                }
                add_range(&mut lock_ranges().guard, addr, len);
                // SAFETY: [guest] guest memory the guest makes guard pages of.
                ret(unsafe {
                    libc::mprotect(host as *mut libc::c_void, len as usize, libc::PROT_NONE)
                })
            }
            // Accessible again, as the mapping is.
            mman::MADV_GUARD_REMOVE => {
                remove_range(&mut lock_ranges().guard, addr, len);
                for p in areas {
                    let (start, end) = (p.start.max(addr), p.end.min(addr + len));
                    let r = self.mprotect_call(start, end - start, p.value.prot);
                    if r < 0 {
                        return r;
                    }
                }
                0
            }
            mman::MADV_FREE => {
                // SAFETY: [guest] advisory call on guest memory.
                unsafe { libc::madvise(host as *mut libc::c_void, len as usize, libc::MADV_FREE) };
                0
            }
            mman::MADV_NORMAL | mman::MADV_RANDOM | mman::MADV_SEQUENTIAL | mman::MADV_WILLNEED => {
                // Hints, which Linux takes for any mapped memory (the host
                // refuses some, for memory it cannot read).
                // SAFETY: [guest] advisory call on guest memory; values match
                // the host's.
                unsafe {
                    libc::madvise(host as *mut libc::c_void, len as usize, advice as libc::c_int)
                };
                0
            }
            // The pages fail, as memory that broke does.
            mman::MADV_HWPOISON => {
                // SAFETY: [guest] guest memory the guest asked to poison.
                unsafe { libc::mprotect(host as *mut libc::c_void, len as usize, libc::PROT_NONE) };
                add_range(&mut lock_ranges().poisoned, addr, len);
                0
            }
            // Left out of a core dump, or back in it.
            mman::MADV_DONTDUMP => {
                add_range(&mut lock_ranges().dont_dump, addr, len);
                0
            }
            mman::MADV_DODUMP => {
                remove_range(&mut lock_ranges().dont_dump, addr, len);
                0
            }
            // Zero in a fork child, or kept again.
            mman::MADV_WIPEONFORK => {
                add_range(&mut lock_ranges().wipe_on_fork, host, len);
                0
            }
            mman::MADV_KEEPONFORK => {
                remove_range(&mut lock_ranges().wipe_on_fork, host, len);
                0
            }
            // Other advice (huge pages, merging, ...) has no host
            // equivalent and no effect on program semantics.
            _ => 0,
        }
    }

    /// `mremap`'s arguments, checked as Linux checks them: its flags, an
    /// aligned old address, `MREMAP_FIXED` and `MREMAP_DONTUNMAP` only with
    /// `MREMAP_MAYMOVE` (the latter keeping the size), a new length, an
    /// aligned new address that does not overlap the old range (`EINVAL`);
    /// then the old range, which needs to be mapped, one mapping without a gap
    /// (`EFAULT`); then a new length the address space holds (`ENOMEM`).
    fn mremap_check(
        &self,
        old: u64,
        old_len: u64,
        new_len: u64,
        flags: u64,
        new_addr: u64,
    ) -> Result<(), i32> {
        use mman::{MREMAP_DONTUNMAP, MREMAP_FIXED, MREMAP_MAYMOVE};
        let page = self.page_size;
        let may_move = flags & MREMAP_MAYMOVE != 0;
        if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0
            || old & (page - 1) != 0
            || flags & MREMAP_FIXED != 0 && !may_move
            || flags & MREMAP_DONTUNMAP != 0 && (!may_move || old_len != new_len)
            || self.pages(new_len).is_none_or(|l| l == 0)
        {
            return Err(errno::EINVAL);
        }
        let (old_len, new_len) = (self.page_up(old_len), self.page_up(new_len));
        // (`mremap_to`: a new place on a page, in the address space, apart
        // from the old.)
        let top = task_size();
        if flags & MREMAP_FIXED != 0
            && (new_addr & (page - 1) != 0
                || new_len > top
                || new_addr > top - new_len
                || new_addr < old + old_len && old < new_addr.saturating_add(new_len))
        {
            return Err(errno::EINVAL);
        }
        // An old range past the address space is not mapped (`EFAULT`).
        if old > top || old_len.max(page) > top - old {
            return Err(errno::EFAULT);
        }
        let areas = crate::maps::record().areas_in(old, old + old_len.max(page));
        let mut at = old;
        for p in &areas {
            if p.start > at {
                break;
            }
            at = p.end;
        }
        if areas.is_empty() || at < old + old_len.max(page) {
            return Err(errno::EFAULT);
        }
        // Longer than the address space: no room to grow into or move to,
        // as Linux's search for a place finds none (`ENOMEM`).
        if new_len > top {
            return Err(errno::ENOMEM);
        }
        Ok(())
    }

    /// `mremap`, checked already ([`Self::mremap_check`]): a range shrunk
    /// in place, grown in place where the space after it is free, or moved
    /// (`MREMAP_MAYMOVE`, `MREMAP_FIXED`) with its pages, which keep their
    /// contents and sharing. A grown part continues the mapping: the same
    /// file, further on, or new anonymous memory. Code (an executable
    /// mapping, which fwe has prepared where it is) is not grown or moved
    /// (`ENOMEM`).
    fn mremap_call(
        &mut self,
        old: u64,
        old_len: u64,
        new_len: u64,
        flags: u64,
        new_addr: u64,
    ) -> i64 {
        let call = MemCall::Mremap { old, old_len, new_len, flags, new_addr };
        if let Some(r) = self.platform.memory(call, &mut self.brk) {
            return r;
        }
        let old_len = self.page_up(old_len);
        let new_len = self.page_up(new_len);
        let fixed = flags & mman::MREMAP_FIXED != 0;
        if crate::uaccess::crosses(old, old_len)
            || fixed && crate::uaccess::crosses(new_addr, new_len)
        {
            return err(errno::EINVAL);
        }
        if crate::lowmem::touches_shadow(old, old_len)
            || fixed && crate::lowmem::touches_shadow(new_addr, new_len)
        {
            self.tracer.note(&format!(
                "mremap at {old:#x}+{old_len:#x}: fwe's shadow of memory below 4 GiB there"
            ));
            return err(errno::EINVAL);
        }
        // Memory below 4 GiB ([`crate::lowmem`]) shrinks in place, and
        // moves and grows nowhere.
        let grows = new_len > old_len || fixed;
        if grows && crate::lowmem::in_shadow(crate::uaccess::g2h(old), old_len) {
            self.tracer.note(&format!(
                "mremap at {old:#x}+{old_len:#x}: memory below 4 GiB is not moved or grown"
            ));
            return err(errno::EINVAL);
        }
        let host = crate::uaccess::g2h(old);
        if new_len <= old_len && !fixed {
            if new_len < old_len {
                let tail = host + new_len;
                // The VM lets go of the tail before the host frees it.
                self.platform.unmap_guest(old + new_len, old_len - new_len);
                self.unmap_host(tail, old_len - new_len);
                untrack(tail, old_len - new_len);
            }
            return old as i64;
        }
        let areas = crate::maps::record().areas_in(old, old + old_len);
        if areas.iter().any(|p| p.value.prot & mman::PROT_EXEC != 0) {
            return err(errno::ENOMEM);
        }
        // What a grown part continues: the last mapping, from its end.
        use crate::vmas::Mapping;
        let Some(last) = areas.last().map(|p| (p.value.at(p.end - p.start), p.end)) else {
            return err(errno::EFAULT);
        };
        #[cfg(not(target_os = "macos"))]
        {
            let _ = last;
            // SAFETY: [guest] the guest's own memory, as it asks; the host is
            // Linux.
            let r = unsafe {
                libc::mremap(
                    host as *mut libc::c_void,
                    old_len as usize,
                    new_len as usize,
                    flags as i32,
                    crate::uaccess::g2h(new_addr) as *mut libc::c_void,
                )
            };
            if r == libc::MAP_FAILED {
                return last_error();
            }
            untrack(host, old_len);
            track(r as u64, new_len);
            if r as u64 == crate::uaccess::g2h(new_addr) && fixed {
                new_addr as i64
            } else {
                r as i64
            }
        }
        #[cfg(target_os = "macos")]
        {
            let (area, end) = last;
            let extra = new_len.saturating_sub(old_len);
            // In place, where the space after it is free.
            if !fixed
                && !any_mapped(old + old_len, extra)
                && !self.others_hold(host + old_len, extra)
                && self.grow_at(host + old_len, extra, &area, host + (end - old))
            {
                track(host + old_len, extra);
                if let Err(e) = self.platform.map_guest(old + old_len, extra, area.prot) {
                    return err(e);
                }
                return old as i64;
            }
            if flags & mman::MREMAP_MAYMOVE == 0 {
                return err(errno::ENOMEM);
            }
            // Where it goes: the place asked for, emptied, or a new one.
            let (dest, guest) = if fixed {
                // None of fwe's own memory there, which the guest cannot
                // have (as for a fixed `mmap`).
                let to = crate::uaccess::g2h(new_addr);
                if foreign(to, new_len) {
                    self.tracer.note(&format!(
                        "mremap to {new_addr:#x}+{new_len:#x}: fwe's own memory there ({})",
                        host_occupants(new_addr, to, new_len)
                    ));
                    return err(errno::ENOMEM);
                }
                if self.others_hold(to, new_len) {
                    return err(errno::ENOMEM);
                }
                let r = self.munmap_call(new_addr, new_len);
                if r < 0 {
                    return r;
                }
                (crate::uaccess::g2h(new_addr), new_addr)
            } else {
                // A fresh inaccessible reservation for the move, on a guest
                // page.
                match self.place(MMAP_HINT, new_len, self.page_size) {
                    Some(p) => (p, p),
                    None => return err(errno::ENOMEM),
                }
            };
            let keep = old_len.min(new_len);
            // Code with writes owed has them made before it moves.
            crate::lazycode::settle(host, old_len);
            if !region::move_pages(host, dest, keep)
                || extra > 0 && !self.grow_at(dest + old_len, extra, &area, host + (end - old))
            {
                if !fixed {
                    // SAFETY: [ptr] the reservation made above, nothing else.
                    unsafe { crate::room::unmap(dest, new_len) };
                }
                return err(errno::ENOMEM);
            }
            // The old range: let go, or with `MREMAP_DONTUNMAP` mapped still,
            // its memory new (zero, for private anonymous memory).
            self.platform.unmap_guest(old, old_len);
            if flags & mman::MREMAP_DONTUNMAP != 0 {
                let prot = host_prot(areas[0].value.prot);
                map_fixed_anon(host, old_len, prot);
            } else {
                self.unmap_host(host, old_len);
                untrack(host, old_len);
            }
            // `MADV_WIPEONFORK` stays with the memory it was given.
            let wiped =
                lock_ranges().wipe_on_fork.range(..host + old_len).any(|(_, &end)| end > host);
            remove_range(&mut lock_ranges().wipe_on_fork, host, old_len);
            if wiped {
                add_range(&mut lock_ranges().wipe_on_fork, dest, keep);
            }
            track(dest, new_len);
            if let Err(e) = self.platform.map_guest(guest, new_len, area.prot) {
                return err(e);
            }
            guest as i64
        }
    }

    /// Map `[at, at + len)` as the continuation of mapping `area`, whose
    /// last part ends at host address `end_of` (its file there, further on,
    /// or anonymous memory like it). Whether it did.
    #[cfg(target_os = "macos")]
    fn grow_at(&mut self, at: u64, len: u64, area: &crate::maps::Area, end_of: u64) -> bool {
        if len == 0 {
            return true;
        }
        let prot = host_prot(area.prot);
        let share = if area.shared { libc::MAP_SHARED } else { libc::MAP_PRIVATE };
        if !matches!(area.object.name, crate::maps::Name::Path(_) | crate::maps::Name::Exe) {
            // SAFETY: [ffi] a fixed mapping over a range the caller found free.
            let p = unsafe {
                libc::mmap(
                    at as *mut libc::c_void,
                    len as usize,
                    prot,
                    share | libc::MAP_ANON | libc::MAP_FIXED,
                    -1,
                    0,
                )
            };
            return p as u64 == at;
        }
        // A file of fwe's store: each part from the object of its extent.
        let parts = match store_data(area) {
            Some(id) => {
                let read_only = !(area.shared && area.prot & mman::PROT_WRITE != 0);
                match crate::filestore::data::pieces(id, area.object.offset, len, read_only) {
                    Ok(p) => p,
                    Err(_) => return false,
                }
            }
            None => match mapped_file(area, end_of - 1) {
                Ok(fd) => vec![(fd, area.object.offset, area.object.offset + len)],
                Err(_) => return false,
            },
        };
        parts.iter().all(|(fd, from, to)| {
            let here = at + (from - area.object.offset);
            // SAFETY: [ffi] a fixed mapping over a range the caller found free,
            // of a descriptor closed when it drops, the mapping keeping
            // the file.
            let p = unsafe {
                libc::mmap(
                    here as *mut libc::c_void,
                    (to - from) as usize,
                    prot,
                    share | libc::MAP_FIXED,
                    std::os::fd::AsRawFd::as_raw_fd(fd),
                    *from as libc::off_t,
                )
            };
            p as u64 == here
        })
    }
}

/// Fill new private memory `[at, at + len)`, of host protections `prot`,
/// with the pages of host shared memory object `fd` from `offset` (the host
/// reads such an object only through a mapping). `offset` need not be a
/// multiple of the host's page (the VM's guest pages are smaller): the
/// object is mapped from the host page holding it.
pub fn copy_object(fd: i32, offset: u64, at: u64, len: u64, prot: i32) -> Result<(), i32> {
    let page = crate::host::sys::sysconf(libc::_SC_PAGESIZE) as u64;
    let delta = offset % page;
    let span = (delta + len) as usize;
    let src = crate::hostmap::HostMap::file(fd, offset - delta, span, libc::PROT_READ, true)
        .map_err(crate::host::errno_to_linux)?;
    // SAFETY: [ffi] `[at, at + len)` is the caller's new memory, made writable
    // for the copy and given its protections after; `src` maps `span`
    // bytes, `len` of them from `delta`.
    unsafe {
        let writable = prot & libc::PROT_WRITE != 0;
        if !writable {
            libc::mprotect(at as *mut libc::c_void, len as usize, prot | libc::PROT_WRITE);
        }
        std::ptr::copy_nonoverlapping(
            (src.addr() as *const u8).add(delta as usize),
            at as *mut u8,
            len as usize,
        );
        if !writable {
            libc::mprotect(at as *mut libc::c_void, len as usize, prot);
        }
    }
    Ok(())
}

/// A part of a file mapping's range and what maps it: a host descriptor,
/// the part `[from, from + len)` of the file, and where in the descriptor
/// it starts.
struct FilePart {
    fd: std::os::fd::OwnedFd,
    from: u64,
    len: u64,
    at: u64,
}

/// Whether `fd` is `/dev/zero`.
fn is_dev_zero(fd: i32) -> bool {
    let mut st: libc::stat = crate::host::sys::zeroed();
    let ok = crate::host::sys::fstat(fd, &mut st) == 0;
    ok && crate::devnodes::linux_numbers_of_host(&st).is_some_and(|n| (n.major, n.minor) == (1, 5))
}

/// Whether `extra` more mappings would pass `vm.max_map_count` (Linux
/// refuses a new one once there are more than it). Read only where a
/// process has many: below a thousand, none passes.
fn too_many_maps(extra: usize) -> bool {
    let n = crate::maps::count() + extra;
    n >= 1024 && crate::sysctl::number(b"vm/max_map_count").is_some_and(|max| n as i64 > max.max(0))
}

/// The data id of the file of fwe's store that `area` maps, if it maps
/// one (its held descriptor is an object of the file's data).
fn store_data(area: &crate::maps::Area) -> Option<u64> {
    let held = area.object.held.as_ref()?;
    match crate::memobj::identify(std::os::fd::AsRawFd::as_raw_fd(&*held.0))? {
        (crate::filestore::data::KIND, object, _) => {
            Some(crate::filestore::data::of_object(object).0)
        }
        _ => None,
    }
}

/// A descriptor of the file `area` maps, whose host mapping is at host
/// address `addr`, to map more of it by: the one the mapping holds for a
/// file with no name, a System V segment's memory found by its id, or the
/// file opened again by its name, for reading and for writing too if a
/// shared mapping of it is writable.
fn mapped_file(area: &crate::maps::Area, addr: u64) -> Result<std::os::fd::OwnedFd, i32> {
    use std::os::fd::{AsRawFd, FromRawFd};
    if let Some(held) = &area.object.held {
        let d = crate::fdtable::dup_transient(held.0.as_raw_fd())?;
        // SAFETY: [ffi] a descriptor just made, owned by the result.
        return Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(d) });
    }
    let writable = area.shared && area.prot & mman::PROT_WRITE != 0;
    if area.object.dev == crate::sysvipc::SEGMENT_DEV
        && let Some(r) = crate::sysvipc::current()
    {
        return crate::sysvipc::segment_of(&r, area.object.ino as i32, !writable);
    }
    let path = region_file(addr).ok_or(errno::EINVAL)?;
    let c = std::ffi::CString::new(path).map_err(|_| errno::EINVAL)?;
    let mode = if writable { libc::O_RDWR } else { libc::O_RDONLY };
    // SAFETY: [ffi] a NUL-terminated path.
    let fd = unsafe { libc::open(c.as_ptr(), mode | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(crate::host::errno_to_linux(crate::host::last_errno()));
    }
    // SAFETY: [ffi] a descriptor just opened, owned by the result.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// The host path of the file mapped at host address `addr`.
#[cfg(target_os = "macos")]
fn region_file(addr: u64) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: [ffi] a buffer of its stated length.
    let n = unsafe {
        libc::proc_regionfilename(libc::getpid(), addr, buf.as_mut_ptr().cast(), buf.len() as u32)
    };
    (n > 0).then(|| {
        buf.truncate(n as usize);
        buf
    })
}

/// Another host than macOS has no fwe mappings to name.
#[cfg(not(target_os = "macos"))]
fn region_file(_addr: u64) -> Option<Vec<u8>> {
    None
}

impl Ranges {
    /// The sets, in [`crate::mmgroup::Change::sets`]'s order, each one's
    /// pieces within the range `len` bytes long at host address `host`
    /// and guest address `guest` (by the addresses it keeps).
    fn sets_in(&self, host: u64, guest: u64, len: u64) -> Vec<Vec<(u64, u64)>> {
        let (hend, gend) = (host.saturating_add(len), guest.saturating_add(len));
        let mut v = Vec::with_capacity(8);
        for set in [&self.guest, &self.file_views, &self.wipe_on_fork] {
            v.push(pieces_of(set, host, hend).into_vec());
        }
        for set in [&self.grows_down, &self.poisoned, &self.dont_dump, &self.dont_fork, &self.guard]
        {
            v.push(pieces_of(set, guest, gend).into_vec());
        }
        v
    }

    /// Make the sets hold `sets` ([`Ranges::sets_in`]'s) within that
    /// range, and nothing else there.
    fn set_sets(&mut self, host: u64, guest: u64, len: u64, sets: &[Vec<(u64, u64)>]) {
        let ours = [
            (&mut self.guest, host),
            (&mut self.file_views, host),
            (&mut self.wipe_on_fork, host),
            (&mut self.grows_down, guest),
            (&mut self.poisoned, guest),
            (&mut self.dont_dump, guest),
            (&mut self.dont_fork, guest),
            (&mut self.guard, guest),
        ];
        for ((set, at), theirs) in ours.into_iter().zip(sets) {
            remove_range(set, at, len);
            for &(s, e) in theirs {
                add_range(set, s, e - s);
            }
        }
        if sets.get(1).is_some_and(|v| !v.is_empty()) {
            ANY_VIEWS.store(true, Ordering::SeqCst);
        }
        if sets.get(3).is_some_and(|v| !v.is_empty()) {
            ANY_GROWS_DOWN.store(true, Ordering::SeqCst);
        }
    }
}

/// Where a member's memory comes from as it takes on another's change
/// ([`adopt`]): the address space of the member that made it.
pub trait Source {
    /// Map host range `[host, host + len)` of the source here, at the same
    /// address, shared, with its protections, over what is there at once:
    /// this process's guest memory (`mine`, the pieces of the range it
    /// has) and the room. Anything else there (fwe's own) is not mapped
    /// over, and the call fails.
    fn map(&self, host: u64, len: u64, mine: &[(u64, u64)]) -> Result<(), i32>;
    /// The source's host protections in `[host, host + len)`, as `(start,
    /// end, prot)` pieces.
    fn protections(&self, host: u64, len: u64) -> Result<Vec<(u64, u64, libc::c_int)>, i32>;
}

/// The parts of `[start, end)` outside `by` (ranges in address order).
pub fn uncovered(start: u64, end: u64, by: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut at = start;
    for &(s, e) in by {
        if e <= at || s >= end {
            continue;
        }
        if s > at {
            out.push((at, s));
        }
        at = at.max(e);
    }
    if at < end {
        out.push((at, end));
    }
    out
}

/// Make this process's address space what `changes` say another member's
/// is ([`crate::mmgroup`]), its memory mapped from `source`. The caller
/// drops the translations of code in the changed ranges first, and
/// registers the ranges whose code runs by translation after.
pub fn adopt(changes: &[crate::mmgroup::Change], source: &dyn Source) -> Result<(), i32> {
    use crate::mmgroup::Kind;
    count_protection_change();
    let mut result = Ok(());
    for c in changes {
        let len = c.end - c.start;
        let host = crate::uaccess::g2h(c.start);
        let mut ranges = lock_ranges();
        match c.kind {
            Kind::Memory => {
                // The other member's memory takes the place of this one's
                // at once, mapped over it, as Linux's other threads see a
                // change: before it or after, never with nothing there (a
                // fetch there would fault, a copy fail). Where the other has
                // none (it unmapped), this one's goes back to the room.
                // fwe's own stays.
                let mine: Vec<(u64, u64)> =
                    pieces_of(&ranges.guest, host, host + len).into_iter().collect();
                let new = c.guest();
                for &(s, e) in &mine {
                    for (gs, ge) in uncovered(s, e, new) {
                        // SAFETY: [guest] guest memory the other member
                        // unmapped, as this one's now is.
                        unsafe { crate::room::unmap(gs, ge - gs) };
                    }
                }
                crate::lazycode::unmapped(host, len);
                for &(s, e) in new {
                    let over: Vec<(u64, u64)> = mine
                        .iter()
                        .map(|&(ms, me)| (ms.max(s), me.min(e)))
                        .filter(|&(a, b)| a < b)
                        .collect();
                    if let Err(e) = source.map(s, e - s, &over) {
                        result = Err(e);
                    }
                }
            }
            Kind::Protections => {
                for &(s, e) in c.guest() {
                    match source.protections(s, e - s) {
                        Ok(pieces) => {
                            for (from, to, prot) in pieces {
                                // SAFETY: [guest] guest memory, given the
                                // protections the other member's has.
                                let r = unsafe {
                                    libc::mprotect(
                                        from as *mut libc::c_void,
                                        (to - from) as usize,
                                        prot,
                                    )
                                };
                                if r != 0 {
                                    result =
                                        Err(crate::host::errno_to_linux(crate::host::last_errno()));
                                }
                            }
                        }
                        Err(e) => result = Err(e),
                    }
                }
            }
            Kind::Records => {}
        }
        ranges.set_sets(host, c.start, len, &c.sets);
        drop(ranges);
        let mut record = crate::maps::record();
        record.replace(c.start, c.end, c.areas.clone());
        record.set_whole(c.reservation, c.lock_future);
        drop(record);
        crate::mmgroup::set_brk(c.brk);
    }
    count_protection_change();
    crate::maps::publish();
    result
}

/// Make this process's records of its address space what `changes` say
/// another member's are ([`crate::mmgroup`]): the mappings, the break and
/// what the whole space keeps. For a backend whose guest memory is its own
/// (the VM backend's, which [`adopt`]'s host mappings do not reach), which
/// makes the memory so itself.
pub fn adopt_records(changes: &[crate::mmgroup::Change]) {
    for c in changes {
        let mut record = crate::maps::record();
        record.replace(c.start, c.end, c.areas.clone());
        record.set_whole(c.reservation, c.lock_future);
        drop(record);
        crate::mmgroup::set_brk(c.brk);
    }
    crate::maps::publish();
}

impl<P: Platform> Kernel<P> {
    /// Call `n` with arguments `a`, which can change the address space,
    /// made with the group's lock `held` and passed on to the group's other
    /// members ([`crate::mmgroup`]).
    pub(crate) fn in_shared_space(
        &mut self,
        n: u64,
        a: [u64; 6],
        held: crate::mmgroup::Held,
    ) -> i64 {
        self.take_group_brk();
        let brk = self.brk.current;
        let before = self.touched(n, &a, None, brk);
        let r = self.dispatch(n, a);
        let mut ranges = before;
        ranges.extend(self.touched(n, &a, Some(r), brk));
        self.share(&ranges);
        drop(held);
        r
    }

    /// The ranges call `n` with arguments `a` touched (guest addresses),
    /// and how: known before it runs (`r` none) and after it ran (`r` its
    /// result). `brk` is the break before it.
    fn touched(
        &self,
        n: u64,
        a: &[u64; 6],
        r: Option<i64>,
        brk: u64,
    ) -> Vec<(u64, u64, crate::mmgroup::Kind)> {
        use crate::mmgroup::Kind::{Memory, Protections, Records};
        use fwe_abi::nr;
        let page = |x: u64| x & !(self.page_size - 1);
        let span = |start: u64, len: u64| (page(start), self.page_up(start.saturating_add(len)));
        let mapping_at = |addr: u64| crate::maps::record().span_at(addr);
        let mut v = Vec::new();
        match (n, r) {
            (nr::SHMDT, None) => v.extend(mapping_at(a[0]).map(|(s, e)| (s, e, Memory))),
            (nr::MREMAP, None) => {
                let (s, e) = span(a[0], a[1]);
                v.push((s, e, Memory));
                // The destination of a fixed move is unmapped first, and
                // stays so if the move then fails.
                if a[3] & mman::MREMAP_FIXED != 0 {
                    let (s, e) = span(a[4], a[2]);
                    v.push((s, e, Memory));
                }
            }
            (_, None) => {}
            (nr::MMAP, Some(r)) => {
                // A failed `MAP_FIXED` might have unmapped what was there; a
                // failed `MAP_FIXED_NOREPLACE` changed nothing.
                let fixed = a[3] & mman::MAP_FIXED != 0;
                if r >= 0 {
                    let (s, e) = span(r as u64, a[1]);
                    v.push((s, e, Memory));
                } else if fixed {
                    let (s, e) = span(a[0], a[1]);
                    v.push((s, e, Memory));
                }
            }
            (nr::MREMAP, Some(r)) if r >= 0 => {
                let (s, e) = span(r as u64, a[2]);
                v.push((s, e, Memory));
            }
            (nr::SHMAT, Some(r)) if r >= 0 => {
                v.extend(mapping_at(r as u64).map(|(s, e)| (s, e, Memory)));
            }
            // An AIO context's ring, a page mapped at its id, made or gone.
            (nr::IO_SETUP, Some(0)) => {
                if let Ok(id) = crate::uaccess::read::<u64>(a[1]) {
                    v.push((id, id + self.page_size, Memory));
                }
            }
            (nr::IO_DESTROY, Some(0)) => v.push((a[0], a[0] + self.page_size, Memory)),
            (nr::BRK, Some(_)) => {
                let (old, new) = (brk, self.brk.current);
                let (s, e) = (page(old.min(new)), self.page_up(old.max(new)));
                v.push((s, e, Memory));
            }
            (nr::MUNMAP | nr::REMAP_FILE_PAGES, Some(_)) => {
                let (s, e) = span(a[0], a[1]);
                v.push((s, e, Memory));
            }
            (nr::MPROTECT | nr::PKEY_MPROTECT, Some(_)) => {
                let (s, e) = span(a[0], a[1]);
                v.push((s, e, Protections));
            }
            (nr::MADVISE, Some(_)) => {
                let (s, e) = span(a[0], a[1]);
                v.push((s, e, madvise_kind(a[2])));
            }
            (nr::MLOCK | nr::MLOCK2 | nr::MUNLOCK | nr::MSEAL, Some(_)) => {
                let (s, e) = span(a[0], a[1]);
                v.push((s, e, Records));
            }
            (nr::MLOCKALL | nr::MUNLOCKALL, Some(_)) => {
                let areas = crate::maps::record().areas();
                if let (Some(f), Some(l)) = (areas.first(), areas.last()) {
                    v.push((f.start, l.end, Records));
                }
            }
            (nr::PRCTL, Some(_)) if a[0] == fwe_abi::prctl::PR_SET_VMA => {
                let (s, e) = span(a[2], a[3]);
                v.push((s, e, Records));
            }
            // `PR_SET_MM`: the break, which every change carries.
            (_, Some(_)) => v.push((0, 0, Records)),
        }
        v
    }

    /// The break another member's change set ([`crate::mmgroup::take_brk`]),
    /// taken as this process's: with the group's lock held, before the
    /// break is read, passed on, or given to a fork child, so none of
    /// these sees one older than the group's.
    pub fn take_group_brk(&mut self) {
        if let Some(b) = crate::mmgroup::take_brk() {
            self.brk = b;
        }
    }

    /// Pass the state of `ranges` (guest addresses, and what changed in
    /// them) on to the group's other members, which make theirs so.
    pub(crate) fn share(&mut self, ranges: &[(u64, u64, crate::mmgroup::Kind)]) {
        if ranges.is_empty() || crate::mmgroup::group() == 0 {
            return;
        }
        self.take_group_brk();
        let (reservation, lock_future) = crate::maps::record().whole();
        let changes: Vec<crate::mmgroup::Change> = ranges
            .iter()
            .map(|&(start, end, kind)| {
                let len = end.saturating_sub(start);
                let host = crate::uaccess::g2h(start);
                crate::mmgroup::Change {
                    kind,
                    start,
                    end: start + len,
                    areas: crate::maps::record().areas_in(start, start + len),
                    sets: lock_ranges().sets_in(host, start, len),
                    brk: self.brk,
                    reservation,
                    lock_future,
                    code: self.platform.code_in(host, len),
                }
            })
            .collect();
        if let Err(e) = self.platform.share(&changes) {
            self.tracer.note(&format!("address space not passed on to the group: errno {e}"));
        }
    }

    /// Whether any of host range `[host, host + len)` is memory of another
    /// member's that is not the guest's: fwe's own there, which the
    /// guest's mapping would have to replace.
    fn others_hold(&self, host: u64, len: u64) -> bool {
        crate::mmgroup::group() != 0
            && self.platform.others_hold(host, len, guest_pieces(host, len).as_slice())
    }

    /// A place for `len` bytes on an `align` boundary near `hint`, reserved
    /// inaccessible, as [`Self::aligned_place`] gives one: in a group, one
    /// free in every member (a place another member's fwe holds is kept
    /// reserved while another is looked for, then let go).
    fn place(&self, hint: u64, len: u64, align: u64) -> Option<u64> {
        if crate::mmgroup::group() == 0 {
            return Self::aligned_place(hint, len, align);
        }
        // A hint all free in the guest's room (in every member, each of
        // which holds its own), taken as Linux takes a free hint.
        if hint != MMAP_HINT && hint.is_multiple_of(align) && crate::room::claim(hint, len) {
            if !self.others_hold(hint, len) {
                return Some(hint);
            }
            // SAFETY: [ptr] the place just claimed, nothing else.
            unsafe { crate::room::unmap(hint, len) };
        }
        let mut taken = Vec::new();
        let mut found = None;
        for _ in 0..64 {
            let Some(at) = Self::aligned_place(hint, len, align) else { break };
            if !self.others_hold(at, len) {
                found = Some(at);
                break;
            }
            taken.push(at);
        }
        for at in taken {
            // SAFETY: [ptr] reservations just made, nothing else.
            unsafe { crate::room::unmap(at, len) };
        }
        found
    }
}

/// What `madvise` advice `advice` changes ([`crate::mmgroup::Kind`]).
fn madvise_kind(advice: u64) -> crate::mmgroup::Kind {
    use crate::mmgroup::Kind;
    match advice {
        // A guard page's contents go as `MADV_DONTNEED`'s do: new memory.
        mman::MADV_DONTNEED
        | mman::MADV_DONTNEED_LOCKED
        | mman::MADV_REMOVE
        | mman::MADV_GUARD_INSTALL => Kind::Memory,
        mman::MADV_GUARD_REMOVE | mman::MADV_HWPOISON => Kind::Protections,
        _ => Kind::Records,
    }
}

#[cfg(test)]
mod uncovered_tests {
    use super::uncovered;

    /// The parts of a range that ranges in address order leave: before,
    /// between and after them, none where they cover it.
    #[test]
    fn the_parts_left() {
        assert_eq!(uncovered(10, 50, &[]), vec![(10, 50)]);
        assert_eq!(uncovered(10, 50, &[(0, 15), (20, 30), (45, 60)]), vec![(15, 20), (30, 45)]);
        assert_eq!(uncovered(10, 50, &[(0, 100)]), vec![]);
        assert_eq!(uncovered(10, 50, &[(0, 10), (50, 60)]), vec![(10, 50)]);
        assert_eq!(uncovered(10, 50, &[(20, 30), (25, 40)]), vec![(10, 20), (40, 50)]);
    }
}

#[cfg(test)]
mod limit_tests {
    use super::fits;
    use crate::rlimits::Memory;

    const INF: u64 = fwe_abi::resource::RLIM_INFINITY;

    /// `RLIMIT_AS` bounds every mapping, `RLIMIT_DATA` data alone, both in
    /// whole pages; a soft data limit of 0 lets data up to the hard one.
    #[test]
    fn mappings_fit_the_memory_limits_as_linux_counts_them() {
        let page = 0x4000;
        let space = Memory { space: 10 * page, data: INF, data_hard: INF };
        assert!(fits(space, page, 8 * page, 0, 2 * page, false));
        assert!(!fits(space, page, 8 * page, 0, 3 * page, false));
        // A limit not of whole pages counts the pages within it.
        assert!(!fits(Memory { space: 10 * page + 1, ..space }, page, 10 * page, 0, page, false));
        let data = Memory { space: INF, data: 4 * page, data_hard: 8 * page };
        assert!(fits(data, page, 100 * page, 2 * page, 2 * page, true));
        assert!(!fits(data, page, 100 * page, 2 * page, 3 * page, true));
        assert!(fits(data, page, 100 * page, 2 * page, 30 * page, false));
        let valgrind = Memory { data: 0, ..data };
        assert!(fits(valgrind, page, 0, 0, 8 * page, true));
        assert!(!fits(valgrind, page, 0, 0, 9 * page, true));
    }
}

#[cfg(test)]
mod pieces_tests {
    use super::{BTreeMap, Pieces, add_range, pieces_of};

    /// A set's pieces within a range: in address order, clipped to it,
    /// whatever the set holds below and above, the same as every range of
    /// the set looked at in turn.
    #[test]
    fn the_pieces_within_a_range_are_found_from_its_end_down() {
        let mut set = BTreeMap::new();
        for (at, len) in [(0x1000, 0x1000), (0x3000, 0x2000), (0x6000, 0x1000), (0x9000, 0x1000)] {
            add_range(&mut set, at, len);
        }
        let every = |start: u64, end: u64| -> Vec<(u64, u64)> {
            set.iter()
                .filter(|&(&s, &e)| s < end && e > start)
                .map(|(&s, &e)| (s.max(start), e.min(end)))
                .collect()
        };
        for (start, end) in
            [(0, 0x1_0000), (0x3800, 0x6800), (0x2000, 0x3000), (0x6000, 0x7000), (0x4000, 0x4800)]
        {
            let found = pieces_of(&set, start, end);
            assert_eq!(found.as_slice(), every(start, end).as_slice(), "{start:#x}..{end:#x}");
            assert_eq!(found.clone().into_iter().collect::<Vec<_>>(), every(start, end));
        }
        assert_eq!(pieces_of(&set, 0x2000, 0x3000), Pieces::One(None));
        assert_eq!(pieces_of(&set, 0x6000, 0x7000), Pieces::One(Some((0x6000, 0x7000))));
    }
}

/// The first fixed mapping this process asked for below what macOS maps
/// for an arm64 program (0: none), which [`low_memory_at_end`] names.
#[cfg(target_os = "macos")]
static LOW_ASKED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The host process that asked for it ([`LOW_ASKED`]): a fork child
/// inherits the parent's ask, which is not its own.
#[cfg(target_os = "macos")]
static LOW_ASKER: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// A fixed mapping asked for at host address `at`, below what macOS maps
/// for an arm64 program ([`crate::room::LOWEST_MAPPABLE`]), that is not
/// given memory there ([`crate::lowmem`] gives `MAP_FIXED` some): fails as
/// the host fails it, noted in the trace, and kept for the process's end
/// ([`low_memory_at_end`]). (HotSpot tries 0x90000000 with
/// `MAP_FIXED_NOREPLACE` for its heap and goes elsewhere when refused.)
#[cfg(target_os = "macos")]
fn low_memory_noted(at: u64) {
    crate::trace::note_to_file(&format!(
        "fwe: memory at {at:#x} asked for, below 4 GiB, which macOS keeps from every arm64 program"
    ));
    let me = crate::host::pid().get();
    if LOW_ASKER.load(std::sync::atomic::Ordering::Relaxed) != me {
        LOW_ASKED.store(at, std::sync::atomic::Ordering::Relaxed);
        LOW_ASKER.store(me, std::sync::atomic::Ordering::Relaxed);
    }
}

/// This process ends with Linux wait status `status`: if it failed (a
/// status other than 0) after asking for memory below 4 GiB itself (not
/// its parent before a fork), standard error says so, naming the VM, whose
/// memory has no such floor. A program that is refused and goes
/// elsewhere, and ends well, prints nothing of it.
pub fn low_memory_at_end(status: i32) {
    #[cfg(target_os = "macos")]
    {
        let at = LOW_ASKED.load(std::sync::atomic::Ordering::Relaxed);
        let own = LOW_ASKER.load(std::sync::atomic::Ordering::Relaxed) == crate::host::pid().get();
        if at != 0 && own && status != 0 {
            eprintln!(
                "fwe: memory at {at:#x} asked for, below 4 GiB, which macOS keeps from every \
                 arm64 program: a program that needs it (Wine) runs in fwe's VM (fwe --vm)"
            );
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = status;
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    fn map(len: usize, prot: libc::c_int, flags: libc::c_int) -> u64 {
        // SAFETY: [ffi] a fresh anonymous mapping for the test.
        let p =
            unsafe { libc::mmap(std::ptr::null_mut(), len, prot, flags | libc::MAP_ANON, -1, 0) };
        assert_ne!(p, libc::MAP_FAILED);
        p as u64
    }

    /// Let go of a test's own mapping, which the host placed.
    fn unmap(at: u64, len: usize) {
        #[expect(clippy::disallowed_methods, reason = "a test's own, host-placed mapping")]
        // SAFETY: [ffi] the test's own mapping, which nothing uses after.
        unsafe {
            libc::munmap(at as *mut libc::c_void, len)
        };
    }

    /// A word of a file shared through two mappings, one of them from an
    /// offset into the file, is the same memory to both: the same object,
    /// at its offset in it.
    #[test]
    fn a_shared_mapping_tells_its_offset_in_its_object() {
        let page = host_page_size() as usize;
        let mut file = std::env::temp_dir();
        file.push(format!("fwe-sharing-{}", std::process::id()));
        let f = std::fs::File::create_new(&file).expect("made");
        let _ = std::fs::remove_file(&file);
        f.set_len(3 * page as u64).expect("sized");
        use std::os::fd::AsRawFd;
        let mapped = |offset: usize, len: usize| {
            // SAFETY: [shared] a fresh shared mapping of the test's own file.
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    f.as_raw_fd(),
                    offset as libc::off_t,
                )
            };
            assert_ne!(p, libc::MAP_FAILED);
            // SAFETY: [ptr] the mapping just made; touched so it has an object.
            unsafe { (p as *mut u8).write_volatile(1) };
            p as u64
        };
        let whole = mapped(0, 3 * page);
        let second = mapped(page, page);
        let in_whole = region::sharing(whole + page as u64 + 8).expect("mapped");
        let in_second = region::sharing(second + 8).expect("mapped");
        assert_eq!(in_second.map(|(_, offset)| offset), Some(page as u64 + 8));
        assert_eq!(in_whole, in_second);
        let r = region::query(second).expect("mapped");
        assert!(!r.private() && r.tag == 0, "{r:?}");
        unmap(whole, 3 * page);
        unmap(second, page);
    }

    /// A place held as the break's is ([`crate::host::Kept::Held`]) is one
    /// region of the host's however large, accessible at most as nothing,
    /// and the break grows over it as over any place.
    #[test]
    fn a_held_place_is_one_region_the_break_grows_over() {
        const LEN: u64 = 1 << 30;
        let page = host_page_size();
        // A free gigabyte: taken where the host puts it, let go, and held.
        let at = map(LEN as usize, libc::PROT_NONE, libc::MAP_PRIVATE);
        unmap(at, LEN as usize);
        crate::host::reserve_fixed(at, LEN, crate::host::Kept::Held).expect("held");
        unsafe extern "C" {
            static mach_task_self_: libc::mach_port_t;
        }
        // SAFETY: [ffi] this task's own port.
        let task = unsafe { mach_task_self_ };
        assert_eq!(region::tags_of(task, at, LEN), vec![(at, at + LEN, crate::room::PLACE_TAG)]);
        let r = region::query(at).expect("held");
        assert_eq!((r.start, r.size, r.protection, r.max_protection), (at, LEN, 0, 0), "{r:?}");
        assert!(crate::mm::map_fixed_anon(at, page, libc::PROT_READ | libc::PROT_WRITE));
        // SAFETY: [ptr] the page just mapped readable and writable.
        unsafe { (at as *mut u8).write_volatile(1) };
        let rest = region::query(at + page).expect("held");
        assert_eq!((rest.start, rest.size, rest.max_protection), (at + page, LEN - page, 0));
        unmap(at, LEN as usize);
    }

    /// A region tells its memory tag, and whether a file backs it, from
    /// its map entry.
    #[test]
    fn a_region_tells_its_tag_and_pager() {
        let page = host_page_size() as usize;
        const TAG: libc::c_int = 250;
        // SAFETY: [ffi] a fresh anonymous mapping, tagged (`VM_MAKE_TAG`).
        let tagged = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                2 * page,
                libc::PROT_READ,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                TAG << 24,
                0,
            )
        };
        assert_ne!(tagged, libc::MAP_FAILED);
        let tagged = tagged as u64;
        unsafe extern "C" {
            static mach_task_self_: libc::mach_port_t;
        }
        // SAFETY: [ffi] this task's own port.
        let task = unsafe { mach_task_self_ };
        assert_eq!(
            region::tags_of(task, tagged, 2 * page as u64),
            vec![(tagged, tagged + 2 * page as u64, TAG as u32)]
        );
        let r = region::query(tagged).expect("mapped");
        assert!(r.private_anonymous() && r.max_protection & libc::PROT_WRITE != 0, "{r:?}");
        let exe = std::fs::File::open(std::env::current_exe().expect("exe")).expect("opened");
        use std::os::fd::AsRawFd;
        // SAFETY: [ffi] a fresh read-only mapping of the test's own executable.
        let file = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                exe.as_raw_fd(),
                0,
            )
        };
        assert_ne!(file, libc::MAP_FAILED);
        // SAFETY: [ptr] the mapping just made, touched so its pager is there.
        let _ = unsafe { (file as *const u8).read_volatile() };
        let r = region::query(file as u64).expect("mapped");
        assert!(r.private() && !r.private_anonymous(), "{r:?}");
        let objects = region::objects(file as u64, page as u64);
        assert!(objects.len() == 1 && objects[0].file_backed && objects[0].id != 0, "{objects:?}");
        unmap(tagged, 2 * page);
        unmap(file as u64, page);
    }

    /// Private anonymous memory reads back as zero after `MADV_DONTNEED`;
    /// shared memory keeps its contents; protections are preserved.
    #[test]
    fn tracking_merges_and_splits_ranges() {
        // Far from anything the tests map, so concurrent tests do not
        // interfere with the ranges checked here.
        let base = 0x7a00_0000_0000;
        let here = |t: Vec<(u64, u64)>| -> Vec<(u64, u64)> {
            t.into_iter().filter(|&(s, _)| (base..base + 0x10_0000).contains(&s)).collect()
        };
        track(base, 0x4000);
        track(base + 0x4000, 0x4000);
        track(base + 0x10000, 0x4000);
        assert_eq!(here(tracked()), vec![(base, 0x8000), (base + 0x10000, 0x4000)]);
        untrack(base + 0x2000, 0x1000);
        assert_eq!(
            here(tracked()),
            vec![(base, 0x2000), (base + 0x3000, 0x5000), (base + 0x10000, 0x4000)]
        );
        untrack(base, 0x20000);
        assert_eq!(here(tracked()), vec![]);
    }

    /// The latest mapping is kept apart and put in the set when anything
    /// else comes; unmapped at once it never goes in, and what it replaced
    /// goes all the same.
    #[test]
    fn latest_mapping_goes_in_unless_unmapped_at_once() {
        let s = Space::new();
        let fresh = |host, len| Latest { host, len, fresh: true };
        let guest = |s: &Space| s.lock_as_they_are().guest.clone().into_iter().collect::<Vec<_>>();
        s.mapped(fresh(0x10000, 0x8000), false);
        assert!(guest(&s).is_empty());
        s.mapped(fresh(0x20000, 0x4000), false);
        assert_eq!(guest(&s), vec![(0x10000, 0x18000)]);
        s.unmapped(0x20000, 0x20000, 0x4000);
        assert!(!s.latest.is_kept());
        assert_eq!(guest(&s), vec![(0x10000, 0x18000)]);
        // Fixed over the middle of the first, then unmapped: the middle
        // goes.
        s.mapped(Latest { host: 0x12000, len: 0x2000, fresh: false }, false);
        s.unmapped(0x12000, 0x12000, 0x2000);
        assert_eq!(guest(&s), vec![(0x10000, 0x12000), (0x14000, 0x18000)]);
        // Unmapped other than whole: it went in first.
        s.mapped(fresh(0x30000, 0x4000), false);
        s.unmapped(0x30000, 0x30000, 0x2000);
        assert_eq!(
            s.lock().guest.clone().into_iter().collect::<Vec<_>>(),
            vec![(0x10000, 0x12000), (0x14000, 0x18000), (0x32000, 0x34000)]
        );
        // A marked range: mappings take the lock, and their marks go with
        // them.
        s.mapped(fresh(0x40000, 0x4000), false);
        s.lock().dont_fork.insert(0x40000, 0x44000);
        assert!(s.marked.load(Ordering::Acquire));
        s.mapped(fresh(0x50000, 0x4000), false);
        s.unmapped(0x40000, 0x40000, 0x4000);
        assert!(!s.marked.load(Ordering::Acquire), "the mark went with its range");
        s.unmapped(0x50000, 0x50000, 0x4000);
        assert_eq!(
            s.lock().guest.clone().into_iter().collect::<Vec<_>>(),
            vec![(0x10000, 0x12000), (0x14000, 0x18000), (0x32000, 0x34000)]
        );
    }

    /// Locked memory is wired on the host, and unwired again.
    #[test]
    fn locked_memory_is_wired_on_the_host() {
        let len = 1 << 16;
        let at = map(len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE);
        let rw = mman::PROT_READ | mman::PROT_WRITE;
        crate::maps::record().mapped(at, len as u64, rw, false, None);
        assert!(wire(at, len as u64, true), "wired");
        assert!(wire(at, len as u64, false), "unwired");
        unmap(at, len);
        crate::maps::record().unmapped(at, len as u64);
    }

    /// Private memory set to be shared on fork is written by the child for
    /// the parent to see (what a `vfork` child does), and goes back to
    /// being copied; `private_parts` leaves `MAP_SHARED` memory out.
    #[test]
    fn private_memory_can_be_shared_with_a_fork_child() {
        let len = 1 << 15;
        let private = map(len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE);
        let shared = map(len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED);
        let ranges = [(private, len as u64), (shared, len as u64)];
        assert_eq!(region::private_parts(&ranges), vec![(private, len as u64)]);
        let child_writes = |value: u8| {
            // SAFETY: [ffi] the child only writes into the mapping and exits.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                // SAFETY: [ffi] as above.
                unsafe {
                    (private as *mut u8).write(value);
                    libc::_exit(0)
                }
            }
            assert!(pid > 0);
            let mut status = 0;
            // SAFETY: [ffi] reaping the child just made.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            // SAFETY: [ptr] reading inside the mapping.
            unsafe { (private as *const u8).read() }
        };
        region::set_shared_on_fork(private, len as u64, true);
        assert_eq!(child_writes(7), 7);
        region::set_shared_on_fork(private, len as u64, false);
        assert_eq!(child_writes(9), 7);
        assert!(region::query(private).unwrap().private());
        unmap(private, len);
        unmap(shared, len);
    }

    #[test]
    fn dontneed_zero_fills_private_and_keeps_shared() {
        let len = 1 << 16;
        let private = map(len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE);
        let shared = map(len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED);
        let none = map(len, libc::PROT_NONE, libc::MAP_PRIVATE);
        // SAFETY: [ptr] writing inside the mappings just made.
        unsafe {
            (private as *mut u8).write(0xaa);
            (shared as *mut u8).write(0xbb);
        }
        let rw = libc::PROT_READ | libc::PROT_WRITE;
        let pieces = [(private, Some(rw)), (shared, None), (none, Some(libc::PROT_NONE))]
            .map(|(host, fresh)| Discard { host, len: len as u64, fresh });
        assert_eq!(dontneed(pieces), 0);
        // SAFETY: [ptr] reading inside the mappings.
        unsafe {
            assert_eq!((private as *const u8).read(), 0);
            assert_eq!((shared as *const u8).read(), 0xbb);
        }
        let r = region::query(none).unwrap();
        assert_eq!(r.protection & 7, 0, "PROT_NONE must survive");
        assert!(r.private_anonymous());
        unmap(private, len);
        unmap(shared, len);
        unmap(none, len);
    }
}
