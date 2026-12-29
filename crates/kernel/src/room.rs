//! The guest's room: the part of the host's address space below the
//! guest's top (`TASK_SIZE`) that was free as the native backend started,
//! held for the guest, but for the host's window [`TOP`]..[`HOST_END`].
//!
//! The native backend runs the guest in fwe's own address space. Left to
//! itself, the host places every mapping it is asked for anywhere in the
//! first gap that fits, from the bottom up: fwe's own memory (its file
//! store's views, its code) and the host libraries' (`malloc`'s regions,
//! thread stacks) would land among the guest's, where a program maps at
//! addresses of its choosing (a JVM's heap below 32 GiB, for compressed
//! pointers without a base; gVisor's Sentry mapping its application's
//! memory where the application asked, in another process whose listing
//! it read). So, as the native backend starts, every free range from the
//! lowest address the host maps ([`floor`]) to the guest's top is taken,
//! but the host's window: reserved inaccessible, with fwe's room tag
//! ([`TAG`]), its protection never changed (a guest's `mprotect` of
//! unmapped space fails before the host is asked). The window
//! is then the only free space below the top, and the host places there
//! what it is asked for anywhere.
//!
//! What the host keeps of the guest's address space ([`kept`]) is so
//! fixed as the backend starts, and `/proc/<pid>/maps` lists it: below
//! [`floor`], the window (fwe's translation tables among what is there),
//! what the host had mapped before (fwe's image, the dynamic loader, the
//! shared cache, the range macOS keeps from 63 GiB, `malloc`'s nano region
//! at 96 TiB), and
//! what lies past the highest address the host maps. Everything else is
//! the guest's, and stays so: a range a program finds free there, it can
//! map, now or later.
//!
//! The room is unmapped space to the guest: a guest mapping replaces part
//! of it (a fixed address, a hint, [`claim`]; a place fwe picks, [`place`],
//! or for a guest's mapping left to it, [`take`], which asks the host
//! nothing), and memory the guest lets go goes back to it ([`unmap`]),
//! never to the host. A host `fork` child inherits the room; a process that runs its
//! program in the VM instead lets it go ([`release`]), the VM's memory
//! being in a space of its own.

#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

/// The memory tag of the guest's room (`vmmap`'s "Memory Tag 242"; fwe's
/// stubs are 241).
pub const TAG: u32 = 242;

/// The memory tag of a place fwe holds for a mapping it is about to make
/// there ([`claim`], and the places `fwe_kernel::mm` and
/// [`crate::host::reserve_fixed`] reserve): the mapping made over it takes
/// its own, so one still tagged so is a place held and never filled.
pub const PLACE_TAG: u32 = 243;

/// The lowest address macOS maps for an arm64 process: it keeps the low
/// 4 GiB of every one (its `__PAGEZERO`, which a program linked with less
/// is killed at launch for).
#[cfg(target_os = "macos")]
pub const LOWEST_MAPPABLE: u64 = 1 << 32;

/// The lowest address the room can start at: [`LOWEST_MAPPABLE`].
#[cfg(target_os = "macos")]
const BOTTOM: u64 = LOWEST_MAPPABLE;

/// The end of the band a fresh process's host mappings fall in before its
/// own code runs: its image at 4 GiB and a slide, the dynamic loader,
/// `malloc`'s first regions and the main thread's stack, which stay below
/// `0x1_7000_0000` (seen over 400 starts on macOS 15 and 26). The room
/// starts past it, so a process that moves into a fresh fwe
/// (`fwe_native::moving`) finds the new image's start-up mappings clear of
/// the guest's memory it carries, wherever ASLR puts them. Its free parts
/// are held as the room is ([`hold`]), out of the host's reach.
#[cfg(target_os = "macos")]
pub const START_BAND_END: u64 = 6 << 30;

/// Where the room starts: past the lowest address the host maps anything
/// at (macOS arm64 refuses every mapping below the main executable's
/// image: its 4 GiB `__PAGEZERO`, and the slide below the image, which
/// ASLR places some way above 4 GiB, so the image is the task's lowest
/// region) and past [`START_BAND_END`]. What lies below is the host's, to
/// the guest as to fwe.
#[cfg(target_os = "macos")]
pub fn floor() -> u64 {
    static FLOOR: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *FLOOR.get_or_init(|| {
        let lowest = crate::mm::region::query(0).map_or(BOTTOM, |r| r.start.max(BOTTOM));
        lowest.max(START_BAND_END)
    })
}

pub use fwe_addrspace::room::{ANCHOR, HOST_END, TOP, TRAMPOLINE, in_window};
#[cfg(target_os = "macos")]
use fwe_addrspace::room::{ANCHOR_LEN, first_fit, note_free, note_taken, outside_window};

/// The room is held in this process.
#[cfg(target_os = "macos")]
static HELD: AtomicBool = AtomicBool::new(false);

/// What the host had mapped from [`floor`] to the guest's top as the room
/// was taken, as `(start, end, tag)`: the host's, outside the room (a fork
/// child's alike, as it inherits them).
#[cfg(target_os = "macos")]
static BEFORE: std::sync::OnceLock<Vec<(u64, u64, u32)>> = std::sync::OnceLock::new();

/// The end of the highest part of the address space the host let the room
/// take ([`hold`]): past it, up to the guest's top, the host maps nothing.
#[cfg(target_os = "macos")]
static CEILING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Whether the room is held in this process.
#[cfg(target_os = "macos")]
pub fn held() -> bool {
    HELD.load(SeqCst)
}

/// Without a room (another host), it is never held.
#[cfg(not(target_os = "macos"))]
pub fn held() -> bool {
    false
}

/// Whether the host had `[host, host + len)`, or part of it, mapped before
/// the room was taken ([`hold`]).
#[cfg(target_os = "macos")]
pub fn the_hosts_before(host: u64, len: u64) -> bool {
    let end = host.saturating_add(len);
    BEFORE.get().is_some_and(|b| b.iter().any(|&(s, e, _)| s < end && e > host))
}

/// The parts of the guest's address space from `min` up the host keeps
/// for itself while the room is held, merged, as host addresses: below
/// [`floor`], the host's window, what it had mapped as the room was taken
/// (fwe's image, the shared cache, the range macOS
/// keeps in every process from 63 GiB, `malloc`'s nano region), fwe's
/// shadow of the low 4 GiB ([`crate::lowmem`]), and what lies past the
/// highest address it maps, up to the guest's top. fwe maps
/// nothing of the guest's there, as Linux maps nothing over a mapping a
/// program cannot remove, so a guest's `/proc/<pid>/maps` lists them,
/// inaccessible: a program that looks for free address space there
/// (gVisor's Sentry, for its stub processes) finds them taken, and what it
/// finds free stays free of the host's. None when the room is not held (a
/// program in the VM, whose memory is a space of its own).
#[cfg(target_os = "macos")]
pub fn kept(min: u64) -> Vec<(u64, u64)> {
    if !HELD.load(SeqCst) {
        return Vec::new();
    }
    let mut out: Vec<(u64, u64)> = Vec::new();
    let top = crate::mm::task_size();
    let below = (min < floor()).then_some((min, floor()));
    let mut ranges: Vec<(u64, u64)> =
        BEFORE.get().into_iter().flatten().map(|&(s, e, _)| (s, e)).collect();
    ranges.push((TOP, HOST_END));
    ranges.extend(crate::lowmem::bias().map(|b| (b, b + crate::lowmem::TOP)));
    ranges.push((CEILING.load(SeqCst), top));
    ranges.sort_unstable();
    let ranges = ranges.into_iter().map(|(s, e)| (s.max(min), e.min(top)));
    for (s, e) in below.into_iter().chain(ranges).filter(|&(s, e)| s < e) {
        match out.last_mut() {
            Some(last) if last.1 >= s => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// Another host keeps no part of the guest's address space.
#[cfg(not(target_os = "macos"))]
pub fn kept(_min: u64) -> Vec<(u64, u64)> {
    Vec::new()
}

/// Claims of the room ([`claim`], [`place`]) one at a time, so two threads
/// never take the same part of it; and what of the room is free as far as
/// this process knows (start to end), where [`place`] looks first. It
/// learns of what the room gives ([`hold`], [`unmap`]) and what it takes
/// ([`claim`], [`place`]); a guest mapping made over the room otherwise (a
/// fixed address, another member of the address space's group) it finds
/// as it checks a place with the host, before taking it.
#[cfg(target_os = "macos")]
pub(crate) static CLAIMS: std::sync::Mutex<crate::vmas::Spans<()>> =
    std::sync::Mutex::new(crate::vmas::Spans::new());

#[cfg(target_os = "macos")]
mod mach {
    pub const VM_FLAGS_FIXED: i32 = 0;
    pub const VM_FLAGS_OVERWRITE: i32 = 0x4000;
    pub const VM_PROT_NONE: i32 = 0;
    pub const VM_PROT_ALL: i32 = 7;
    pub const VM_INHERIT_DEFAULT: u32 = 1;

    unsafe extern "C" {
        pub static mach_task_self_: u32;
        #[allow(clippy::too_many_arguments)]
        pub fn mach_vm_map(
            task: u32,
            address: *mut u64,
            size: u64,
            mask: u64,
            flags: i32,
            object: u32,
            offset: u64,
            copy: i32,
            cur_protection: i32,
            max_protection: i32,
            inheritance: u32,
        ) -> i32;
    }

    /// Fresh inaccessible memory at exactly `[at, at + len)`: over what is
    /// there with `overwrite`, else only where nothing is; tagged `tag`,
    /// accessible at most as `max`. Whether it was made.
    ///
    /// The two maximums cost the host differently. With [`VM_PROT_ALL`]
    /// (and the default inheritance) the host's `mach_vm_map` is a trap;
    /// with any other it is a Mach message, several times as long. But the
    /// host spends time in proportion to the size of every range that can
    /// be made accessible as a process forks, execs and ends: the room as
    /// first held (most of the guest's 128 TiB) at all would cost each
    /// process most of a second. So that is held at [`VM_PROT_NONE`], once
    /// per process, and only what a guest gives back (`munmap`, no larger
    /// than what it mapped) at all, through the trap.
    pub fn reserve(at: u64, len: u64, tag: u32, max: i32, overwrite: bool) -> bool {
        let flags =
            VM_FLAGS_FIXED | if overwrite { VM_FLAGS_OVERWRITE } else { 0 } | (tag << 24) as i32;
        let mut addr = at;
        // SAFETY: [ffi] new anonymous memory in this task, at an address the
        // caller owns (with `overwrite`) or where nothing is.
        let kr = unsafe {
            mach_vm_map(
                mach_task_self_,
                &mut addr,
                len,
                0,
                flags,
                0,
                0,
                0,
                VM_PROT_NONE,
                max,
                VM_INHERIT_DEFAULT,
            )
        };
        kr == 0 && addr == at
    }

    /// Fresh readable and writable memory of fwe's at exactly
    /// `[at, at + len)`, where nothing is, tagged fwe's own
    /// ([`crate::hostmap::OWN_TAG`]). Whether it was made.
    pub fn own_page(at: u64, len: u64) -> bool {
        const RW: i32 = 3;
        let flags = VM_FLAGS_FIXED | ((crate::hostmap::OWN_TAG as u32) << 24) as i32;
        let mut addr = at;
        // SAFETY: [ffi] new anonymous memory in this task, where nothing is.
        let kr = unsafe {
            mach_vm_map(
                mach_task_self_,
                &mut addr,
                len,
                0,
                flags,
                0,
                0,
                0,
                RW,
                RW,
                VM_INHERIT_DEFAULT,
            )
        };
        kr == 0 && addr == at
    }
}

/// The band macOS's allocator on Apple Silicon (libmalloc's xzone malloc)
/// places its ranges in, `[16 GiB, 63 GiB)`: as a process starts, before
/// its own code runs, it reserves 24 GiB at a random place in it for its
/// pointer range, at that address or not at all (it ends the process when
/// the address is taken), and later maps its memory over parts of that
/// reservation. The band is the guest's room, where Linux programs map at
/// addresses of their choosing (a JVM's heap at 30 GiB).
#[cfg(target_os = "macos")]
pub const ALLOCATOR_BAND: (u64, u64) = (16 << 30, 63 << 30);

/// The environment entry fwe's processes start with: under it macOS's
/// allocator is the one macOS 15 has (libmalloc runs xzone malloc only
/// under its default zero-on-free policy, which `MallocZeroOnFree=0`
/// turns off), which reserves nothing in [`ALLOCATOR_BAND`]. Freed memory
/// of fwe's own is then not cleared; the guest's memory is the guest's
/// allocator's, which this does not touch.
#[cfg(target_os = "macos")]
pub const HOST_ALLOCATOR_ENV: &str = "MallocZeroOnFree=0";

/// Whether the host has anything mapped in [`ALLOCATOR_BAND`]: as a
/// process starts, before it maps anything itself, macOS's allocator's
/// reservation ([`HOST_ALLOCATOR_ENV`] keeps it out).
#[cfg(target_os = "macos")]
pub fn allocator_band_taken() -> bool {
    crate::mm::region::query(ALLOCATOR_BAND.0).is_some_and(|r| r.start < ALLOCATOR_BAND.1)
}

/// Take every free range from [`floor`] to the guest's top, but the
/// host's window, as the guest's room, as the native backend starts,
/// before fwe or the host libraries map more.
#[cfg(target_os = "macos")]
pub fn hold() {
    let top = crate::mm::task_size();
    // What the walk below keeps, made before it: an allocation of the
    // host's during it would map at the lowest free address, in a gap
    // about to be held, and that gap's reservation would fail.
    let mut before = Vec::with_capacity(8192);
    let mut gaps: Vec<(u64, u64)> = Vec::with_capacity(4096);
    let mut at = floor();
    let mut ceiling = top;
    let mut retried = None;
    'walk: while at < top {
        let next = crate::mm::region::query(at);
        let gap_end = next.map_or(top, |r| r.start.min(top));
        for (s, e) in outside_window(at, gap_end).into_iter().filter(|&(s, e)| s < e) {
            if mach::reserve(s, e - s, TAG, mach::VM_PROT_NONE, false) {
                gaps.push((s, e));
            } else if next.is_none() {
                // The last gap, past every mapping: the host maps nothing
                // above some address below the top. As much of it as the
                // host takes is the room; the rest is no one's.
                let end = highest_end(s, e);
                if end > s && mach::reserve(s, end - s, TAG, mach::VM_PROT_NONE, false) {
                    gaps.push((s, end));
                }
                ceiling = end;
            } else if retried != Some(s) {
                // Something the host mapped meanwhile (another thread's):
                // looked at again from here, it is the host's, and the free
                // parts around it the room's. (Once: a place refused again
                // with nothing new there stays out of the room.)
                retried = Some(s);
                at = s;
                continue 'walk;
            }
        }
        match next {
            Some(r) if r.start < top => {
                before.push((r.start, r.start + r.size, r.tag));
                at = (r.start + r.size).max(gap_end);
            }
            _ => break,
        }
    }
    let _ = BEFORE.set(before);
    let mut free = CLAIMS.lock().unwrap_or_else(|e| e.into_inner());
    for (s, e) in gaps {
        note_free(&mut *free, s, e);
    }
    drop(free);
    // The start-up band's free parts, below the room: held too, so the
    // host's window stays the only free space it has; an image that
    // replaces this one (a move, an exec) finds them free. Held last, once
    // the lists above are made and let go: what they took in the band
    // left no hole there for a later mapping of fwe's to land in, where a
    // move would not take it along.
    let mut at = BOTTOM;
    while at < START_BAND_END {
        let next = crate::mm::region::query(at);
        let gap_end = next.map_or(START_BAND_END, |r| r.start.min(START_BAND_END));
        if gap_end > at {
            mach::reserve(at, gap_end - at, TAG, mach::VM_PROT_NONE, false);
        }
        match next {
            Some(r) if r.start < START_BAND_END => at = (r.start + r.size).max(gap_end),
            _ => break,
        }
    }
    CEILING.store(ceiling, SeqCst);
    // The window's last page, which the host, placing from its bottom up,
    // has not reached.
    assert!(mach::own_page(ANCHOR, ANCHOR_LEN), "the host has {ANCHOR:#x}, the room's anchor");
    HELD.store(true, SeqCst);
    settle_allocator_hint();
}

/// Bring the place macOS's allocator (libmalloc's magazine malloc, under
/// [`HOST_ALLOCATOR_ENV`]) maps its regions from in line with the room.
/// It asks for each region at a hint of its own, a random place below the
/// main thread's stack, in the start-up band [`hold`] takes. When the host
/// places the region past the hint's range, the allocator lets it go and
/// asks again 256 MiB lower, until the region lands in range or the hint
/// would pass zero, and keeps the lowered hint, in the process that
/// lowered it only. A fork child starts with its parent's hint: in a child
/// of a parent that has made no region since the hold, the host's `fork`
/// handler (`libsystem_coreservices`, whose `malloc` needs a region of its
/// own) would map and let go 8 MiB 13 times on average before it keeps
/// one. One large block, made and freed here, lowers the hint once, in
/// this process, for every child it forks. The block is larger than any
/// the allocator keeps after it is freed, so the free returns its pages to
/// the host.
#[cfg(target_os = "macos")]
fn settle_allocator_hint() {
    const LARGE: usize = 4 << 30;
    // SAFETY: [ffi] a block of the host's allocator, never touched, freed by
    // the same allocator; the volatile load reads a local the line before set.
    unsafe {
        // Its address read back by a volatile load: the compiler removes a
        // `malloc` and `free` of a block nothing else uses (LLVM knows
        // `malloc`), and with them the hint's lowering.
        let p = libc::malloc(LARGE);
        let p = std::ptr::read_volatile(&p);
        assert!(!p.is_null(), "the host's allocator has no room for {LARGE:#x} in its window");
        libc::free(p);
    }
}

/// The anchor ([`ANCHOR`]) in this process's page tables, for a mapping
/// about to be placed beside it: a fork child's tables start empty, and
/// the host makes the anchor's entry only as the page is first touched.
#[cfg(target_os = "macos")]
fn touch_anchor() {
    // SAFETY: [ptr] the anchor is mapped readable while the room is held, which
    // the callers checked.
    unsafe { std::ptr::read_volatile(ANCHOR as *const u8) };
}

/// The highest end, a page boundary in `(start, end]`, the host takes a
/// reservation from `start` to (`start` if none): the end of the address
/// space it maps, found by halving.
#[cfg(target_os = "macos")]
fn highest_end(start: u64, end: u64) -> u64 {
    let page = crate::mm::host_page_size();
    let (mut ok, mut no) = (start, end);
    while no - ok > page {
        let mid = (ok + (no - ok) / 2).next_multiple_of(page).min(no - page).max(ok + page);
        if mach::reserve(start, mid - start, TAG, mach::VM_PROT_NONE, false) {
            // SAFETY: [ffi] the trial reservation just made, nothing else.
            #[expect(clippy::disallowed_methods, reason = "a trial reservation of the room's")]
            unsafe {
                libc::munmap(start as *mut libc::c_void, (mid - start) as usize)
            };
            ok = mid;
        } else {
            no = mid;
        }
    }
    ok
}

/// Let the room go: the program runs in the VM, whose memory is in a space
/// of its own.
#[cfg(target_os = "macos")]
pub fn release() {
    HELD.store(false, SeqCst);
    CLAIMS.lock().unwrap_or_else(|e| e.into_inner()).0.clear();
    // SAFETY: [ffi] the anchor, which only the room's places used.
    #[expect(clippy::disallowed_methods, reason = "the room's anchor, let go")]
    unsafe {
        libc::munmap(ANCHOR as *mut libc::c_void, ANCHOR_LEN as usize)
    };
    let top = crate::mm::task_size();
    for (s, e) in room_in(floor(), top - floor()) {
        // SAFETY: [ffi] the room's own reservations, which nothing uses.
        #[expect(clippy::disallowed_methods, reason = "the room itself, let go")]
        unsafe {
            libc::munmap(s as *mut libc::c_void, (e - s) as usize)
        };
    }
}

/// The parts of `[host, host + len)` that are the room.
#[cfg(target_os = "macos")]
fn room_in(host: u64, len: u64) -> Vec<(u64, u64)> {
    // SAFETY: [ffi] this task's own port.
    let task = unsafe { mach::mach_task_self_ };
    crate::mm::region::tags_of(task, host, len)
        .into_iter()
        .filter(|&(.., tag)| tag == TAG)
        .map(|(s, e, _)| (s, e))
        .collect()
}

/// What of `[host, host + len)` is mapped by anything but the room, as
/// `(start, end, tag)`.
#[cfg(target_os = "macos")]
pub fn others_in(host: u64, len: u64) -> Vec<(u64, u64, u32)> {
    // SAFETY: [ffi] this task's own port.
    let task = unsafe { mach::mach_task_self_ };
    crate::mm::region::tags_of(task, host, len)
        .into_iter()
        .filter(|&(.., tag)| tag != TAG)
        .collect()
}

/// Whether any of `[host, host + len)` is mapped by anything but the room.
#[cfg(target_os = "macos")]
pub fn taken(host: u64, len: u64) -> bool {
    // SAFETY: [ffi] this task's own port.
    let task = unsafe { mach::mach_task_self_ };
    crate::mm::region::tags_of(task, host, len).iter().any(|&(.., tag)| tag != TAG)
}

/// Whether all of `[host, host + len)` is the room.
#[cfg(target_os = "macos")]
pub fn all_room(host: u64, len: u64) -> bool {
    let end = host.saturating_add(len);
    let mut at = host;
    for (s, e) in room_in(host, len) {
        if s > at {
            return false;
        }
        at = e;
    }
    len > 0 && at >= end
}

/// Take `[host, host + len)` from the room, if all of it is the room: it
/// is then an inaccessible reservation of fwe's, for a mapping made over
/// it (`MAP_FIXED`). Whether it was taken.
#[cfg(target_os = "macos")]
pub fn claim(host: u64, len: u64) -> bool {
    claim_kept(host, len, crate::host::Kept::Filled)
}

/// [`claim`], the place kept as `kept` says ([`crate::host::Kept`]).
#[cfg(target_os = "macos")]
pub fn claim_kept(host: u64, len: u64, kept: crate::host::Kept) -> bool {
    let end = host.saturating_add(len);
    if !HELD.load(SeqCst) || host < floor() || end > CEILING.load(SeqCst) {
        return false;
    }
    let max = match kept {
        crate::host::Kept::Filled => mach::VM_PROT_ALL,
        crate::host::Kept::Held => mach::VM_PROT_NONE,
    };
    let mut free = CLAIMS.lock().unwrap_or_else(|e| e.into_inner());
    let taken = all_room(host, len) && mach::reserve(host, len, PLACE_TAG, max, true);
    if taken {
        note_taken(&mut *free, host, end);
    }
    taken
}

/// Whether this process's index has all of `[start, end)` free.
#[cfg(target_os = "macos")]
fn free_in(free: &crate::vmas::Spans<()>, start: u64, end: u64) -> bool {
    use fwe_addrspace::Index;
    let mut at = start;
    while at < end {
        match free.at_or_below(at) {
            Some((_, e)) if e > at => at = e,
            _ => return false,
        }
    }
    true
}

/// Whether all of `[host, host + len)` is the room, as this process's
/// index has it, with no host call: for a caller whose record of the
/// guest's memory is the only taking of the room the index misses, as
/// for [`take`] (the native backend's 4 KiB pages, which map all of the
/// guest's memory themselves, and keep no address space with other
/// processes).
#[cfg(target_os = "macos")]
pub fn free(host: u64, len: u64) -> bool {
    let end = host.saturating_add(len);
    HELD.load(SeqCst)
        && len > 0
        && host >= floor()
        && end <= CEILING.load(SeqCst)
        && !in_window(host, len)
        && free_in(&CLAIMS.lock().unwrap_or_else(|e| e.into_inner()), host, end)
}

/// Take `[host, host + len)` from the room as [`claim`] does, but by this
/// process's index alone ([`free`]), with no host call: the place stays
/// the room's on the host, for the guest's memory the caller maps over it
/// at once (`MAP_FIXED`, over the room, which nothing uses), or gives
/// back ([`unmap`]) if it cannot. Whether it was taken.
///
/// As for [`take`], the caller MUST make no other mapping in the address
/// space between this and its own, its record of the guest's memory MUST
/// be the only taking of the room the index misses, and it MUST NOT be in
/// an address space other processes share ([`crate::mmgroup`]).
#[cfg(target_os = "macos")]
pub fn claim_free(host: u64, len: u64) -> bool {
    let end = host.saturating_add(len);
    if !HELD.load(SeqCst)
        || len == 0
        || host < floor()
        || end > CEILING.load(SeqCst)
        || in_window(host, len)
    {
        return false;
    }
    let mut free = CLAIMS.lock().unwrap_or_else(|e| e.into_inner());
    let taken = free_in(&free, host, end);
    if taken {
        note_taken(&mut *free, host, end);
    }
    taken
}

/// Give back a place [`claim_free`] took that nothing was mapped over (the
/// host has it as the room still): free in the index again, with no host
/// call.
#[cfg(target_os = "macos")]
pub fn unclaim(host: u64, len: u64) {
    note_free(&mut *CLAIMS.lock().unwrap_or_else(|e| e.into_inner()), host, host + len);
}

/// Why [`claim`] would not take `[host, host + len)`: whether the room is
/// held, its bounds, and what the host has at `host` (the region there,
/// or the next above it), for an error to show.
#[cfg(target_os = "macos")]
pub fn why_not(host: u64, len: u64) -> String {
    let region = crate::mm::region::query(host).map_or("nothing".to_string(), |r| {
        format!(
            "{:#x}+{:#x} tag {} protection {}/{}{}",
            r.start,
            r.size,
            r.tag,
            r.protection,
            r.max_protection,
            if r.file_backed { " file" } else { "" }
        )
    });
    format!(
        "room held {}, floor {:#x}, ceiling {:#x}, all room {}; the host has {region}",
        HELD.load(SeqCst),
        floor(),
        CEILING.load(SeqCst),
        all_room(host, len)
    )
}

/// A place of `len` bytes on an `align` boundary (a power of two, at
/// least the host's page) taken from the room, the first free at or above
/// `hint`, else the first above [`floor`]: an inaccessible reservation of
/// fwe's, as [`claim`] leaves one, for a mapping made over it. None if the
/// room is not held or has no such place.
#[cfg(target_os = "macos")]
pub fn place(hint: u64, len: u64, align: u64) -> Option<u64> {
    if !HELD.load(SeqCst) || len == 0 {
        return None;
    }
    touch_anchor();
    let mut free = CLAIMS.lock().unwrap_or_else(|e| e.into_inner());
    let mut checks = 0;
    for from in [hint.max(floor()), floor()] {
        while let Some((at, s, e)) = first_fit(&*free, from, len, align) {
            if all_room(at, len) && mach::reserve(at, len, PLACE_TAG, mach::VM_PROT_ALL, true) {
                note_taken(&mut *free, at, at + len);
                return Some(at);
            }
            // Taken otherwise meanwhile: what of it is still the room, as
            // the host has it.
            checks += 1;
            if checks > 1024 {
                return None;
            }
            note_taken(&mut *free, s, e);
            for (a, b) in room_in(s, e - s) {
                note_free(&mut *free, a.max(s), b.min(e));
            }
        }
    }
    None
}

/// A place of `len` bytes on an `align` boundary taken from the room as
/// [`place`] takes one, but from what this process's index has free alone,
/// with no host call: for the guest's mapping the caller makes over it at
/// once (`MAP_FIXED`, over the room, which nothing uses). `guest` gives the
/// parts of a range the guest's own mappings hold (its record of them,
/// [`crate::maps`]): the only memory the index can miss in the room, as
/// the guest maps at addresses of its choosing, every other taking of it
/// going through [`claim`] and [`place`]. A place they hold is left taken,
/// the rest of it free again, and another looked for.
///
/// The caller MUST make no other mapping in the address space between
/// this and its own (the kernel's mapping calls are one at a time), and
/// MUST NOT be in an address space other processes share
/// ([`crate::mmgroup`]), whose members map in this process's space
/// without its index knowing.
#[cfg(target_os = "macos")]
pub fn take(
    hint: u64,
    len: u64,
    align: u64,
    guest: impl Fn(u64, u64) -> Vec<(u64, u64)>,
) -> Option<u64> {
    if !HELD.load(SeqCst) || len == 0 {
        return None;
    }
    touch_anchor();
    for _ in 0..1024 {
        let at = {
            let mut free = CLAIMS.lock().unwrap_or_else(|e| e.into_inner());
            fwe_addrspace::room::take(&mut *free, hint, floor(), len, align)?
        };
        // (The guest's record is read without the index's lock: what takes
        // the record's lock can take the index's.)
        let held = guest(at, at + len);
        if held.is_empty() {
            return Some(at);
        }
        let mut free = CLAIMS.lock().unwrap_or_else(|e| e.into_inner());
        note_free(&mut *free, at, at + len);
        for (s, e) in held {
            note_taken(&mut *free, s, e);
        }
    }
    None
}

/// Without a room (another host), no place of it.
#[cfg(not(target_os = "macos"))]
pub fn take(
    _hint: u64,
    _len: u64,
    _align: u64,
    _guest: impl Fn(u64, u64) -> Vec<(u64, u64)>,
) -> Option<u64> {
    None
}

/// Without a room (another host), no place of it.
#[cfg(not(target_os = "macos"))]
pub fn place(_hint: u64, _len: u64, _align: u64) -> Option<u64> {
    None
}

/// Hold `[host, host + len)`, a place fwe took from the room ([`place`])
/// and filled, as an inaccessible place again, in place of what was there,
/// at once, never the room's: fwe fills it again later
/// ([`crate::lowmem`]'s shadow). Whether the host did.
#[cfg(target_os = "macos")]
pub fn hold_place(host: u64, len: u64) -> bool {
    mach::reserve(host, len, PLACE_TAG, mach::VM_PROT_ALL, true)
}

/// Let `[host, host + len)` go, as `munmap` does: where the room is held
/// (from [`floor`] up, but the host's window), it goes back to the room. 0,
/// or -1 with `errno` set.
///
/// # Safety
///
/// The range MUST be memory the caller owns and nothing uses after this:
/// guest memory the guest lets go, or a place fwe reserved.
#[cfg(target_os = "macos")]
pub unsafe fn unmap(host: u64, len: u64) -> libc::c_int {
    let len = len.next_multiple_of(crate::mm::host_page_size());
    let end = host.saturating_add(len);
    // SAFETY: [ffi] the caller's to let go, outside the room (or with none).
    #[expect(clippy::disallowed_methods, reason = "memory outside the room")]
    let outside =
        |s: u64, e: u64| unsafe { libc::munmap(s as *mut libc::c_void, (e - s) as usize) };
    if !HELD.load(SeqCst) {
        return outside(host, end);
    }
    // The room's parts, and what is not the room's: below the floor, the
    // window, past the ceiling.
    let parts = fwe_addrspace::room::split_unmap(host, end, floor(), CEILING.load(SeqCst));
    let mut r = 0;
    for (s, e) in parts.rest.into_iter().filter(|&p| fwe_addrspace::room::some(p)) {
        if outside(s, e) != 0 {
            r = -1;
        }
    }
    // The room's parts are the room again, in place of what was there, at
    // once: nothing else can be placed there meanwhile.
    let mut free = CLAIMS.lock().unwrap_or_else(|e| e.into_inner());
    for (s, e) in parts.room.into_iter().filter(|&p| fwe_addrspace::room::some(p)) {
        if mach::reserve(s, e - s, TAG, mach::VM_PROT_ALL, true) {
            note_free(&mut *free, s, e);
        } else {
            // SAFETY: [ffi] errno is this thread's.
            unsafe { *libc::__error() = libc::EINVAL };
            r = -1;
        }
    }
    r
}

/// Without a room (another host), `munmap`.
///
/// # Safety
///
/// As for the macOS [`unmap`].
#[cfg(not(target_os = "macos"))]
pub unsafe fn unmap(host: u64, len: u64) -> libc::c_int {
    // SAFETY: [ffi] the caller's to let go.
    #[expect(clippy::disallowed_methods, reason = "no room on this host")]
    unsafe {
        libc::munmap(host as *mut libc::c_void, len as usize)
    }
}

/// Without a room (another host), nothing is the room.
#[cfg(not(target_os = "macos"))]
pub fn claim(_host: u64, _len: u64) -> bool {
    false
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    fn anywhere(len: u64) -> u64 {
        // SAFETY: [ffi] a fresh inaccessible mapping wherever the host finds
        // room.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED);
        p as u64
    }

    /// With the room held, the host places what it is asked for in its
    /// window, which the room lists as kept; a claimed or placed part of the
    /// room is fwe's, and let go it is the room again.
    #[test]
    fn the_room_keeps_the_host_in_its_window_and_takes_back_what_the_guest_lets_go() {
        if !crate::alone::in_own_process(
            module_path!(),
            "the_room_keeps_the_host_in_its_window_and_takes_back_what_the_guest_lets_go",
        ) {
            return;
        }
        {
            assert!(!allocator_band_taken(), "macOS's allocator in the guest's band");
            hold();
            let len = 1u64 << 30;
            let p = anywhere(len);
            assert!(TOP <= p && p + len <= HOST_END, "the host placed {p:#x} outside its window");
            // SAFETY: [ptr] the mapping just made, in the host's window.
            unsafe { unmap(p, len) };
            assert!(!all_room(p, len), "the host's window is not the room");
            let k = kept(crate::mm::mmap_min_addr());
            assert!(k.iter().any(|&(s, e)| s <= TOP && HOST_END <= e), "the window kept: {k:x?}");
            assert!(k.iter().all(|&(s, e)| s < e && e <= crate::mm::task_size()), "{k:x?}");
            // The window's last page is fwe's own, and the first place
            // taken for the guest lies beside it.
            assert!(taken(ANCHOR, ANCHOR_LEN) && !all_room(ANCHOR, ANCHOR_LEN));
            assert!(crate::mm::host_mapped(ANCHOR, ANCHOR_LEN), "the anchor mapped");
            let page = crate::mm::host_page_size();
            assert_eq!(take(HOST_END, page, page, |_, _| Vec::new()), Some(HOST_END));
            // SAFETY: [ptr] the place just taken, nothing else.
            assert_eq!(unsafe { unmap(HOST_END, page) }, 0);
            // Far above the window, the room: a place fwe takes there for
            // the guest is the room again once let go.
            assert!(all_room(5 << 40, len));
            let q = place(HOST_END, len, 1 << 21).expect("a place above the window");
            assert!(q >= HOST_END && q.is_multiple_of(1 << 21), "{q:#x}");
            assert!(taken(q, len) && !all_room(q, len));
            let r = place(HOST_END, len, 1 << 21);
            assert!(r.is_some() && r != Some(q), "placed twice");
            // SAFETY: [ptr] the second place, nothing else.
            assert_eq!(unsafe { unmap(r.unwrap_or(0), len) }, 0);
            // SAFETY: [ptr] the place just taken, nothing else.
            assert_eq!(unsafe { unmap(q, len) }, 0);
            assert!(all_room(q, len), "the room again");
            // Taken from the index alone: the host has the room there
            // still, for the guest's mapping to go over. A place the
            // guest's record holds part of is passed by, the rest of it
            // free again.
            let t = take(HOST_END, len, 1 << 21, |_, _| Vec::new()).expect("a place to take");
            assert!(t >= HOST_END && t.is_multiple_of(1 << 21) && all_room(t, len), "{t:#x}");
            let guest = (t + len + 4 * page, t + len + 8 * page);
            let u = take(HOST_END, len, 1 << 21, |s, e| {
                if s < guest.1 && guest.0 < e { vec![guest] } else { Vec::new() }
            })
            .expect("another place");
            assert!(
                u >= guest.1 && u.is_multiple_of(1 << 21),
                "{u:#x} over the guest's {guest:x?}"
            );
            let v = take(t + len, 4 * page, page, |_, _| Vec::new());
            assert_eq!(v, Some(t + len), "the rest of the place passed by is free");
            for (at, n) in [(t, len), (u, len), (t + len, 4 * page)] {
                // SAFETY: [ptr] places just taken, nothing else.
                assert_eq!(unsafe { unmap(at, n) }, 0);
            }
            // The band macOS's allocator would take is the room: this
            // process started as fwe's do (`crate::alone`).
            assert!(all_room(ALLOCATOR_BAND.0, ALLOCATOR_BAND.1 - ALLOCATOR_BAND.0));
            // A place the guest maps at in the room (30 GiB, where a JVM's
            // heap goes).
            let at = 30u64 << 30;
            assert!(all_room(at, len));
            assert!(!taken(at, len));
            assert!(claim(at, len));
            assert!(taken(at, len));
            assert!(!claim(at, len), "claimed twice");
            // SAFETY: [ffi] this task's own port.
            let task = unsafe { mach::mach_task_self_ };
            let pieces = crate::mm::region::tags_of(task, at, len);
            assert!(
                pieces.first().is_some_and(|p| p.0 == at)
                    && pieces.windows(2).all(|w| w[0].1 == w[1].0)
                    && pieces.last().is_some_and(|p| p.1 == at + len)
                    && pieces.iter().all(|&(.., tag)| tag == PLACE_TAG),
                "a held place, known as one: {pieces:x?}"
            );
            // SAFETY: [ffi] the claimed place, mapped over and written.
            unsafe {
                let m = libc::mmap(
                    at as *mut libc::c_void,
                    len as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                    -1,
                    0,
                );
                assert_eq!(m as u64, at);
                (at as *mut u8).write(1);
                assert_eq!(unmap(at, len), 0);
            }
            assert!(all_room(at, len), "the room again");
            assert!(!crate::mm::host_mapped(at, len), "unmapped to the guest");
            // Claimed by the index alone: the host has the room there still;
            // the place is taken as far as every later claim, place and take
            // know, and free again given back with nothing mapped or let go
            // with its mapping.
            assert!(free(at, len));
            assert!(claim_free(at, len));
            assert!(all_room(at, len), "the host's room still");
            assert!(!free(at, len) && !free(at + len - page, page));
            assert!(!claim_free(at + len - page, 2 * page), "claimed twice");
            let elsewhere = place(at, len, page).expect("a place beside it");
            assert!(elsewhere >= at + len, "placed at {elsewhere:#x}, which the index has taken");
            // SAFETY: [ptr] the place just taken, nothing else.
            assert_eq!(unsafe { unmap(elsewhere, len) }, 0);
            unclaim(at, len);
            assert!(free(at, len) && claim_free(at, page) && claim_free(at + page, page));
            // SAFETY: [ffi] the places just claimed, mapped over (as the
            // guest's memory is) and let go.
            unsafe {
                let m = libc::mmap(
                    at as *mut libc::c_void,
                    (2 * page) as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                    -1,
                    0,
                );
                assert_eq!(m as u64, at);
                (at as *mut u8).write(1);
                assert_eq!(unmap(at, 2 * page), 0);
            }
            assert!(free(at, len) && all_room(at, len), "the room again");
            // Nothing in the host's window, below the floor or held by fwe's
            // own is free.
            assert!(!free(TOP, page) && !claim_free(TOP, page));
            assert!(!free(ANCHOR, ANCHOR_LEN) && !claim_free(ANCHOR, ANCHOR_LEN));
            assert!(!free(floor().saturating_sub(page), page) && !free(at, 0));
            release();
            assert!(!free(at, len) && !claim_free(at, len), "nothing held");
            assert!(!taken(at, len) && !all_room(at, len), "let go");
        }
    }
}
