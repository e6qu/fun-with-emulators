//! The guest's room: the part of the host's address space below [`TOP`]
//! that was free as the native backend started, held for the guest.
//!
//! The native backend runs the guest in fwe's own address space. Left to
//! itself, the host places every mapping it is asked for anywhere in the
//! first gap that fits, from the bottom up: fwe's own memory (its file
//! store's arenas) and the host libraries' (`malloc`'s reservations) would
//! land in the low part of the address space, where Linux leaves a
//! program's space free and programs map at addresses of their choosing (a
//! JVM's heap below 32 GiB, for compressed pointers without a base; gVisor's
//! Sentry mapping its application's memory where the application asked).
//! So, as the native backend starts, every free range from the lowest
//! address the host maps ([`floor`]) to [`TOP`] is taken: reserved inaccessible, never accessible (its maximum protection
//! is none), with fwe's room tag ([`TAG`]). The host then places what it is
//! asked for above it.
//!
//! The room is unmapped space to the guest: a guest mapping replaces part
//! of it (a fixed address, a hint, [`claim`]), and memory the guest lets go
//! below [`TOP`] goes back to it ([`unmap`]), never to the host. What the
//! host had mapped there before the backend started (fwe's image, the
//! dynamic loader, the shared cache) stays the host's. A host `fork` child
//! inherits the room; a process that runs its program in the VM instead
//! lets it go ([`release`]), the VM's memory being in a space of its own.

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

/// The lowest address the room can start at: macOS arm64 reserves the
/// low 4 GiB of every process.
#[cfg(target_os = "macos")]
const BOTTOM: u64 = 1 << 32;

/// The lowest address the host maps anything at, where the room starts:
/// macOS arm64 refuses every mapping below the main executable's image
/// (its 4 GiB `__PAGEZERO`, and the slide below the image, which ASLR
/// places some way above 4 GiB), so the image is the
/// task's lowest region. What lies below is the host's, to the guest as
/// to fwe.
#[cfg(target_os = "macos")]
pub fn floor() -> u64 {
    static FLOOR: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *FLOOR.get_or_init(|| crate::mm::region::query(0).map_or(BOTTOM, |r| r.start.max(BOTTOM)))
}

/// The room's end: past the place a program linked below 4 GiB is moved to
/// (1 TiB up, its 4 GiB with it, `fwe_native::loader::MOVE`), below the
/// 2 TiB the mappings left to fwe start at.
pub const TOP: u64 = (1 << 40) + (1 << 32);

/// The room is held in this process.
#[cfg(target_os = "macos")]
static HELD: AtomicBool = AtomicBool::new(false);

/// What the host had mapped in `[floor, TOP)` as the room was taken, as
/// `(start, end, tag)`: the host's, outside the room (a fork child's
/// alike, as it inherits them).
#[cfg(target_os = "macos")]
static BEFORE: std::sync::OnceLock<Vec<(u64, u64, u32)>> = std::sync::OnceLock::new();

/// Whether the host had `[host, host + len)`, or part of it, mapped before
/// the room was taken ([`hold`]).
#[cfg(target_os = "macos")]
pub fn the_hosts_before(host: u64, len: u64) -> bool {
    let end = host.saturating_add(len);
    BEFORE.get().is_some_and(|b| b.iter().any(|&(s, e, _)| s < end && e > host))
}

/// The parts of the guest's address space from `min` up the host keeps
/// for itself while the room is held, merged, as host addresses: below
/// [`floor`], and what it had mapped in `[floor, TOP)` as the room was
/// taken (fwe's image, the shared cache, the range macOS keeps in every
/// process from 63 GiB). fwe maps nothing of the guest's there, as Linux
/// maps nothing over a mapping a program cannot remove, so a guest's
/// `/proc/<pid>/maps` lists them, inaccessible: a program that looks for
/// free address space there (gVisor's Sentry, for its stub processes)
/// finds them taken. None when the room is not held (a program in the VM,
/// whose memory is a space of its own).
#[cfg(target_os = "macos")]
pub fn kept(min: u64) -> Vec<(u64, u64)> {
    if !HELD.load(SeqCst) {
        return Vec::new();
    }
    let mut out: Vec<(u64, u64)> = Vec::new();
    let below = (min < floor()).then_some((min, floor()));
    let before = BEFORE.get().into_iter().flatten().map(|&(s, e, _)| (s.max(min), e));
    for (s, e) in below.into_iter().chain(before).filter(|&(s, e)| s < e) {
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

/// Claims of the room ([`claim`]) one at a time: two threads never take
/// the same part of it.
#[cfg(target_os = "macos")]
static CLAIMS: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_os = "macos")]
mod mach {
    pub const VM_FLAGS_FIXED: i32 = 0;
    pub const VM_FLAGS_OVERWRITE: i32 = 0x4000;
    pub const VM_PROT_NONE: i32 = 0;
    pub const VM_PROT_ALL: i32 = 7;
    pub const VM_INHERIT_COPY: u32 = 1;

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
    pub fn reserve(at: u64, len: u64, tag: u32, max: i32, overwrite: bool) -> bool {
        let flags =
            VM_FLAGS_FIXED | if overwrite { VM_FLAGS_OVERWRITE } else { 0 } | (tag << 24) as i32;
        let mut addr = at;
        // SAFETY: new anonymous memory in this task, at an address the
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
                VM_INHERIT_COPY,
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

/// Take every free range of `[BOTTOM, TOP)` as the guest's room, as the
/// native backend starts, before fwe or the host libraries map more.
#[cfg(target_os = "macos")]
pub fn hold() {
    let mut at = floor();
    let mut before = Vec::new();
    while at < TOP {
        let next = crate::mm::region::query(at);
        let gap_end = next.map_or(TOP, |r| r.start.min(TOP));
        if gap_end > at {
            // (A range something took meanwhile stays its.)
            let _ = mach::reserve(at, gap_end - at, TAG, mach::VM_PROT_NONE, false);
        }
        match next {
            Some(r) if r.start < TOP => {
                before.push((r.start, r.start + r.size, r.tag));
                at = (r.start + r.size).max(gap_end);
            }
            _ => break,
        }
    }
    let _ = BEFORE.set(before);
    HELD.store(true, SeqCst);
}

/// Let the room go: the program runs in the VM, whose memory is in a space
/// of its own.
#[cfg(target_os = "macos")]
pub fn release() {
    HELD.store(false, SeqCst);
    for (s, e) in room_in(floor(), TOP - floor()) {
        // SAFETY: the room's own reservations, which nothing uses.
        #[expect(clippy::disallowed_methods, reason = "the room itself, let go")]
        unsafe {
            libc::munmap(s as *mut libc::c_void, (e - s) as usize)
        };
    }
}

/// The parts of `[host, host + len)` that are the room.
#[cfg(target_os = "macos")]
fn room_in(host: u64, len: u64) -> Vec<(u64, u64)> {
    // SAFETY: this task's own port.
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
    // SAFETY: this task's own port.
    let task = unsafe { mach::mach_task_self_ };
    crate::mm::region::tags_of(task, host, len)
        .into_iter()
        .filter(|&(.., tag)| tag != TAG)
        .collect()
}

/// Whether any of `[host, host + len)` is mapped by anything but the room.
#[cfg(target_os = "macos")]
pub fn taken(host: u64, len: u64) -> bool {
    // SAFETY: this task's own port.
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
    if !HELD.load(SeqCst) || host < floor() || host.saturating_add(len) > TOP {
        return false;
    }
    let _one = CLAIMS.lock().unwrap_or_else(|e| e.into_inner());
    all_room(host, len) && mach::reserve(host, len, PLACE_TAG, mach::VM_PROT_ALL, true)
}

/// Let `[host, host + len)` go, as `munmap` does: below [`TOP`], where the
/// room is held, it goes back to the room. 0, or -1 with `errno` set.
///
/// # Safety
///
/// The range MUST be memory the caller owns and nothing uses after this:
/// guest memory the guest lets go, or a place fwe reserved.
#[cfg(target_os = "macos")]
pub unsafe fn unmap(host: u64, len: u64) -> libc::c_int {
    let len = len.next_multiple_of(crate::mm::host_page_size());
    let end = host.saturating_add(len);
    let (lo, hi) = (host.max(floor()), end.min(TOP));
    // SAFETY: the caller's to let go, outside the room (or with none).
    #[expect(clippy::disallowed_methods, reason = "memory outside the room")]
    let outside =
        |s: u64, e: u64| unsafe { libc::munmap(s as *mut libc::c_void, (e - s) as usize) };
    if !HELD.load(SeqCst) || lo >= hi {
        return outside(host, end);
    }
    let mut r = 0;
    for (s, e) in [(host, lo), (hi, end)] {
        if s < e && outside(s, e) != 0 {
            r = -1;
        }
    }
    // The rest is the room again, in place of what was there, at once:
    // nothing else can be placed there meanwhile.
    if !mach::reserve(lo, hi - lo, TAG, mach::VM_PROT_NONE, true) {
        // SAFETY: errno is this thread's.
        unsafe { *libc::__error() = libc::EINVAL };
        r = -1;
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
    // SAFETY: the caller's to let go.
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
        // SAFETY: a fresh inaccessible mapping wherever the host finds room.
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

    /// With the room held, the host places what it is asked for above it;
    /// a claimed part of it is fwe's, and let go it is the room again.
    #[test]
    fn the_room_keeps_the_host_above_it_and_takes_back_what_the_guest_lets_go() {
        if !crate::alone::in_own_process(
            module_path!(),
            "the_room_keeps_the_host_above_it_and_takes_back_what_the_guest_lets_go",
        ) {
            return;
        }
        {
            assert!(!allocator_band_taken(), "macOS's allocator in the guest's band");
            hold();
            let len = 1u64 << 30;
            let p = anywhere(len);
            assert!(p >= TOP, "the host placed {p:#x} in the room");
            // SAFETY: the mapping just made, above the room.
            unsafe { unmap(p, len) };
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
            // SAFETY: this task's own port.
            let task = unsafe { mach::mach_task_self_ };
            let pieces = crate::mm::region::tags_of(task, at, len);
            assert!(
                pieces.first().is_some_and(|p| p.0 == at)
                    && pieces.windows(2).all(|w| w[0].1 == w[1].0)
                    && pieces.last().is_some_and(|p| p.1 == at + len)
                    && pieces.iter().all(|&(.., tag)| tag == PLACE_TAG),
                "a held place, known as one: {pieces:x?}"
            );
            // SAFETY: the claimed place, mapped over and written.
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
            release();
            assert!(!taken(at, len) && !all_room(at, len), "let go");
        }
    }
}
