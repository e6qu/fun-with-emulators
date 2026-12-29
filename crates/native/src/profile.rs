//! Where a process's time goes, sampled from inside it with no privilege
//! (`FWE_PROFILE=DIR`): a thread of fwe's looks at each of the process's
//! other threads about a thousand times a second. A thread that ran since
//! the last look is suspended for as long as it takes to read its
//! registers and walk its frame records, then resumed. Its user time since
//! the last look goes to its program counter and that stack, or, if it is
//! in a host call then, to where it last ran user code (as the kernel's
//! own samples of a running thread would find it); its system time to the
//! kernel, by the stack it entered the kernel from (the host call it is
//! in). Mach's own counts of each thread's user and system time
//! weigh the looks, so a thread asleep costs nothing and is not counted.
//!
//! What the looks found is written to `DIR/PID-N.txt` (`N` the image's
//! start time, as the host's monotonic clock gives it in nanoseconds: a
//! process that runs another program writes one file each). The file is
//! written again every second, so a process killed at its end leaves most
//! of its profile, and as the image ends (its exit, its `execve`). Lines,
//! each weight in microseconds of CPU time:
//!
//! - `pc TID PC WEIGHT`: user time at program counter `PC` (hexadecimal),
//!   or system time where `PC` is 0;
//! - `us TID WEIGHT` and `ks TID WEIGHT`, then one frame a line (`0x...`,
//!   innermost first), then `endus` or `endks`: user and system time by
//!   stack;
//! - `events faults F cow C pageins P unix U mach M switches S`: the
//!   task's counts of page faults, copy-on-write faults, page-ins, BSD and
//!   Mach system calls and context switches (`TASK_EVENTS_INFO`);
//! - `sampler looks L timed T unsuspended S unread R spawn E`: the
//!   sampler's own counts, so a profile that holds no time says why: its
//!   looks at the task's threads, the threads found to have run since
//!   their last look, those `thread_suspend` refused, those whose registers
//!   could not be read, and the errno its thread's start failed with (0
//!   when it started). The file is first written as the sampler starts,
//!   so each image that samples leaves one.
//!
//! `TID` is the host's thread id (`pthread_threadid_np`'s). The
//! benchmarks (`tools/bench/run.py`) read the files, and name what is at
//! each address from the process's regions.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU64, Ordering::SeqCst};

/// The directory profiles go to, read once as the image starts.
static DIR: std::sync::OnceLock<Option<std::ffi::OsString>> = std::sync::OnceLock::new();
/// Whether this image profiles itself.
static ON: AtomicBool = AtomicBool::new(false);
/// What the looks found so far, this process's: a fork child, whose
/// parent's sampler might have held the lock as it forked, starts a fresh
/// one ([`forked`]).
static FOUND: AtomicPtr<Mutex<Found>> = AtomicPtr::new(std::ptr::null_mut());
/// The sampler's own counts, this image's (or fork child's): its looks,
/// the threads it found to have run since their last look, those it could
/// not suspend and those whose registers it could not read; and the errno
/// its thread's start failed with.
static LOOKS: AtomicU64 = AtomicU64::new(0);
static TIMED: AtomicU64 = AtomicU64::new(0);
static UNSUSPENDED: AtomicU64 = AtomicU64::new(0);
static UNREAD: AtomicU64 = AtomicU64::new(0);
static SPAWN_ERRNO: AtomicI32 = AtomicI32::new(0);

/// The most frames a stack keeps.
const FRAMES: usize = 24;
/// User addresses: what a pointer authentication code leaves in a saved
/// return address is above them.
const ADDRESS: u64 = (1 << 47) - 1;

#[derive(Default)]
struct Found {
    /// The image's start, naming its file.
    start: u64,
    /// Weight by thread and program counter (0 for system time).
    pcs: HashMap<(u64, u64), u64>,
    /// Weight by thread and stack: user time, and system time.
    user: HashMap<(u64, Vec<u64>), u64>,
    system: HashMap<(u64, Vec<u64>), u64>,
    /// Each thread's user and system time at its last look, by port.
    last: HashMap<u32, (u64, u64)>,
    /// Each thread's stack at its last look in user code, by port: where
    /// the user time before a call into the kernel went.
    user_at: HashMap<u32, Vec<u64>>,
}

// Mach's calls on the task's own threads.
const THREAD_BASIC_INFO: u32 = 3;
const THREAD_BASIC_INFO_COUNT: u32 = 10;
const THREAD_IDENTIFIER_INFO: u32 = 4;
const THREAD_IDENTIFIER_INFO_COUNT: u32 = 6;
const TASK_EVENTS_INFO: u32 = 2;
const TASK_EVENTS_INFO_COUNT: u32 = 8;
const ARM_THREAD_STATE64: i32 = 6;
const ARM_THREAD_STATE64_COUNT: u32 = 68;

unsafe extern "C" {
    static mach_task_self_: u32;
    fn mach_thread_self() -> u32;
    fn task_threads(task: u32, threads: *mut *mut u32, count: *mut u32) -> i32;
    fn thread_info(thread: u32, flavor: u32, info: *mut i32, count: *mut u32) -> i32;
    fn task_info(task: u32, flavor: u32, info: *mut i32, count: *mut u32) -> i32;
    fn thread_suspend(thread: u32) -> i32;
    fn thread_resume(thread: u32) -> i32;
    fn thread_get_state(thread: u32, flavor: i32, state: *mut u32, count: *mut u32) -> i32;
    fn mach_vm_read_overwrite(task: u32, at: u64, size: u64, to: u64, read: *mut u64) -> i32;
    fn mach_vm_deallocate(task: u32, at: u64, size: u64) -> i32;
    fn mach_port_deallocate(task: u32, name: u32) -> i32;
    fn clock_gettime_nsec_np(clock: libc::clockid_t) -> u64;
}

/// The host's monotonic clock in nanoseconds (`CLOCK_UPTIME_RAW`'s; the
/// counter's own ticks, `mach_absolute_time`'s, are 125/3 ns each on Apple
/// silicon).
fn now() -> u64 {
    // SAFETY: [ffi] plain host call taking a clock's id.
    unsafe { clock_gettime_nsec_np(libc::CLOCK_UPTIME_RAW) }
}

/// Take `FWE_PROFILE` from the environment and, if it names a directory,
/// start sampling this image. Called once the guest's room is reserved
/// (the sampler's stack is the host's to place).
pub fn init() {
    let dir = DIR.get_or_init(|| std::env::var_os("FWE_PROFILE"));
    if dir.is_some() {
        ON.store(true, SeqCst);
        begin();
    }
}

/// In a fork child: the sampler is the parent's thread, which the child
/// does not have, and what it found the parent's: a fresh one starts.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn forked() {
    if ON.load(SeqCst) {
        begin();
    }
}

/// Write what the looks found, as the image ends.
pub fn finish() {
    if ON.load(SeqCst) {
        write();
    }
}

#[cold]
#[inline(never)]
fn begin() {
    let found = Box::leak(Box::new(Mutex::new(Found { start: now(), ..Found::default() })));
    // The parent's (in a fork child) is left as it is: its lock might be
    // held.
    FOUND.store(found, SeqCst);
    for c in [&LOOKS, &TIMED, &UNSUSPENDED, &UNREAD] {
        c.store(0, SeqCst);
    }
    let started = std::thread::Builder::new().name("fwe-profile".into()).spawn(sample);
    SPAWN_ERRNO.store(started.err().map_or(0, |e| e.raw_os_error().unwrap_or(-1)), SeqCst);
    // A file at once: an image whose sampler finds nothing still says so.
    write();
}

fn found() -> Option<std::sync::MutexGuard<'static, Found>> {
    let p = FOUND.load(SeqCst);
    // SAFETY: [ptr] set only to a leaked box, never freed.
    let m = unsafe { p.as_ref() }?;
    Some(m.lock().unwrap_or_else(|e| e.into_inner()))
}

/// A thread's user and system time so far, in microseconds, and its id.
fn times(port: u32) -> Option<(u64, u64, u64)> {
    let mut basic = [0i32; THREAD_BASIC_INFO_COUNT as usize];
    let mut count = THREAD_BASIC_INFO_COUNT;
    // SAFETY: [ffi] `basic` has room for `count` words.
    if unsafe { thread_info(port, THREAD_BASIC_INFO, basic.as_mut_ptr(), &mut count) } != 0 {
        return None;
    }
    let us = |s: i32, u: i32| s as u64 * 1_000_000 + u as u64;
    let (user, system) = (us(basic[0], basic[1]), us(basic[2], basic[3]));
    let mut ident = [0i32; THREAD_IDENTIFIER_INFO_COUNT as usize];
    let mut count = THREAD_IDENTIFIER_INFO_COUNT;
    // SAFETY: [ffi] `ident` has room for `count` words.
    if unsafe { thread_info(port, THREAD_IDENTIFIER_INFO, ident.as_mut_ptr(), &mut count) } != 0 {
        return None;
    }
    let id = ident[0] as u32 as u64 | (ident[1] as u32 as u64) << 32;
    Some((user, system, id))
}

/// Suspended thread `port`'s program counter and the return addresses of
/// its frame records, innermost first, into `frames`: how many, and
/// whether the thread is in the kernel (in a host call: the instruction
/// before its program counter, where the kernel returns to, a `svc`). Takes no
/// lock and allocates nothing (the thread might hold `malloc`'s): the
/// frames are read with Mach's copy, which fails rather than faults where
/// a frame pointer is not one.
fn stack(port: u32, frames: &mut [u64; FRAMES]) -> (usize, bool) {
    let mut state = [0u64; 34];
    let mut count = ARM_THREAD_STATE64_COUNT;
    // SAFETY: [ffi] `state` has room for `count` 32-bit words.
    let r = unsafe {
        thread_get_state(port, ARM_THREAD_STATE64, state.as_mut_ptr().cast(), &mut count)
    };
    if r != 0 {
        return (0, false);
    }
    frames[0] = state[32] & ADDRESS;
    let mut before = 0u32;
    let mut read = 0u64;
    // SAFETY: [ffi] copying the 4 bytes before the program counter of this
    // task into `before`, which has room for them; an address not mapped
    // fails.
    let r = unsafe {
        mach_vm_read_overwrite(
            mach_task_self_,
            frames[0].wrapping_sub(4),
            4,
            (&mut before as *mut u32) as u64,
            &mut read,
        )
    };
    // `svc #imm`.
    let in_kernel = r == 0 && read == 4 && before & 0xffe0_001f == 0xd400_0001;
    let mut n = 1;
    let mut fp = state[29] & ADDRESS;
    while n < FRAMES && fp != 0 && fp.is_multiple_of(16) {
        let mut record = [0u64; 2];
        let mut read = 0u64;
        // SAFETY: [ffi] copying 16 bytes of this task's memory into
        // `record`, which has room for them; an address not mapped fails.
        let r = unsafe {
            mach_vm_read_overwrite(mach_task_self_, fp, 16, record.as_mut_ptr() as u64, &mut read)
        };
        if r != 0 || read != 16 {
            break;
        }
        let ret = record[1] & ADDRESS;
        if ret == 0 {
            break;
        }
        frames[n] = ret;
        n += 1;
        // Outward only: a record that points back in is not one.
        let next = record[0] & ADDRESS;
        if next <= fp {
            break;
        }
        fp = next;
    }
    (n, in_kernel)
}

/// The sampler's loop: each look, then a millisecond's sleep, a write
/// every second. It ends with the process.
fn sample() {
    // SAFETY: [ffi] plain Mach call; the right is this thread's for good.
    let me = unsafe { mach_thread_self() };
    let mut written = now();
    loop {
        look(me);
        if now().saturating_sub(written) >= 1_000_000_000 {
            write();
            written = now();
        }
        // (Neither fwe's work for the guest nor the guest's own sleep: the
        // sampler's tick.)
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// One look at each of the task's threads but the sampler (`me`).
fn look(me: u32) {
    LOOKS.fetch_add(1, SeqCst);
    let mut list: *mut u32 = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: [ffi] out-parameters for the task's threads, an array Mach
    // allocates in this task.
    if unsafe { task_threads(mach_task_self_, &mut list, &mut count) } != 0 {
        return;
    }
    // SAFETY: [ptr] `count` ports Mach wrote at `list`.
    let ports = unsafe { std::slice::from_raw_parts(list, count as usize) }.to_vec();
    // SAFETY: [ffi] the array Mach allocated, `count` ports long.
    unsafe { mach_vm_deallocate(mach_task_self_, list as u64, count as u64 * 4) };
    let mut frames = [0u64; FRAMES];
    for &port in &ports {
        if port != me {
            visit(port, &mut frames);
        }
        // SAFETY: [ffi] the send right `task_threads` gave for the thread.
        unsafe { mach_port_deallocate(mach_task_self_, port) };
    }
    // Threads gone since are forgotten.
    if let Some(mut f) = found() {
        f.last.retain(|p, _| ports.contains(p));
        f.user_at.retain(|p, _| ports.contains(p));
    }
}

/// Thread `port`'s time since its last look, put to where it is.
fn visit(port: u32, frames: &mut [u64; FRAMES]) {
    let Some((user, system, id)) = times(port) else { return };
    let Some(mut f) = found() else { return };
    let (was_user, was_system) = f.last.insert(port, (user, system)).unwrap_or((user, system));
    let (du, ds) = (user.saturating_sub(was_user), system.saturating_sub(was_system));
    if du + ds == 0 {
        return;
    }
    TIMED.fetch_add(1, SeqCst);
    // (The lock let go first: the thread might wait for it.)
    drop(f);
    // SAFETY: [ffi] a thread of this task, resumed below.
    if unsafe { thread_suspend(port) } != 0 {
        UNSUSPENDED.fetch_add(1, SeqCst);
        return;
    }
    let (n, in_kernel) = stack(port, frames);
    // SAFETY: [ffi] resuming the thread suspended above.
    unsafe { thread_resume(port) };
    let Some(mut f) = found() else { return };
    if n == 0 {
        UNREAD.fetch_add(1, SeqCst);
        return;
    }
    let frames = frames[..n].to_vec();
    // Its user time went where it last ran user code, if it is in the
    // kernel now (as a sample the kernel takes of a running thread finds
    // it); its system time, to the call it is in.
    let user_at = if in_kernel {
        f.user_at.get(&port).cloned().unwrap_or_else(|| frames.clone())
    } else {
        f.user_at.insert(port, frames.clone());
        frames.clone()
    };
    if du > 0 {
        *f.pcs.entry((id, user_at[0])).or_default() += du;
        *f.user.entry((id, user_at)).or_default() += du;
    }
    if ds > 0 {
        *f.pcs.entry((id, 0)).or_default() += ds;
        *f.system.entry((id, frames)).or_default() += ds;
    }
}

/// The profile so far, written whole to its file (a new one renamed over
/// the last, so a reader never sees half of one).
fn write() {
    use std::fmt::Write as _;
    let Some(Some(dir)) = DIR.get() else { return };
    let mut events = [0i32; TASK_EVENTS_INFO_COUNT as usize];
    let mut count = TASK_EVENTS_INFO_COUNT;
    // SAFETY: [ffi] `events` has room for `count` words.
    let got =
        unsafe { task_info(mach_task_self_, TASK_EVENTS_INFO, events.as_mut_ptr(), &mut count) };
    let Some(f) = found() else { return };
    let mut text = String::new();
    for (&(tid, pc), &w) in &f.pcs {
        let _ = writeln!(text, "pc {tid} {pc:x} {w}");
    }
    for (kind, stacks) in [("us", &f.user), ("ks", &f.system)] {
        for ((tid, frames), &w) in stacks {
            let _ = writeln!(text, "{kind} {tid} {w}");
            for pc in frames {
                let _ = writeln!(text, "0x{pc:x}");
            }
            let _ = writeln!(text, "end{kind}");
        }
    }
    if got == 0 {
        let [faults, pageins, cow, _sent, _received, mach, unix, switches] = events;
        let _ = writeln!(
            text,
            "events faults {faults} cow {cow} pageins {pageins} unix {unix} mach {mach} \
             switches {switches}"
        );
    }
    let _ = writeln!(
        text,
        "sampler looks {} timed {} unsuspended {} unread {} spawn {}",
        LOOKS.load(SeqCst),
        TIMED.load(SeqCst),
        UNSUSPENDED.load(SeqCst),
        UNREAD.load(SeqCst),
        SPAWN_ERRNO.load(SeqCst)
    );
    let start = f.start;
    drop(f);
    let pid = std::process::id();
    let path = std::path::Path::new(dir).join(format!("{pid}-{start}.txt"));
    let new = std::path::Path::new(dir).join(format!(".{pid}-{start}.new"));
    if std::fs::write(&new, text).is_ok() {
        let _ = std::fs::rename(&new, &path);
    }
}
