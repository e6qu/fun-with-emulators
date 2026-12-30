//! Phase timings of a start, an `execve` and a `fork`, for finding where
//! their time goes: with `FWE_TIMING` set, each mark writes to standard
//! error the time since the previous mark and since the process began, the
//! page faults since the previous mark, and the host's monotonic clock
//! (`@` microseconds), which places marks of different processes, and of
//! one pid across a host `execve`, against each other. A `backend:` mark
//! names the backend each program starts in, native or the VM (the
//! benchmarks count them). Off (the default), a mark costs one relaxed
//! load.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Instant;

static ON: AtomicBool = AtomicBool::new(false);
static START: OnceLock<Instant> = OnceLock::new();
/// Nanoseconds since [`START`] at the last mark.
static LAST: AtomicU64 = AtomicU64::new(0);
/// The process's page faults (reclaims included) at the last mark.
static LAST_FAULTS: AtomicU64 = AtomicU64::new(0);

/// Take `FWE_TIMING` from the environment; the process's time counts from
/// here. Its first mark, `began`, says how long the process had run by
/// then, from the host's start of it: its loading and its libraries'
/// start, and every image it ran before this one (fwe's own start again
/// under the host's allocator, [`crate::room::HOST_ALLOCATOR_ENV`]).
pub fn init() {
    let start = *START.get_or_init(Instant::now);
    let _ = start;
    ON.store(std::env::var_os("FWE_TIMING").is_some(), Relaxed);
    if ON.load(Relaxed) {
        match since_process_start_us() {
            Some(us) => write_mark(&format!("began {us}us after the host started the process")),
            None => write_mark("began (the host's start of the process unknown)"),
        }
    }
}

/// Microseconds from the host's start of this process (its first image,
/// kept across an `execve`) to now, by the wall clock it is recorded in.
fn since_process_start_us() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_bsdinfo = crate::host::sys::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: [ffi] a valid out-parameter of `size` bytes.
        let got = unsafe {
            libc::proc_pidinfo(
                libc::getpid(),
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        if got != size {
            return None;
        }
        let began = info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?;
        (now.as_micros() as u64).checked_sub(began)
    }
    #[cfg(not(target_os = "macos"))]
    None
}

/// Mark the end of phase `name`.
#[inline]
pub fn mark(name: &str) {
    if ON.load(Relaxed) {
        write_mark(name);
    }
}

#[cold]
fn write_mark(name: &str) {
    let Some(start) = START.get() else { return };
    let now = start.elapsed().as_nanos() as u64;
    let last = LAST.swap(now, Relaxed);
    let faults = faults();
    // (A fork's child counts its own from 0.)
    let since = LAST_FAULTS.swap(faults, Relaxed);
    let since = if since > faults { faults } else { faults - since };
    let pid = crate::host::pid();
    // Made on the stack: a mark allocates nothing, so it writes no page
    // the step it ends would not (the faults it counts are the step's).
    // The name goes out as it is, between them, whatever its length.
    use std::io::Write;
    let mut head = [0u8; 64];
    let mut at = std::io::Cursor::new(&mut head[..]);
    let _ = write!(at, "[fwe {pid}] timing: ");
    let head_len = at.position() as usize;
    let mut clock = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    crate::host::sys::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock);
    let at_us = clock.tv_sec as u64 * 1_000_000 + clock.tv_nsec as u64 / 1000;
    let mut tail = [0u8; 160];
    let mut at = std::io::Cursor::new(&mut tail[..]);
    let _ = writeln!(
        at,
        " +{}us ({}us) +{since} faults @{at_us}",
        now.saturating_sub(last) / 1000,
        now / 1000
    );
    let tail_len = at.position() as usize;
    let parts = [
        libc::iovec { iov_base: head.as_mut_ptr().cast(), iov_len: head_len },
        libc::iovec { iov_base: name.as_ptr().cast_mut().cast(), iov_len: name.len() },
        libc::iovec { iov_base: tail.as_mut_ptr().cast(), iov_len: tail_len },
    ];
    // SAFETY: [ffi] three buffers of at least the lengths given, read only.
    unsafe { libc::writev(2, parts.as_ptr(), parts.len() as libc::c_int) };
}

/// The page faults this process has taken: those the kernel resolved
/// without reading anything (a copy on write, a page zeroed) and the rest.
fn faults() -> u64 {
    let mut u: libc::rusage = crate::host::sys::zeroed();
    // SAFETY: [ffi] a valid out-parameter.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) } != 0 {
        return 0;
    }
    (u.ru_minflt + u.ru_majflt) as u64
}

/// Whether `FWE_TIMING` is set: for a mark whose name costs work to make.
pub fn on() -> bool {
    ON.load(Relaxed)
}

/// The guest's system calls by number, and the nanoseconds they took, and
/// the host signals fwe handled by number: for `FWE_TIMING`'s mark as a
/// process ends ([`calls_and_signals`]). Counted only with it on.
static CALLS: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
static CALL_NS: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
static CALL_MAX_NS: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
static SIGNALS: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];

/// The start of a system call's run, if [`on`].
#[inline]
pub fn call_began() -> Option<Instant> {
    on().then(Instant::now)
}

/// The host calls each guest system call made, by its number: Unix
/// system calls and Mach traps, as the host counts the whole process's
/// (so a call's count takes in what other threads made meanwhile).
static HOST_UNIX: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
static HOST_MACH: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
/// Of each number's longest call: the nanoseconds its thread ran on a
/// CPU, the nanoseconds the process's threads were runnable but not
/// running meanwhile, the nanoseconds its other threads (fwe's own among
/// them) ran on a CPU meanwhile, and the host's context switches of the
/// process meanwhile. One that took long but ran little was off the CPU:
/// in a host wait, or preempted, which its runnable time tells apart (of a
/// process with one thread: the whole of it when preempted, none in a
/// wait); its process's other threads' time tells whether they held the
/// processors it waited for.
static CALL_MAX_CPU_NS: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
static CALL_MAX_RUNNABLE_NS: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
static CALL_MAX_OTHERS_NS: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
static CALL_MAX_SWITCHES: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];

/// A guest system call's start ([`guest_call_began`]): when, the host's
/// counts of the process's calls and context switches then, its thread's
/// time on a CPU, and the process's times runnable and on a CPU.
pub struct CallStart {
    at: Instant,
    host: (u64, u64, u64),
    cpu: u64,
    usage: (u64, u64),
}

/// The start of a guest system call's run, if [`on`].
#[inline]
pub fn guest_call_began() -> Option<CallStart> {
    on().then(|| {
        // (Read before the host's counts are, so they leave it out.)
        let usage = usage_ns();
        let cpu = thread_cpu_ns();
        CallStart { host: host_calls(), at: Instant::now(), cpu, usage }
    })
}

/// Guest system call `nr`, begun at `began` ([`guest_call_began`]), done:
/// its time, and the host calls it made.
#[inline]
pub fn guest_call_done(nr: u64, began: Option<CallStart>) {
    if let Some(b) = began {
        let ns = b.at.elapsed().as_nanos() as u64;
        let (unix, mach, switches) = host_calls();
        let cpu = thread_cpu_ns().saturating_sub(b.cpu);
        let (runnable, task_cpu) = usage_ns();
        let runnable = runnable.saturating_sub(b.usage.0);
        let others = task_cpu.saturating_sub(b.usage.1).saturating_sub(cpu);
        let i = (nr as usize).min(HOST_UNIX.len() - 1);
        CALLS[i].fetch_add(1, Relaxed);
        CALL_NS[i].fetch_add(ns, Relaxed);
        if CALL_MAX_NS[i].fetch_max(ns, Relaxed) < ns {
            CALL_MAX_CPU_NS[i].store(cpu, Relaxed);
            CALL_MAX_RUNNABLE_NS[i].store(runnable, Relaxed);
            CALL_MAX_OTHERS_NS[i].store(others, Relaxed);
            CALL_MAX_SWITCHES[i].store(switches.saturating_sub(b.host.2), Relaxed);
        }
        HOST_UNIX[i].fetch_add(unix.saturating_sub(b.host.0), Relaxed);
        // (Less this count's own trap.)
        HOST_MACH[i].fetch_add(mach.saturating_sub(b.host.1 + 1), Relaxed);
    }
}

/// The calling thread's time on a CPU so far, in nanoseconds.
fn thread_cpu_ns() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    crate::host::sys::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t);
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

/// The time this process's threads have been runnable but not running so
/// far, and the time they have run on a CPU, in nanoseconds
/// (`proc_pid_rusage`'s `ri_runnable_time`, and `ri_user_time` and
/// `ri_system_time`, in Mach absolute time units); 0 if the host does not
/// say.
fn usage_ns() -> (u64, u64) {
    #[cfg(target_os = "macos")]
    {
        /// `struct rusage_info_v4` (`<sys/resource.h>`): 16 bytes of UUID,
        /// then 35 64-bit fields, `ri_user_time` and `ri_system_time`
        /// first, `ri_runnable_time` the last.
        #[repr(C)]
        struct RusageV4 {
            uuid: [u8; 16],
            fields: [u64; 35],
        }
        const RUSAGE_INFO_V4: libc::c_int = 4;
        let mut r = RusageV4 { uuid: [0; 16], fields: [0; 35] };
        // SAFETY: [ffi] this process's own usage, into a buffer of the
        // version's size.
        let ok = unsafe {
            libc::proc_pid_rusage(libc::getpid(), RUSAGE_INFO_V4, (&mut r as *mut RusageV4).cast())
        } == 0;
        if !ok {
            return (0, 0);
        }
        let ns = crate::procpid::mach_to_ns;
        (ns(r.fields[34]), ns(r.fields[0]) + ns(r.fields[1]))
    }
    #[cfg(not(target_os = "macos"))]
    (0, 0)
}

/// The host's counts of this process's Unix system calls, Mach traps and
/// context switches so far (`TASK_EVENTS_INFO`); reading them is a Mach
/// trap.
fn host_calls() -> (u64, u64, u64) {
    #[cfg(target_os = "macos")]
    {
        /// `task_events_info` (`<mach/task_info.h>`).
        #[repr(C)]
        #[derive(Default)]
        struct Events {
            faults: i32,
            pageins: i32,
            cow_faults: i32,
            messages_sent: i32,
            messages_received: i32,
            syscalls_mach: i32,
            syscalls_unix: i32,
            csw: i32,
        }
        unsafe extern "C" {
            /// This task's port (`mach_task_self()` is a macro over it).
            static mach_task_self_: libc::mach_port_t;
        }
        const TASK_EVENTS_INFO: libc::task_flavor_t = 2;
        let mut e = Events::default();
        let mut count = (std::mem::size_of::<Events>() / 4) as libc::mach_msg_type_number_t;
        // SAFETY: [ffi] the process's own task port, set before any Rust runs,
        // and an out-parameter of `count` words.
        let r = unsafe {
            libc::task_info(
                mach_task_self_,
                TASK_EVENTS_INFO,
                (&mut e as *mut Events).cast(),
                &mut count,
            )
        };
        // (The host's counts are 32 bits wide, and wrap.)
        if r == 0 {
            (e.syscalls_unix as u32 as u64, e.syscalls_mach as u32 as u64, e.csw as u32 as u64)
        } else {
            (0, 0, 0)
        }
    }
    #[cfg(not(target_os = "macos"))]
    (0, 0, 0)
}

/// Waits for the kernel lock ([`crate::klock`]): for itself, and for its
/// shared side where a writer was in: how many, their nanoseconds, the
/// longest.
static LOCK_WAITS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static LOCK_WAIT_NS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static LOCK_WAIT_MAX_NS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// The kernel lock taken, for itself (`exclusive`) or its shared side, the
/// wait begun at `began` ([`call_began`]).
#[inline]
pub fn lock_waited(exclusive: bool, began: Option<Instant>) {
    if let Some(b) = began {
        let (i, ns) = (usize::from(!exclusive), b.elapsed().as_nanos() as u64);
        LOCK_WAITS[i].fetch_add(1, Relaxed);
        LOCK_WAIT_NS[i].fetch_add(ns, Relaxed);
        LOCK_WAIT_MAX_NS[i].fetch_max(ns, Relaxed);
    }
}

/// The kernel lock held for itself by the system calls that take it so
/// ([`crate::klock`]), by number: how many, their nanoseconds, the
/// longest. What keeps the others waiting.
static HELD: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
static HELD_NS: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
static HELD_MAX_NS: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];

/// System call `nr` let the kernel lock go, held for itself since `began`
/// ([`call_began`]).
#[inline]
pub fn lock_held(nr: u64, began: Option<Instant>) {
    if let Some(b) = began {
        let (i, ns) = ((nr as usize).min(HELD.len() - 1), b.elapsed().as_nanos() as u64);
        HELD[i].fetch_add(1, Relaxed);
        HELD_NS[i].fetch_add(ns, Relaxed);
        HELD_MAX_NS[i].fetch_max(ns, Relaxed);
    }
}

/// Host signal `sig` taken by fwe's handlers.
#[inline]
pub fn signal(sig: i32) {
    if on() {
        SIGNALS[(sig as usize).min(SIGNALS.len() - 1)].fetch_add(1, Relaxed);
    }
}

/// What a host `SIGTRAP` was for, counted by [`trapped`].
#[derive(Clone, Copy)]
pub enum Trap {
    /// The exit gate's trap: on at code not translated, or a signal to
    /// deliver.
    ExitGate,
    /// The system-call gate's trap after the call ran (a signal to
    /// deliver).
    GateRan,
    /// The system-call gate's trap with the call not run.
    Gate,
    /// A system call's own trap, or a `brk` that is not fwe's.
    Call,
    /// A site no stub space reaches, made a trap where its code runs
    /// natively.
    Site,
    /// The end of such a site's out-of-line stub.
    SiteReturn,
}

const TRAP_NAMES: [&str; 6] = [
    "exit gate",
    "gate after its call",
    "gate before its call",
    "system calls and others",
    "sites beyond stubs' reach",
    "their out-of-line stubs' ends",
];

static TRAPS: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

/// A host `SIGTRAP` taken for `what`, if [`on`].
#[inline]
pub fn trapped(what: Trap) {
    if on() {
        TRAPS[what as usize].fetch_add(1, Relaxed);
    }
}

/// What a host fault signal (`SIGSEGV`, `SIGBUS`, `SIGILL`) was, counted
/// by [`faulted`].
#[derive(Clone, Copy)]
pub enum Fault {
    /// A signal another process sent, or one the host left pending.
    Sent,
    /// An access through `x18` the host zeroed: its group ran again.
    X18,
    /// The first run of a page of code whose preparation waited for it.
    FirstRun,
    /// A bad guest pointer in fwe's copy: `EFAULT`.
    Copy,
    /// An instruction fwe emulates (`mrs ctr_el0`).
    Emulated,
    /// A fetch from code that runs by translation.
    Translated,
    /// A first write to a private page of a file with no name: copied.
    Copied,
    /// Below a stack that grows down: grown.
    Grown,
    /// An access another thread allowed meanwhile: tried again.
    Stale,
    /// The guest's own fault, for its handler or its end.
    Guest,
}

const FAULT_NAMES: [&str; 10] = [
    "sent",
    "x18 restarts",
    "first runs of code",
    "bad pointers copied",
    "emulated",
    "fetches of translated code",
    "pages copied",
    "stacks grown",
    "stale",
    "the guest's",
];

static FAULTS: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];
static FAULT_NS: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];
static FAULT_MAX_NS: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];

/// A host fault signal taken for `what`, its handling begun at `began`
/// ([`call_began`]: if [`on`]).
#[inline]
pub fn faulted(what: Fault, began: Option<Instant>) {
    if let Some(b) = began {
        let ns = b.elapsed().as_nanos() as u64;
        FAULTS[what as usize].fetch_add(1, Relaxed);
        FAULT_NS[what as usize].fetch_add(ns, Relaxed);
        FAULT_MAX_NS[what as usize].fetch_max(ns, Relaxed);
    }
}

/// System V IPC waits: a waiter woken by a change of its namespace's
/// objects, and a waiter woken that tried its operation again under the
/// namespace's lock (one the change let go on). Counted always: a wake
/// costs a wait already.
static IPC_WOKEN: AtomicU64 = AtomicU64::new(0);
static IPC_RETRIED: AtomicU64 = AtomicU64::new(0);

/// An IPC waiter woken; `retried` if it took the lock to try again.
#[inline]
pub fn ipc_woken(retried: bool) {
    IPC_WOKEN.fetch_add(1, Relaxed);
    if retried {
        IPC_RETRIED.fetch_add(1, Relaxed);
    }
}

/// IPC waiters woken, and those that tried again under the lock.
pub fn ipc_wakes() -> (u64, u64) {
    (IPC_WOKEN.load(Relaxed), IPC_RETRIED.load(Relaxed))
}

/// In a fork child, with [`on`]: the counts [`calls_and_signals`] reports
/// its parent's, so that it reports its own (a count already 0 left
/// unwritten, its page not copied for it).
#[cold]
#[inline(never)]
pub fn forked() {
    let counts: [&[AtomicU64]; 17] = [
        &CALLS,
        &CALL_NS,
        &CALL_MAX_NS,
        &SIGNALS,
        &HOST_UNIX,
        &HOST_MACH,
        &CALL_MAX_CPU_NS,
        &CALL_MAX_RUNNABLE_NS,
        &CALL_MAX_OTHERS_NS,
        &CALL_MAX_SWITCHES,
        &LOCK_WAITS,
        &LOCK_WAIT_NS,
        &LOCK_WAIT_MAX_NS,
        &TRAPS,
        &FAULTS,
        &FAULT_NS,
        &FAULT_MAX_NS,
    ];
    for c in counts.into_iter().flatten() {
        if c.load(Relaxed) != 0 {
            c.store(0, Relaxed);
        }
    }
    crate::fairmutex::PAST_BOUND.store(0, Relaxed);
}

/// The calls that took longest (number, count, milliseconds), the signals
/// taken (number, count), what the traps and faults among them were for,
/// the IPC waiters woken, and the Vulkan commands run
/// ([`crate::vulkan::device::counts`]), as text.
pub fn calls_and_signals() -> String {
    let mut calls: Vec<(usize, u64, u64, u64)> = (0..CALLS.len())
        .map(|i| {
            (i, CALLS[i].load(Relaxed), CALL_NS[i].load(Relaxed), CALL_MAX_NS[i].load(Relaxed))
        })
        .filter(|c| c.1 > 0)
        .collect();
    calls.sort_by_key(|c| std::cmp::Reverse(c.2));
    let total: u64 = calls.iter().map(|c| c.1).sum();
    // The calls that took longest in all, and those that took longest once.
    let mut longest = calls.clone();
    longest.sort_by_key(|c| std::cmp::Reverse(c.3));
    let calls: Vec<String> = calls
        .iter()
        .take(12)
        .map(|&(i, n, ns, _)| {
            let (unix, mach) = (HOST_UNIX[i].load(Relaxed), HOST_MACH[i].load(Relaxed));
            format!(
                "{i}: {n} ({} ms, host calls each {:.2}, Mach traps {:.2})",
                ns / 1_000_000,
                unix as f64 / n as f64,
                mach as f64 / n as f64
            )
        })
        .collect();
    let longest: Vec<String> = longest
        .iter()
        .take(6)
        .map(|&(i, _, _, max)| {
            format!(
                "{i}: {} us ({} us on a CPU, {} us runnable, {} us of its process's other \
                 threads on a CPU, {} context switches)",
                max / 1000,
                CALL_MAX_CPU_NS[i].load(Relaxed) / 1000,
                CALL_MAX_RUNNABLE_NS[i].load(Relaxed) / 1000,
                CALL_MAX_OTHERS_NS[i].load(Relaxed) / 1000,
                CALL_MAX_SWITCHES[i].load(Relaxed)
            )
        })
        .collect();
    let lock: Vec<String> = ["for itself", "its shared side"]
        .iter()
        .enumerate()
        .map(|(i, side)| {
            format!(
                "{side} {} ({} ms, the longest {} us)",
                LOCK_WAITS[i].load(Relaxed),
                LOCK_WAIT_NS[i].load(Relaxed) / 1_000_000,
                LOCK_WAIT_MAX_NS[i].load(Relaxed) / 1000
            )
        })
        .collect();
    let lock = format!(
        "{}, {} of them past {} ms, taken in turn",
        lock.join(", "),
        crate::fairmutex::PAST_BOUND.load(Relaxed),
        crate::fairmutex::BOUND.as_millis()
    );
    let mut held: Vec<(usize, u64, u64)> = (0..HELD.len())
        .map(|i| (i, HELD[i].load(Relaxed), HELD_NS[i].load(Relaxed)))
        .filter(|h| h.1 > 0)
        .collect();
    held.sort_by_key(|h| std::cmp::Reverse(h.2));
    let held: Vec<String> = held
        .iter()
        .take(8)
        .map(|&(i, n, ns)| {
            format!(
                "{i}: {n} ({} ms, the longest {} us)",
                ns / 1_000_000,
                HELD_MAX_NS[i].load(Relaxed) / 1000
            )
        })
        .collect();
    let signals: Vec<String> = (0..SIGNALS.len())
        .map(|i| (i, SIGNALS[i].load(Relaxed)))
        .filter(|s| s.1 > 0)
        .map(|(i, n)| format!("{i}: {n}"))
        .collect();
    let traps: Vec<String> = (0..TRAPS.len())
        .map(|i| (TRAP_NAMES[i], TRAPS[i].load(Relaxed)))
        .filter(|t| t.1 > 0)
        .map(|(name, n)| format!("{name} {n}"))
        .collect();
    let faults: Vec<String> = (0..FAULTS.len())
        .map(|i| {
            let (n, ns, max) =
                (FAULTS[i].load(Relaxed), FAULT_NS[i].load(Relaxed), FAULT_MAX_NS[i].load(Relaxed));
            (FAULT_NAMES[i], n, ns / 1_000_000, max / 1000)
        })
        .filter(|f| f.1 > 0)
        .map(|(name, n, ms, max)| format!("{name} {n} ({ms} ms, the longest {max} us)"))
        .collect();
    let (woken, retried) = ipc_wakes();
    let gpu: String = [
        crate::vulkan::device::counts(),
        crate::fdtable::plugs(),
        crate::lookups::counts(),
        crate::epoll::counts(),
        crate::procvm::counts(),
        crate::signote::answer_counts(),
    ]
    .into_iter()
    .flatten()
    .map(|c| format!("; {c}"))
    .collect();
    format!(
        "{}: {total} system calls, by number, the longest: {}; the longest one call: {}; the kernel lock \
         waited for: {}; held for itself, by the calls that held it longest in all: {}; host \
         signals by number: {}; traps: {}; faults: {}; \
         IPC waiters woken {woken}, of them tried again under the lock {retried}{gpu}",
        String::from_utf8_lossy(&crate::procreg::own_comm_now()),
        calls.join(", "),
        longest.join(", "),
        lock,
        held.join(", "),
        signals.join(", "),
        traps.join(", "),
        faults.join(", ")
    )
}
