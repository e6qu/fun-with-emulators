//! Signals: delivery into guest handlers, `rt_sigreturn`, and the system
//! calls that send, block and wait for signals.
//!
//! Dispositions are process-wide (in [`Kernel`]); the blocked mask, the
//! alternate stack and pending signals are per thread (in [`crate::thread`]).
//! Signals with a host equivalent travel as host signals: `kill` sends the
//! host signal, and the backend passes each disposition to the host
//! ([`Platform::set_host_signal`]) so a signal from anywhere — another
//! process, the terminal, a timer, a child exiting — is caught by the backend
//! and recorded pending for the guest, with its sender, or takes the host's
//! action where that is ignoring it or continuing. A default action that
//! ends or stops the process is fwe's to take: a stop is fwe's, its parent
//! told through its mailbox ([`begin_group`], [`park`]), unless the parent is a process
//! that is not fwe's and needs to see it stop on the host. The host never
//! blocks a caught signal ([`caught`]): fwe keeps it pending while the
//! guest blocks it. Signals with no host equivalent (`SIGSTKFLT`, `SIGPWR`, the
//! real-time signals), and caught ones sent with `tgkill`, are recorded
//! here directly within the process; to another fwe process they travel
//! through its mailbox ([`crate::signote::queue`]), with the sender, code
//! and value, and the process is woken with [`host::WAKE_SIGNAL`] to take
//! them ([`send_unhosted`]). A process that is not fwe's has no mailbox and
//! is never sent the wake signal.
//!
//! A frame carries the general-purpose registers and the floating-point and
//! SIMD state (an `fpsimd_context` record), as on Linux.

use crate::ids::HostPid;
use crate::thread::{self, SigInfo};
use crate::{HostSignal, Kernel, Platform, Regs, guest, host, uaccess};
use fwe_abi::{Sigaction, Stack, err, errno, signal};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// `PSTATE.BTYPE` for a handler entered as if by `blr` (Linux's
/// `PSR_BTYPE_C`).
const BTYPE_C: u64 = 0b10 << 10;

/// The guest's code is run with BTI in force (the hypervisor backend sets
/// it where the VM offers BTI).
static BTI: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Have signal handlers entered as Linux enters them with BTI in force.
pub fn set_bti(on: bool) {
    BTI.store(on, std::sync::atomic::Ordering::Relaxed);
}

// Offsets within `struct rt_sigframe` on arm64 (`siginfo` then `ucontext`).
const SIGINFO_SIZE: u64 = 128;
/// `si_addr` within `siginfo` (the `_sigfault` member), and where `si_pid`,
/// `si_uid` and `si_status` start for the other members.
const SI_ADDR_OFF: u64 = 16;
const SI_PID_OFF: u64 = 16;
const SI_UID_OFF: u64 = 20;
const SI_STATUS_OFF: u64 = 24;
/// `ucontext` start.
const UC_OFF: u64 = SIGINFO_SIZE;
/// `uc_stack` within `ucontext`.
const UC_STACK_OFF: u64 = UC_OFF + 16;
/// `uc_sigmask` within `ucontext`.
const UC_SIGMASK_OFF: u64 = UC_OFF + 40;
/// `uc_mcontext` (a `struct sigcontext`) within `ucontext`: after the
/// 8-byte `uc_flags`, `uc_link`, the 24-byte `uc_stack`, the 8-byte
/// `uc_sigmask` and the 120 bytes padding it to 1024 bits, rounded up to the
/// 16-byte alignment `sigcontext` carries (its `__reserved` is aligned 16).
const UC_MCONTEXT_OFF: u64 = UC_OFF + 176;
/// `regs[31]` within `sigcontext` (after `fault_address`).
const MC_REGS_OFF: u64 = UC_MCONTEXT_OFF + 8;
const MC_SP_OFF: u64 = MC_REGS_OFF + 31 * 8;
const MC_PC_OFF: u64 = MC_SP_OFF + 8;
const MC_PSTATE_OFF: u64 = MC_PC_OFF + 8;
/// `__reserved` within `sigcontext`, holding FP/SVE records: 16-byte aligned,
/// so 8 bytes of padding follow `pstate`.
const MC_RESERVED_OFF: u64 = UC_MCONTEXT_OFF + 288;
/// Total frame size: through the 4096-byte `__reserved` area.
const FRAME_SIZE: u64 = MC_RESERVED_OFF + 4096;
/// Within the `fpsimd_context` record: `fpsr`, `fpcr`, then `vregs[32]`.
const FPSIMD_FPSR_OFF: u64 = 8;
const FPSIMD_FPCR_OFF: u64 = 12;
const FPSIMD_VREGS_OFF: u64 = 16;

/// The relayed signals the host delivers to the backend's handler
/// ([`HostSignal::Catch`]). The host never blocks these for the guest: a
/// signal macOS leaves pending while blocked loses its sender, so the
/// handler takes each one as it arrives and fwe keeps it pending, with its
/// sender, while the guest blocks it (see [`host::host_mask_for`]).
static CAUGHT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The relayed signals the host delivers to the backend's handler.
pub fn caught() -> u64 {
    CAUGHT.load(std::sync::atomic::Ordering::SeqCst)
}

/// The signals the host's terminal checks before it lets a background
/// process change or read it (`SIGTTIN`, `SIGTTOU`): whether they are
/// ignored or blocked is the host's to see as the guest has them, as
/// Linux's terminal sees them ([`crate::host::host_mask_for`]).
pub const TTY_JOB: u64 = bit(signal::SIGTTIN) | bit(signal::SIGTTOU);

/// The relayed signals the guest ignores (`SIG_IGN`) that the host catches
/// all the same: Linux keeps one pending while it is blocked (for a
/// `sigwaitinfo`, or until it is unblocked and dropped), which a host that
/// discards it cannot. One that arrives unblocked is dropped as it lands
/// ([`thread::post_landed`]).
static IGNORED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The signals the guest ignores whose host signal is caught ([`IGNORED`]).
pub fn ignored() -> u64 {
    IGNORED.load(std::sync::atomic::Ordering::SeqCst)
}

/// How many `rt_sigtimedwait` calls are waiting for each signal; while any
/// is, the host catches it whatever its disposition.
static WAITERS: [std::sync::atomic::AtomicU32; signal::NSIG as usize] =
    [const { std::sync::atomic::AtomicU32::new(0) }; signal::NSIG as usize];

/// Signal `sig`'s bit in a Linux signal set; none for a number that is no
/// signal.
pub(crate) const fn bit(sig: u64) -> u64 {
    match crate::ids::LinuxSig::new(sig) {
        Some(s) => s.bit(),
        None => 0,
    }
}

/// A signal frame (or `siginfo`) assembled or parsed in fwe's memory and
/// copied to or from the guest in one checked access.
struct Buf(Vec<u8>);

impl Buf {
    fn zeroed(len: u64) -> Buf {
        Buf(vec![0; len as usize])
    }
    fn put(&mut self, off: u64, val: u64) {
        self.0[off as usize..off as usize + 8].copy_from_slice(&val.to_ne_bytes());
    }
    fn put32(&mut self, off: u64, val: i32) {
        self.0[off as usize..off as usize + 4].copy_from_slice(&val.to_ne_bytes());
    }
    fn get(&self, off: u64) -> u64 {
        u64::from_ne_bytes(self.0[off as usize..off as usize + 8].try_into().unwrap())
    }
    fn get32(&self, off: u64) -> u32 {
        u32::from_ne_bytes(self.0[off as usize..off as usize + 4].try_into().unwrap())
    }
}

/// The `siginfo` fields fwe fills in, at offset 0 of `buf`.
fn put_siginfo(buf: &mut Buf, sig: u64, info: SigInfo, fault_addr: u64) {
    buf.put32(0, sig as i32); // si_signo
    buf.put32(8, info.code); // si_code
    if sig == signal::SIGSYS && info.code == SYS_SECCOMP {
        // `_sigsys`: the call's address (kept in `pid` and `uid`), its
        // number and the architecture; the filter's data is `si_errno`.
        buf.put32(4, info.status >> 16);
        buf.put32(SI_PID_OFF, info.pid);
        buf.put32(SI_UID_OFF, info.uid as i32);
        buf.put32(SI_STATUS_OFF, info.status & 0xffff);
        buf.put32(SI_STATUS_OFF + 4, crate::seccomp::AUDIT_ARCH_AARCH64 as i32);
    } else if fault_addr != 0 {
        buf.put(SI_ADDR_OFF, fault_addr);
    } else if let Some((fd, band)) = info.poll {
        // `_sigpoll`: the events and the descriptor.
        buf.put(SI_PID_OFF, band as u64);
        buf.put32(SI_STATUS_OFF, fd);
    } else {
        // Recorded as the host pid; the guest sees its own namespace's. A
        // signal from the kernel names no sender.
        if info.code != signal::SI_KERNEL {
            buf.put32(SI_PID_OFF, guest_pid(info.pid));
            buf.put32(SI_UID_OFF, crate::userns::to_ns(sender_uid(sig, &info), false) as i32);
        }
        if queued(info.code) {
            // `si_value`, where a child's status is for `SIGCHLD`.
            buf.put(SI_STATUS_OFF, info.value);
        } else {
            buf.put32(SI_STATUS_OFF, info.status);
        }
    }
}

/// The `siginfo` of `sig` raised with `info`, as Linux lays it out (128
/// bytes), for a tracer to read.
pub(crate) fn siginfo_bytes(sig: u64, info: SigInfo) -> [u8; 128] {
    let mut b = Buf::zeroed(128);
    put_siginfo(&mut b, sig, info, 0);
    b.0.try_into().unwrap()
}

/// The signal and what it carries of a `siginfo` laid out as Linux's (as a
/// tracer set it).
pub(crate) fn siginfo_parse(b: &[u8; 128]) -> (u64, SigInfo) {
    let w = |at: usize| i32::from_ne_bytes(b[at..at + 4].try_into().unwrap());
    let sig = w(0) as u32 as u64;
    let code = w(8);
    let info = SigInfo {
        code,
        pid: w(SI_PID_OFF as usize),
        uid: w(SI_UID_OFF as usize) as u32,
        status: w(SI_STATUS_OFF as usize),
        value: u64::from_ne_bytes(
            b[SI_STATUS_OFF as usize..SI_STATUS_OFF as usize + 8].try_into().unwrap(),
        ),
        poll: None,
    };
    (sig, info)
}

/// A `SIGIO` the host raised for an owned descriptor's readiness (one no
/// process sent) is, as on Linux, the signal that descriptor's `F_SETSIG`
/// chose, carrying the descriptor and its events (`POLL_IN` and the like);
/// the host knows only `SIGIO`. The signal is posted anew, for the
/// process or a thread, and the threads that could take it are woken: the
/// thread that routes it might block it, and its target might wait in a
/// call that no signal of its own interrupts (verify/tla/RoutedSignal.tla).
fn route_io_signal() {
    if thread::pending() & bit(signal::SIGIO) == 0 {
        return;
    }
    let Some(info) = thread::take_pending(signal::SIGIO) else { return };
    // Another process's dnotify event on a watch of this one's: the
    // descriptor's signal ([`crate::dnotify`]).
    if info.code == crate::dnotify::POLL_MSG && info.poll.is_none() {
        crate::dnotify::post(info.value as u32 as i32);
        thread::wake_others(host::WAKE_SIGNAL);
        return;
    }
    // Only the host's own: another process's (a lease break's) names it.
    if info.code != signal::SI_KERNEL || info.pid != 0 {
        thread::post_process_waking(signal::SIGIO, info);
        return;
    }
    let Some((fd, sig, tid)) = crate::fdstate::io_signal() else {
        // The host's, for no descriptor set to signal now (one closed since
        // the event): Linux would send none.
        if crate::fdstate::any_async() {
            thread::post_process_waking(signal::SIGIO, info);
        }
        return;
    };
    let mut p =
        libc::pollfd { fd, events: libc::POLLIN | libc::POLLOUT | libc::POLLPRI, revents: 0 };
    crate::host::sys::poll(std::slice::from_mut(&mut p), 0);
    let ev = p.revents;
    // Linux's `si_code` for the events, and `si_band` as `poll` reports
    // them.
    let code = if ev & libc::POLLHUP != 0 {
        6
    } else if ev & libc::POLLIN != 0 {
        1
    } else if ev & libc::POLLOUT != 0 {
        2
    } else if ev & libc::POLLPRI != 0 {
        5
    } else {
        1
    };
    // The basic poll bits are Linux's on the host too.
    let band = i64::from(ev);
    let info = SigInfo { code, poll: Some((fd, band)), ..SigInfo::default() };
    match tid {
        Some(t) => {
            if let Some(h) = thread::post_thread(t, sig as u64, info)
                && t != thread::tid()
                && h != 0 as libc::pthread_t
            {
                // SAFETY: [ffi] a registered thread of this process.
                unsafe { libc::pthread_kill(h, host::WAKE_SIGNAL) };
            }
        }
        None => thread::post_process_waking(sig as u64, info),
    }
}

/// Whether a signal of `si_code` `code` carries a value (`si_value`):
/// one queued with `sigqueue`, by a timer, a message queue or AIO.
fn queued(code: i32) -> bool {
    matches!(code, signal::SI_QUEUE | signal::SI_TIMER | signal::SI_MESGQ | signal::SI_ASYNCIO)
}

fn align_down(x: u64, a: u64) -> u64 {
    x & !(a - 1)
}

/// Whether Linux signal `sig` stops a process by default (`SIGSTOP`,
/// `SIGTSTP`, `SIGTTIN`, `SIGTTOU`).
pub fn stops(sig: u64) -> bool {
    matches!(sig, signal::SIGSTOP | signal::SIGTSTP | signal::SIGTTIN | signal::SIGTTOU)
}

/// Whether `sig`, queued with `code`, is a stop signal a later `SIGCONT`
/// discards: not fwe's nudge of a seized tracee
/// ([`crate::ptrace::POKE_CODE`]), which stands for Linux's
/// `PTRACE_INTERRUPT`, no signal (a tracer seizes a process stopped on
/// its own, then continues it).
pub fn discarded_by_continue(sig: u64, code: i32) -> bool {
    stops(sig) && code != crate::ptrace::POKE_CODE
}

/// A stop signal pending for this process was sent when it had been
/// continued `count` times ([`crate::signote::continued`]): one sent
/// before the process was last continued is not taken, as Linux discards a
/// pending stop signal as `SIGCONT` is sent ([`stop_stands`]). The count
/// is the process's, in its mailbox ([`crate::signote::stop_sent_at`]).
/// Async-signal-safe.
pub fn stop_sent_at(count: u64) {
    crate::signote::stop_sent_at(count);
    // A `SIGCONT` pending goes, as Linux discards one as a stop signal is
    // sent.
    thread::discard_process(signal::SIGCONT);
}

/// A stop signal pending for this process was sent now (by the host's
/// terminal, or by this process). Async-signal-safe.
pub fn stop_sent_now() {
    stop_sent_at(crate::signote::continued(host::pid_now()));
}

/// Whether the stop signal pending for this process is still to be taken:
/// the process was not continued since it was sent.
pub(crate) fn stop_stands() -> bool {
    crate::signote::stop_sent() >= crate::signote::continued(host::pid_now())
}

/// Stop fwe process `target` with stop signal `sig` (`SIGSTOP` above all,
/// which the host cannot catch): sent through its mailbox, so that it
/// stops itself where it holds nothing every process shares
/// ([`Kernel::deliver_step`]), as Linux stops a task only on its way
/// back to user mode; the host's would stop it wherever it was, a lock of
/// fwe's held. This process posts it to itself.
pub(crate) fn stop_process(target: HostPid, sig: u64) -> i64 {
    crate::reaper::stop_signal_sent(target);
    if target == me_host() {
        stop_sent_now();
        return post_own(sig);
    }
    send_unhosted(target, sig, signal::SI_USER, 0)
}

/// Continue fwe process `target` with no `SIGCONT` for it to take (a
/// frozen cgroup's thaw): the stop signals sent to it before are not
/// taken, and it comes back from its stop ([`resume_process`]).
pub(crate) fn continue_process(target: HostPid) -> i64 {
    crate::signote::continuing(target);
    resume_process(target)
}

/// Bring fwe process `target` back from its stop, the continue counted
/// ([`crate::signote::continuing`], which ends a stop of fwe's): a stop on
/// the host (of a process whose parent is not fwe's, or one the host
/// stopped) ends only at the host's `SIGCONT`, which is sent then; its
/// handler takes it for fwe's ([`host_continued`]). The guest's `SIGCONT`,
/// if any, comes through the mailbox.
pub(crate) fn resume_process(target: HostPid) -> i64 {
    crate::reaper::stop_signal_sent(target);
    if crate::procreg::host_stopped(target) {
        return host::kill_process(target, libc::SIGCONT);
    }
    0
}

/// The host's `SIGCONT` came, from host process `sender`: one of fwe's
/// sends it only to end a stop on the host, and the continue with it (as
/// the guest's `SIGCONT`, if any) through the mailbox; any other's (a
/// shell's `fg`, a host `kill -CONT`) is the guest's `SIGCONT` now, which
/// discards its pending stops and ends its stop. Whether it is the
/// guest's. Async-signal-safe.
pub fn host_continued(sender: i32) -> bool {
    if HostPid::new(sender).is_some_and(crate::procstore::recorded) {
        return false;
    }
    crate::signote::continuing_own();
    true
}

/// The process's job-control stop while it stands, as Linux's group stop
/// (verify/tla/GroupStop.tla): its generation, whether it was told of
/// ([`GROUP_TOLD`]) and its signal, `generation << 9 | told << 8 | sig`;
/// 0 while none stands. The thread that takes the stop signal begins it
/// under the kernel lock ([`begin_group`]); every other thread, as it next
/// comes to its signals, parks too, each without the lock ([`park`]), so
/// that each is attached to, continued and killed on its own, as Linux's.
static GROUP: AtomicU64 = AtomicU64::new(0);
/// [`GROUP`]'s bit: the stop told of to the parent.
const GROUP_TOLD: u64 = 1 << 8;
/// The generations of [`GROUP`] given out.
static GROUP_GEN: AtomicU64 = AtomicU64::new(0);
/// The continues this process had counted as its stop began
/// ([`crate::signote::continued`]): one more ends it.
static GROUP_AT: AtomicU64 = AtomicU64::new(0);
/// The stop signal's `siginfo`, which a tracer's group-stop reports. Taken
/// under the kernel lock only.
// fork: taken under the kernel lock only, which a fork holds.
static GROUP_INFO: std::sync::Mutex<Option<SigInfo>> = std::sync::Mutex::new(None);
/// The turn of the stop's telling: its parent told of the stop, then of
/// its continue, each once and in that order ([`tell_stopped`],
/// [`end_group`]).
static GROUP_TURN: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// The generation of the job-control stop this thread took part in
    /// (parked in it, or stopped for its tracer as it began): a traced
    /// thread its tracer resumes runs on in it, as Linux's does.
    static JOINED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How the backend holds the program's code in a job-control stop, for
/// the threads that take no signal meanwhile (a call made through the
/// system-call gate that has nothing to deliver): it asks [`stop_entry`]
/// at each entry while the stop holds.
pub struct GuestHold {
    /// Hold every thread at its next entry into the program's code until
    /// `let_in`; returns at once.
    pub hold: fn(),
    /// Wait until no other thread runs the program's code but those
    /// [`stop_entry`] let in ([`StopEntry::Enter`]), waking them.
    pub wait_out: fn(),
    /// The stop is over: every thread enters again.
    pub let_in: fn(),
}

static GUEST_HOLD: std::sync::OnceLock<GuestHold> = std::sync::OnceLock::new();

/// The backend holds the program's code in a job-control stop with `h`.
pub fn set_guest_hold(h: GuestHold) {
    let _ = GUEST_HOLD.set(h);
}

/// What a thread about to enter the program's code does while a
/// job-control stop holds it ([`GuestHold::hold`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopEntry {
    /// It enters: it is traced and took part in the stop, and its tracer
    /// resumed it.
    Enter,
    /// It comes to its signals first, where it parks, stops for its tracer
    /// or ends with the process.
    Deliver,
    /// It waits until it is let in: the stop is ending.
    Wait,
}

/// [`StopEntry`] for this thread now. Async-signal-safe.
pub fn stop_entry() -> StopEntry {
    let g = GROUP.load(Ordering::SeqCst);
    if g == 0 {
        return StopEntry::Wait;
    }
    if crate::ptrace::traced() && JOINED.with(std::cell::Cell::get) == g >> 9 && !continued_since()
    {
        return StopEntry::Enter;
    }
    StopEntry::Deliver
}

/// Whether a job-control stop stands: each thread comes to its signals,
/// with or without one pending.
#[inline]
pub fn group_stop_stands() -> bool {
    GROUP.load(Ordering::Acquire) != 0
}

/// In a fork child: its parent's stop is not its. Async-signal-safe.
pub(crate) fn forget_group() {
    if GROUP.load(Ordering::Relaxed) != 0 {
        GROUP.store(0, Ordering::SeqCst);
    }
    if GROUP_TURN.load(Ordering::Relaxed) {
        GROUP_TURN.store(false, Ordering::SeqCst);
    }
}

/// Whether this process was continued since its stop began.
fn continued_since() -> bool {
    crate::signote::continued(host::pid_now()) != GROUP_AT.load(Ordering::SeqCst)
}

/// Whether the stop of [`GROUP`] value `g` still stands.
fn standing(g: u64) -> bool {
    GROUP.load(Ordering::SeqCst) >> 9 == g >> 9
}

/// Run `f` in the turn of the stop's telling.
fn in_turn(f: impl FnOnce()) {
    while GROUP_TURN.swap(true, Ordering::Acquire) {
        std::thread::yield_now();
    }
    f();
    GROUP_TURN.store(false, Ordering::Release);
}

/// The stop of [`GROUP`] value `g`, if it stands, is told of: its parent
/// learns of it through fwe (an adopter, through its watcher).
fn tell_stopped(g: u64) {
    in_turn(|| {
        let now = GROUP.load(Ordering::SeqCst);
        if now >> 9 == g >> 9 && now & GROUP_TOLD == 0 {
            GROUP.store(now | GROUP_TOLD, Ordering::SeqCst);
            crate::signote::job_stopped(g & 0xff);
            notify_parent(fwe_abi::wait::CLD_STOPPED, (g & 0xff) as i32);
        }
    });
}

/// The process was continued: the stop of [`GROUP`] value `g`, if it
/// stands, ends, told of once (a stop not yet told of, told first), and
/// every thread enters the program's code again.
fn end_group(g: u64) {
    let mut ended = false;
    in_turn(|| {
        let now = GROUP.load(Ordering::SeqCst);
        if now >> 9 != g >> 9 {
            return;
        }
        ended = true;
        if now & GROUP_TOLD == 0 {
            crate::signote::job_stopped(g & 0xff);
            notify_parent(fwe_abi::wait::CLD_STOPPED, (g & 0xff) as i32);
        }
        GROUP.store(0, Ordering::SeqCst);
        if let Some(h) = GUEST_HOLD.get() {
            (h.let_in)();
        }
        crate::signote::job_continued(true);
        notify_parent(fwe_abi::wait::CLD_CONTINUED, signal::SIGCONT as i32);
    });
    if ended && crate::trace::file().is_some() {
        crate::trace::note_to_file(&format!(
            "job stop ends: continued, on thread {}",
            thread::tid()
        ));
    }
}

/// This process's job-control stop of signal `sig` (`info` its
/// `siginfo`), its default action ([`Kernel::deliver_step`]), begun by
/// this thread under the kernel lock: the program's code held, the stop
/// published and every other thread woken to take part, this one to park
/// ([`park`]). None if a continue came since `sig` was sent.
fn begin_group(sig: u64, info: SigInfo) -> Option<Park> {
    let at = crate::signote::continued(host::pid_now());
    if !stop_stands() {
        return None;
    }
    let generation = GROUP_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    let g = generation << 9 | (sig & 0xff);
    *GROUP_INFO.lock().unwrap_or_else(|e| e.into_inner()) = Some(info);
    GROUP_AT.store(at, Ordering::SeqCst);
    // Published before the hold: a thread held at its entry sees the stop,
    // and comes to its signals to take part; one that entered before the
    // hold is woken out of the program's code ([`GuestHold::wait_out`]).
    GROUP.store(g, Ordering::SeqCst);
    if let Some(h) = GUEST_HOLD.get() {
        (h.hold)();
    }
    JOINED.with(|j| j.set(generation));
    thread::wake_others(host::WAKE_SIGNAL);
    if crate::trace::file().is_some() {
        crate::trace::note_to_file(&format!(
            "job stop of {sig} begins, on thread {}",
            thread::tid()
        ));
    }
    Some(Park { g, info, starter: true })
}

/// A thread's park in its process's job-control stop ([`park`]).
pub(crate) struct Park {
    /// The stop's [`GROUP`] value.
    g: u64,
    /// The stop signal's `siginfo`.
    info: SigInfo,
    /// The thread began it: it tells of the stop once no other thread runs
    /// the program's code.
    starter: bool,
}

/// What a thread in a job-control stop sees as it looks.
enum Look {
    /// Nothing for it: it stays parked.
    Stay,
    /// It comes to its signals: continued, killed, or attached to (the
    /// tracer's `SIGSTOP` pending for it).
    Leave,
    /// Seized by a tracer: it stops for it, a group-stop.
    Seized,
}

/// [`Look`] for this thread, in the stop of [`GROUP`] value `g`, read
/// after the park word, so a change after the look moves the word on
/// (verify/tla/StopKill.tla).
fn look(g: u64) -> Look {
    // An attach's SIGSTOP, queued, is taken here, whether or not the wake
    // signal that came with it was handled yet.
    take_notes();
    let pending = thread::pending();
    let attach = crate::ptrace::attach_waiting();
    if !standing(g)
        || continued_since()
        || pending & bit(signal::SIGKILL) != 0
        || host::kill_relay_waits()
        || pending & bit(signal::SIGSTOP) != 0 && attach == Some(false)
    {
        return Look::Leave;
    }
    if attach == Some(true) {
        return Look::Seized;
    }
    Look::Stay
}

/// Park in the process's job-control stop, holding no lock: until it is
/// continued, killed, or this thread attached to by a tracer (whose
/// SIGSTOP it then stops for, traced: [`crate::ptrace::attach_waiting`]).
/// The thread that began it first waits until no other runs the program's
/// code, then tells of it, as Linux tells of a group stop once every
/// thread has stopped. A tracer's group-stop to serve, if a tracer seized
/// this thread meanwhile; else the thread comes to its signals again.
pub(crate) fn park(p: Park) -> Option<Met> {
    let sig = p.g & 0xff;
    let noting = crate::trace::file().is_some();
    if p.starter {
        // Every other thread into fwe, where it parks as it comes to its
        // signals: one in the program's code was woken to take them, one in
        // a host call ends it to take them so.
        if let Some(h) = GUEST_HOLD.get() {
            (h.wait_out)();
        }
        tell_stopped(p.g);
        if noting {
            crate::trace::note_to_file("job stop: the others out of the program, told");
        }
    }
    let word = crate::signote::park_word();
    let seized = loop {
        // Read before what it guards: a continue, an attach or a `SIGKILL`
        // posted after this changes it, and the wait below returns at once
        // (verify/tla/StopKill.tla).
        let seen = word.load(Ordering::SeqCst);
        let looked = look(p.g);
        if noting {
            crate::trace::note_to_file(&format!(
                "job stop: thread {} looked (word {seen}, pending {:#x}, attach {}, {})",
                thread::tid(),
                thread::pending(),
                crate::ptrace::attach_noted(),
                match looked {
                    Look::Stay => "stays",
                    Look::Leave => "leaves",
                    Look::Seized => "seized",
                }
            ));
        }
        match looked {
            Look::Stay => {}
            Look::Leave => break false,
            Look::Seized => break true,
        }
        crate::shared::guest_wait_word(word, seen, std::time::Duration::from_secs(60));
    };
    if continued_since() {
        end_group(p.g);
        return None;
    }
    // Seized while stopped: the stop goes on as a group-stop its tracer
    // sees.
    (seized && crate::ptrace::attached(sig))
        .then(|| Met::Trace { stop: crate::ptrace::Stop::group(sig, p.info), then: Then::Raise })
}

/// Tell this process's parent (one of fwe's) that it stopped or continued
/// (`code`, with `status`): `SIGCHLD` through its mailbox, which it takes
/// as Linux's parent takes one ([`take_notes`]), and its `wait` looks.
/// A foster child's parent, and a reaper that adopted it, follow it
/// instead ([`crate::reaper`]): they look at its stops as the host tells
/// them of a signal to it, so it signals itself (fwe's wake signal, which
/// it takes as nothing), as a stop or continue it sent itself is no host
/// signal.
fn notify_parent(code: i32, status: i32) {
    let parent = host::parent_pid().filter(|&p| p.get() > 1 && host::is_fwe(p));
    let Some(parent) = parent.filter(|_| !crate::procreg::own_foster()) else {
        host::kill_process(host::pid_now(), host::WAKE_SIGNAL);
        return;
    };
    let me = (host::pid_now().get(), crate::creds::real_uid());
    let _ = crate::signote::queue_from(parent, signal::SIGCHLD, code, status as u64, me);
}

/// Take what other processes queued in this process's mailbox: a signal
/// each (one for a thread of this process to it, if it is there), and a
/// child's stop or continue (`SIGCHLD` with `CLD_STOPPED` or
/// `CLD_CONTINUED`) for its `wait`, which is woken, as a signal unless the
/// process asked for none of those ([`host::sigchld_nocldstop`]) or
/// ignores `SIGCHLD`. One for another thread, in a job-control stop,
/// moves the park word on after it is posted: that thread might have
/// looked before it was, and sleeps on the word ([`park`];
/// verify/tla/GroupStop.tla, `DrainWakes`). Async-signal-safe.
pub fn take_notes() {
    let mut others = false;
    crate::signote::drain(|lsig, note| {
        let info = host::sent_info(lsig, note);
        if lsig == signal::SIGCHLD {
            // Any `SIGCHLD` wakes the waits, which look again: a child's
            // stop queued as one was there already (a guest's `sigqueue`,
            // with another code) is kept as that one, as Linux keeps one.
            crate::reaper::wake_waiters();
            if matches!(info.code, fwe_abi::wait::CLD_STOPPED | fwe_abi::wait::CLD_CONTINUED)
                && (host::sigchld_nocldstop() || host::sigchld_ignored())
            {
                return;
            }
        }
        match crate::ids::Tid::new(note.tid) {
            Some(t) => {
                thread::post_directed(t, lsig, info);
                others |= t.get() != thread::tid();
            }
            None => thread::post_landed(lsig, info),
        }
    });
    if others && GROUP.load(Ordering::SeqCst) != 0 {
        crate::signote::nudge_stopped(host::pid_now());
    }
}

/// Whether Linux signal `sig` is relayed through the host: it has a host
/// equivalent and is not one the backend itself owns. `SIGKILL` and
/// `SIGSTOP` cannot be caught; `SIGTRAP`, `SIGSEGV`, `SIGBUS`, `SIGILL` and
/// `SIGFPE` are the synchronous faults the backend handles itself.
pub fn relayed(sig: u64) -> bool {
    host::signal_to_host(sig).is_some()
        && !matches!(
            sig,
            signal::SIGKILL
                | signal::SIGSTOP
                | signal::SIGTRAP
                | signal::SIGSEGV
                | signal::SIGBUS
                | signal::SIGILL
                | signal::SIGFPE
        )
}

/// Send Linux signal `sig`, which the host has no equivalent of, to fwe
/// process `host` (not this one), with `code` and `value`: queued in its
/// mailbox, and the process woken to take it ([`crate::signote::queue`]).
/// A process that is not fwe's cannot take it (`EINVAL`).
pub(crate) fn send_unhosted(host: HostPid, sig: u64, code: i32, value: u64) -> i64 {
    send_unhosted_from(host, sig, code, value, (host::pid().get(), crate::creds::real_uid()))
}

/// [`send_unhosted`] naming `sender` (host pid, initial-namespace uid) as
/// the signal's sender.
pub(crate) fn send_unhosted_from(
    host: HostPid,
    sig: u64,
    code: i32,
    value: u64,
    sender: (i32, u32),
) -> i64 {
    if !host::is_fwe(host) {
        return err(errno::EINVAL);
    }
    match crate::signote::queue_from(host, sig, code, value, sender) {
        Ok(()) => 0,
        Err(e) => err(e),
    }
}

/// `kill` of this process with `sig` it takes itself (one the host lacks,
/// or one fwe keeps). Past `RLIMIT_SIGPENDING` a real-time one is merged
/// into the one pending, as Linux merges a `kill`'s.
fn post_own(sig: u64) -> i64 {
    thread::post_process(sig, own_info(signal::SI_USER));
    // Any thread can take it: interrupt the others' waits so one that does
    // not block it notices.
    thread::wake_others(host::WAKE_SIGNAL);
    0
}

/// Whether this process is the init of a pid namespace of fwe's: as
/// Linux's `SIGNAL_UNKILLABLE`, it takes no signal it has no handler for,
/// from inside its namespace or above it. `SIGKILL` and `SIGSTOP`, which
/// have no handler, are kept from it at their sender when sent from inside
/// ([`Kernel::send_one`]); from an ancestor namespace they act.
fn unkillable_init() -> bool {
    crate::pidns::nested() && thread::tgid() == 1
}

/// Whether `sig` with `info` is a fault of the thread taking it (a code
/// the kernel gave it, not a sender's), which Linux forces on even a
/// namespace's init.
fn forced_fault(sig: u64, info: &SigInfo) -> bool {
    info.code > 0
        && matches!(
            sig,
            signal::SIGSEGV
                | signal::SIGBUS
                | signal::SIGILL
                | signal::SIGFPE
                | signal::SIGTRAP
                | signal::SIGSYS
        )
}

fn me_host() -> HostPid {
    crate::host::pid()
}

fn owned(sig: u64) -> bool {
    // A traced process stops for each signal it takes ([`crate::ptrace`]):
    // even SIGSTOP comes to it as fwe's, not the host's. SIGCONT is fwe's:
    // the host's only ends a stop on the host ([`resume_process`]).
    crate::ptrace::any_traced() && sig != signal::SIGKILL
        || matches!(
            sig,
            signal::SIGTRAP
                | signal::SIGSEGV
                | signal::SIGBUS
                | signal::SIGILL
                | signal::SIGFPE
                | signal::SIGCONT
        )
}

/// Whether Linux restarts system call `nr` after a handler with
/// `SA_RESTART` (the calls that wait for I/O or a child, not those that wait
/// for time or for a signal).
pub fn restartable(nr: u64, args: &[u64; 6]) -> bool {
    use fwe_abi::nr as n;
    match nr {
        n::READ
        | n::WRITE
        | n::READV
        | n::WRITEV
        | n::PREAD64
        | n::PWRITE64
        | n::WAIT4
        | n::WAITID
        | n::ACCEPT
        | n::ACCEPT4
        | n::RECVFROM
        | n::RECVMSG
        | n::SENDTO
        | n::SENDMSG
        | n::OPENAT
        | n::OPENAT2
        | n::TRUNCATE
        | n::IOCTL
        | n::FLOCK
        | n::FCNTL
        | n::MQ_TIMEDSEND
        | n::MQ_TIMEDRECEIVE => true,
        // A futex wait without a timeout.
        n::FUTEX => args[3] == 0,
        _ => false,
    }
}

/// Whether Linux restarts system call `nr` after any handler, with
/// `SA_RESTART` or not (its `ERESTARTNOINTR`): a priority-inheritance
/// futex's lock, whose absolute timeout stands.
pub fn restarts_always(nr: u64, args: &[u64; 6]) -> bool {
    use fwe_abi::futex as f;
    nr == fwe_abi::nr::FUTEX
        && matches!(args[1] & f::FUTEX_CMD_MASK, f::FUTEX_LOCK_PI | f::FUTEX_LOCK_PI2)
}

/// Move pending signals that the calling thread blocks and a `signalfd`
/// watches onto that `signalfd`, as Linux queues them there.
pub fn drain_to_signalfd() {
    route_io_signal();
    let mut ready = thread::mask() & crate::signalfd::watched();
    loop {
        let sig = thread::next_pending(ready);
        if sig == 0 {
            break;
        }
        ready &= !bit(sig);
        if let Some(info) = thread::take_pending(sig) {
            let record = crate::signalfd::siginfo_full(
                sig as u32,
                info.code,
                guest_pid(info.pid),
                crate::userns::to_ns(sender_uid(sig, &info), false),
                info.status,
                info.value,
            );
            crate::signalfd::deliver(sig, record);
        }
    }
}

/// The user `info` names as its sender (an initial-namespace id): for a
/// child's `SIGCHLD`, the child's real user, which the host does not know
/// (it names the host user), read from the child's record.
fn sender_uid(sig: u64, info: &SigInfo) -> u32 {
    let child =
        HostPid::new(info.pid).filter(|_| sig == signal::SIGCHLD && (1..=6).contains(&info.code));
    child.and_then(crate::procreg::kept_uid).unwrap_or(info.uid)
}

/// A sender's or child's host pid as the guest sees it.
fn guest_pid(host: i32) -> i32 {
    if host != 0 && crate::pidns::nested() { crate::pidns::to_guest(host) } else { host }
}

/// `si_code` of the `SIGSYS` a seccomp filter raises.
const SYS_SECCOMP: i32 = 1;

/// The `SIGSYS` a seccomp filter's `SECCOMP_RET_TRAP` raises for call `nr`
/// made at `site`, with the filter's `data`.
pub(crate) fn raise_sigsys(site: crate::SvcSite, nr: u64, data: u16) {
    let pc = site.reported();
    let info = SigInfo {
        code: SYS_SECCOMP,
        pid: pc as u32 as i32,
        uid: (pc >> 32) as u32,
        status: (i32::from(data) << 16) | (nr as i32 & 0xffff),
        value: 0,
        poll: None,
    };
    thread::post_self(signal::SIGSYS, info);
}

/// Raise `sig` against the calling thread, as the kernel raises `SIGPIPE`
/// for a write that hit a closed peer.
pub(crate) fn raise_self(sig: u64) {
    thread::post_self(sig, own_info(signal::SI_KERNEL));
}

/// A fault's `si_code`, as Linux's arm64 fault handlers give it: for
/// `SIGSEGV`, an address the guest has no mapping at or one mapped without
/// the access (as Linux tells them, by the guest's mappings
/// ([`crate::maps`]), not by page tables, which keep nothing for a page
/// with no access); for `SIGBUS`, poisoned memory (`MADV_HWPOISON`), a
/// misaligned pc, stack or access (the syndrome `esr`'s exception class or
/// abort status), or else an address past what is mapped there; a breakpoint's `SIGTRAP`; an unknown
/// instruction's `SIGILL`.
fn fault_code(sig: u64, addr: u64, esr: Option<u64>) -> i32 {
    const EC_PC_ALIGN: u64 = 0x22;
    const EC_SP_ALIGN: u64 = 0x26;
    const FSC_ALIGNMENT: u64 = 0x21;
    let ec = esr.map(|e| (e >> 26) & 0x3f);
    let fsc = esr.map(|e| e & 0x3f);
    match sig {
        signal::SIGSEGV if crate::maps::record().span_at(addr).is_some() => signal::SEGV_ACCERR,
        signal::SIGSEGV => signal::SEGV_MAPERR,
        signal::SIGBUS if crate::mm::poisoned(addr) => signal::BUS_MCEERR_AR,
        signal::SIGBUS
            if matches!(ec, Some(EC_PC_ALIGN | EC_SP_ALIGN)) || fsc == Some(FSC_ALIGNMENT) =>
        {
            signal::BUS_ADRALN
        }
        signal::SIGBUS => signal::BUS_ADRERR,
        signal::SIGTRAP => signal::TRAP_BRKPT,
        signal::SIGILL => signal::ILL_ILLOPC,
        _ => signal::SI_KERNEL,
    }
}

/// A signal this process sends itself: its own pid and guest user.
fn own_info(code: i32) -> SigInfo {
    SigInfo { code, pid: host::pid().get(), uid: crate::creds::real_uid(), ..SigInfo::default() }
}

impl<P: Platform> Kernel<P> {
    /// The process's action for signal `sig` (1 to 64), for a report of
    /// why a fault was not delivered.
    pub fn action_of(&self, sig: u64) -> fwe_abi::Sigaction {
        self.sigactions[(sig - 1) as usize]
    }

    /// Mark `sig` pending against the calling thread (a signal the kernel
    /// raises itself).
    #[cfg(test)]
    pub(crate) fn raise_pending(&mut self, sig: u64) {
        thread::post_self(sig, own_info(signal::SI_KERNEL));
    }

    /// Tell the host how to treat relayed signal `sig`, from its disposition
    /// and whether a `signalfd` reads it; and keep its disposition in
    /// [`dispositions`]. Called on every change of a disposition.
    pub(crate) fn sync_host_signal(&mut self, sig: u64) {
        keep_disposition(sig, self.sigactions[(sig - 1) as usize].handler);
        if !relayed(sig) {
            return;
        }
        let action = self.sigactions[(sig - 1) as usize];
        let watched = crate::signalfd::watched() & bit(sig) != 0
            || WAITERS[(sig - 1) as usize].load(std::sync::atomic::Ordering::SeqCst) > 0;
        // A default action that ends or stops the process is fwe's to take
        // too ([`Kernel::deliver_step`]), not the host's: the host never
        // blocks a caught signal for the guest (see [`caught`]), so a
        // default action left to the host could strike a thread whose guest
        // mask blocks the signal, which Linux keeps pending instead.
        //
        // A default action that ignores the signal is fwe's too: macOS
        // discards such a signal (`SIGCHLD`, `SIGURG`, `SIGWINCH`) even
        // while it is blocked, where Linux keeps a blocked one pending
        // (a child's end, for a `sigtimedwait` about to start).
        let fwe_default = matches!(
            signal::default_action(sig),
            signal::Default::Terminate | signal::Default::Stop | signal::Default::Ignore
        );
        let traced = crate::ptrace::any_traced();
        let how = match action.handler {
            // The host's SIGCONT is caught whatever the guest's
            // disposition: one from outside fwe is the guest's
            // ([`host_continued`]), and ends a stop of fwe's.
            _ if sig == signal::SIGCONT => {
                HostSignal::Catch { flags: action.flags, restart: false }
            }
            // A traced process stops for every signal, ignored ones too.
            _ if watched || traced => HostSignal::Catch { flags: action.flags, restart: false },
            signal::SIG_DFL if !fwe_default => HostSignal::Default,
            // An ignored `SIGCHLD` has the host reap the children.
            signal::SIG_IGN if sig == signal::SIGCHLD => HostSignal::Ignore,
            // The host's terminal reads whether `SIGTTIN` and `SIGTTOU` are
            // ignored, as Linux's does: a background process that ignores
            // them changes the terminal (a shell taking it back with
            // `tcsetpgrp`, its group orphaned as a login shell's is), and
            // reads from it fail with `EIO`.
            signal::SIG_IGN if TTY_JOB & bit(sig) != 0 => HostSignal::Ignore,
            // A default action that ignores it: nothing of the guest's runs
            // for it, so the host reruns what it interrupts (a `wait4` a
            // child's end would otherwise end with `EINTR`).
            signal::SIG_DFL => HostSignal::Catch {
                flags: action.flags,
                restart: signal::default_action(sig) == signal::Default::Ignore,
            },
            _ => HostSignal::Catch { flags: action.flags, restart: false },
        };
        // Recorded first: from the moment the host catches it, the host
        // mask a thread takes on next leaves it unblocked.
        let ordering = std::sync::atomic::Ordering::SeqCst;
        if action.handler == signal::SIG_IGN && matches!(how, HostSignal::Catch { .. }) && !traced {
            IGNORED.fetch_or(bit(sig), ordering);
        } else {
            IGNORED.fetch_and(!bit(sig), ordering);
        }
        if matches!(how, HostSignal::Catch { .. }) {
            CAUGHT.fetch_or(bit(sig), ordering);
            self.platform.set_host_signal(sig, how);
        } else {
            // Not caught any more: blocked again where the guest blocks it
            // from the next host mask a thread takes on.
            self.platform.set_host_signal(sig, how);
            CAUGHT.fetch_and(!bit(sig), ordering);
        }
        if sig == signal::SIGCHLD {
            // Whether the host now reaps the children as they end, which a
            // reaper adopting one needs to know (see `reaper`).
            crate::procreg::own_autoreap(host::children_reaped_by_host());
        }
    }

    pub(crate) fn sync_all_host_signals(&mut self) {
        for sig in 1..=signal::NSIG {
            self.sync_host_signal(sig);
        }
    }

    /// The handler the next pending signal will enter, if a handler (rather
    /// than a default action or nothing) is next.
    pub(crate) fn next_handler(&self) -> Option<Sigaction> {
        let mut ready = !thread::mask();
        loop {
            let sig = thread::next_pending(ready);
            if sig == 0 {
                break;
            }
            ready &= !bit(sig);
            let action = self.sigactions[(sig - 1) as usize];
            if action.handler != signal::SIG_DFL && action.handler != signal::SIG_IGN {
                return Some(action);
            }
        }
        None
    }

    /// Act on the ready pending signals before returning to the guest,
    /// serving the stops they make holding the kernel: the unit tests',
    /// which have no lock. The backends deliver through
    /// [`crate::klock::KernelLock::deliver_pending`], which serves each
    /// stop without it.
    #[cfg(test)]
    pub fn deliver_pending(&mut self, regs: &mut Regs) {
        let mut carried = None;
        while let Some(mut met) = self.deliver_step(regs, carried.take()) {
            carried = loop {
                match met {
                    Met::Trace { stop, then } => break then.after(self.stop_held(regs, stop)),
                    Met::Park(p) => match park(p) {
                        Some(m) => met = m,
                        None => break None,
                    },
                }
            };
        }
    }

    /// Act on the ready pending signals before returning to the guest:
    /// ignored ones are dropped, default actions are taken, and the first
    /// one with a handler enters it; `carried` first, a signal a tracer
    /// already chose ([`Then::after`]). Ends a finished `rt_sigsuspend` by
    /// restoring the mask it replaced, if no handler did. A traced
    /// thread's stop, and a thread's park in a job-control stop, are not
    /// served here: each is returned, for the caller to serve without the
    /// kernel and then go on with what follows it.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub(crate) fn deliver_step(
        &mut self,
        regs: &mut Regs,
        carried: Option<(u64, SigInfo)>,
    ) -> Option<Met> {
        // Most often nothing is pending: the thread's state in one look.
        if carried.is_none() && self.settle_shared() {
            return None;
        }
        self.deliver_found(regs, carried)
    }

    /// [`Self::deliver_step`], with a signal pending or `carried`.
    #[inline(never)]
    fn deliver_found(
        &mut self,
        regs: &mut Regs,
        mut carried: Option<(u64, SigInfo)>,
    ) -> Option<Met> {
        thread::wake_others_if_asked(host::WAKE_SIGNAL);
        drain_to_signalfd();
        loop {
            let (sig, info) = match carried.take() {
                Some(c) => c,
                None => {
                    if let Some(met) = self.in_group_stop(regs) {
                        return Some(met);
                    }
                    let sig = thread::next_pending(!thread::mask());
                    if sig == 0 {
                        break;
                    }
                    let Some(info) = thread::take_pending(sig) else { continue };
                    if sig == signal::SIGCHLD && crate::trace::file().is_some() {
                        crate::trace::note_to_file(&format!(
                            "signal: SIGCHLD from {} delivered to {}",
                            info.pid,
                            thread::tid()
                        ));
                    }
                    // fwe's nudge of a seized thread: no signal for the
                    // guest.
                    if sig == signal::SIGSTOP && info.code == crate::ptrace::POKE_CODE {
                        if let Some(stop) = crate::ptrace::Stop::poked() {
                            return Some(Met::Trace { stop, then: Then::Raise });
                        }
                        continue;
                    }
                    // Traced: the tracer sees the signal first, and says
                    // which to deliver (none, this one, or another).
                    if sig != signal::SIGKILL
                        && (crate::ptrace::traced() || crate::ptrace::attached(sig))
                    {
                        let stop = crate::ptrace::Stop::signal(sig, info);
                        return Some(Met::Trace { stop, then: Then::Deliver(sig) });
                    }
                    (sig, info)
                }
            };
            let action = self.sigactions[(sig - 1) as usize];
            match action.handler {
                signal::SIG_IGN => {}
                // A pid namespace's init takes only the signals it handles,
                // but a SIGKILL, which comes to it only from an ancestor
                // namespace (its sender keeps one from inside from it,
                // [`Kernel::send_one`]).
                signal::SIG_DFL
                    if unkillable_init() && !forced_fault(sig, &info) && sig != signal::SIGKILL => {
                }
                signal::SIG_DFL => match signal::default_action(sig) {
                    signal::Default::Terminate => {
                        if self.tracer.enabled && self.tracer.every {
                            self.tracer.note(&format!(
                                "--- signal {sig} {{si_code={}, si_pid={}}} ends the process ---",
                                info.code, info.pid
                            ));
                        }
                        self.terminate_with(sig, Some(regs))
                    }
                    // One sent before the process was last continued is
                    // gone, traced or not, as Linux's `do_signal_stop`
                    // ignores a stop signal a `SIGCONT` came after.
                    signal::Default::Stop if !stop_stands() => {}
                    // A traced thread's group-stop is its tracer's to see
                    // and end.
                    signal::Default::Stop if crate::ptrace::traced() => {
                        let stop = crate::ptrace::Stop::group(sig, info);
                        return Some(Met::Trace { stop, then: Then::Raise });
                    }
                    // One whose parent is a living process that is not
                    // fwe's (the first process of a run, under a shell that
                    // needs to see it stop) stops on the host, where it
                    // holds nothing every process shares; fwe stops the
                    // others ([`crate::procreg::stops_in_fwe`]).
                    signal::Default::Stop if !crate::procreg::stops_in_fwe() => {
                        if let Some(h) = host::signal_to_host(sig) {
                            let platform = &mut self.platform;
                            crate::procstore::stop_holding_nothing(|| platform.stop_self(h));
                        }
                    }
                    signal::Default::Stop => {
                        if let Some(park) = begin_group(sig, info) {
                            return Some(Met::Park(park));
                        }
                    }
                    signal::Default::Ignore | signal::Default::Continue => {}
                },
                _ => {
                    if self.deliver_to_handler(regs, sig, info, 0, None) {
                        break;
                    }
                    // No room for a frame, or a stack that cannot take one:
                    // Linux kills the process with SIGSEGV.
                    self.terminate_with(signal::SIGSEGV, Some(regs));
                }
            }
        }
        if let Some(mask) = thread::take_saved_mask() {
            thread::set_mask(mask);
        }
        None
    }

    /// This thread, come to its signals while its process's job-control
    /// stop stands: a `SIGKILL` ends the process first, a continue ends the
    /// stop; else it takes part in the stop, which holds its other signals
    /// until then (verify/tla/GroupStop.tla). A traced thread stops for its
    /// tracer once (a group-stop) and runs on once resumed; an untraced one
    /// parks ([`park`]), but one a tracer attached to, which comes to the
    /// tracer's `SIGSTOP` or is seized ([`look`]). None if it goes on to its
    /// signals.
    fn in_group_stop(&mut self, regs: &Regs) -> Option<Met> {
        let g = GROUP.load(Ordering::SeqCst);
        if g == 0 {
            return None;
        }
        take_notes();
        if thread::pending() & bit(signal::SIGKILL) != 0 {
            self.terminate_with(signal::SIGKILL, Some(regs));
        }
        if continued_since() {
            end_group(g);
            return None;
        }
        let sig = g & 0xff;
        let generation = g >> 9;
        let info = || GROUP_INFO.lock().unwrap_or_else(|e| e.into_inner()).unwrap_or_default();
        if crate::ptrace::traced() {
            if JOINED.with(|j| j.replace(generation)) == generation {
                return None;
            }
            let stop = crate::ptrace::Stop::group(sig, info());
            return Some(Met::Trace { stop, then: Then::Raise });
        }
        JOINED.with(|j| j.set(generation));
        match look(g) {
            Look::Stay => Some(Met::Park(Park { g, info: info(), starter: false })),
            Look::Leave => None,
            Look::Seized => crate::ptrace::attached(sig).then(|| Met::Trace {
                stop: crate::ptrace::Stop::group(sig, info()),
                then: Then::Raise,
            }),
        }
    }

    /// Terminate the process as killed by `sig`.
    pub(crate) fn terminate_by(&mut self, sig: u64) -> ! {
        self.terminate_with(sig, None)
    }

    /// Terminate the process as killed by `sig`, dumping core if `sig` does
    /// (with registers `regs`, where they are known).
    pub fn terminate_with(&mut self, sig: u64, regs: Option<&Regs>) -> ! {
        // A traced process tells its tracer it is ending first (not for
        // SIGKILL, as Linux).
        if sig != signal::SIGKILL {
            self.ptrace_exit_stop(sig as i32);
        }
        self.dump_core(sig, regs);
        crate::procreg::ending(sig as i32 | crate::coredump::status_bit());
        match crate::host::signal_to_host(sig) {
            Some(h) => self.platform.kill_self(h),
            None => self.platform.exit(128 + sig as i32),
        }
    }

    /// Build a signal frame and point `regs` at the handler for `sig`.
    /// Returns `false` without changing `regs` if `sig` has no handler or
    /// there is no room for a frame.
    pub(crate) fn deliver_to_handler(
        &mut self,
        regs: &mut Regs,
        sig: u64,
        info: SigInfo,
        fault_addr: u64,
        esr: Option<u64>,
    ) -> bool {
        let action = self.sigactions[(sig - 1) as usize];
        if action.handler == signal::SIG_DFL || action.handler == signal::SIG_IGN {
            return false;
        }
        if self.tracer.enabled && self.tracer.every {
            // As strace shows a delivery, with what the host gave the
            // signal it came as.
            let (code, pid) =
                crate::host::signal_to_host(sig).map_or((0, 0), crate::host::last_host_info);
            // A fault's address and where the guest was.
            let at = if fault_addr != 0 || esr.is_some() {
                format!(", si_addr={fault_addr:#x}, pc {:#x}", regs.pc)
            } else {
                String::new()
            };
            self.tracer.note(&format!(
                "--- signal {sig} {{si_code={}, si_pid={}, si_uid={}, si_value={:#x}{at}}} (host: code {code:#x}, pid {pid}) ---",
                info.code, info.pid, info.uid, info.value
            ));
        }

        // The alternate stack if requested and available. A handler already
        // running on it keeps using it from its current sp, as Linux does:
        // starting over from the top would overwrite the live frame.
        let altstack = thread::altstack();
        let alt_enabled = altstack.ss_flags & signal::SS_DISABLE == 0;
        let on_altstack = action.flags & signal::SA_ONSTACK != 0 && alt_enabled;
        let alt_top = altstack.ss_sp.wrapping_add(altstack.ss_size);
        let already_on_alt = alt_enabled && regs.sp >= altstack.ss_sp && regs.sp < alt_top;
        let base_sp = if on_altstack && !already_on_alt { alt_top } else { regs.sp };
        // No room for a frame (a stack overflow left sp below FRAME_SIZE, or
        // the stack is tiny): undelivered, and the caller takes the default
        // action and prints diagnostics.
        let frame = match base_sp.checked_sub(FRAME_SIZE) {
            Some(v) => align_down(v, 16),
            None => return false,
        };
        // `SS_AUTODISARM`: the handler runs with no alternate stack, which
        // `rt_sigreturn` restores from the frame.
        if on_altstack && !already_on_alt && altstack.ss_flags & signal::SS_AUTODISARM != 0 {
            thread::set_altstack(Stack { ss_flags: signal::SS_DISABLE, ..Stack::default() });
        }

        // An `rt_sigsuspend` in progress: the frame restores the mask from
        // before the call, and the handler runs with the call's mask.
        let mask = thread::mask();
        let old_mask_restore = thread::take_saved_mask();
        let old_mask = old_mask_restore.unwrap_or(mask);
        let mut f = Buf::zeroed(FRAME_SIZE);
        put_siginfo(&mut f, sig, info, fault_addr);
        // ucontext
        f.put(UC_STACK_OFF, altstack.ss_sp);
        f.put32(UC_STACK_OFF + 8, altstack.ss_flags);
        f.put(UC_STACK_OFF + 16, altstack.ss_size);
        f.put(UC_SIGMASK_OFF, old_mask);
        // sigcontext
        f.put(UC_MCONTEXT_OFF, fault_addr); // fault_address
        for (i, &v) in regs.x.iter().enumerate() {
            f.put(MC_REGS_OFF + i as u64 * 8, v);
        }
        f.put(MC_SP_OFF, regs.sp);
        f.put(MC_PC_OFF, regs.pc);
        f.put(MC_PSTATE_OFF, regs.pstate);
        // The FP/SIMD record, a fault's syndrome as Linux gives it (a
        // handler tells a write from a read by it), then the zero
        // terminator (already zeroed).
        let fp = MC_RESERVED_OFF;
        if let Some(esr) = esr {
            let at = fp + u64::from(signal::FPSIMD_CONTEXT_SIZE);
            f.put32(at, signal::ESR_MAGIC as i32);
            f.put32(at + 4, signal::ESR_CONTEXT_SIZE as i32);
            f.put(at + 8, esr);
        }
        f.put32(fp, signal::FPSIMD_MAGIC as i32);
        f.put32(fp + 4, signal::FPSIMD_CONTEXT_SIZE as i32);
        f.put32(fp + FPSIMD_FPSR_OFF, regs.fp.fpsr as i32);
        f.put32(fp + FPSIMD_FPCR_OFF, regs.fp.fpcr as i32);
        for (i, v) in regs.fp.v.iter().enumerate() {
            let at = fp + FPSIMD_VREGS_OFF + i as u64 * 16;
            f.put(at, *v as u64);
            f.put(at + 8, (*v >> 64) as u64);
        }
        if uaccess::write_from(frame, &f.0).is_err() {
            // The stack is not writable: Linux kills the process.
            if let Some(mask) = old_mask_restore {
                thread::save_mask(mask);
            }
            return false;
        }

        // Mask this and the handler's extra signals while it runs.
        let mut new_mask = mask | action.mask;
        if action.flags & signal::SA_NODEFER == 0 {
            new_mask |= bit(sig);
        }
        thread::set_mask(new_mask);
        if action.flags & signal::SA_RESETHAND != 0 {
            // The handler only, as Linux resets it: the flags and mask stay.
            self.sigactions[(sig - 1) as usize].handler = signal::SIG_DFL;
            self.sync_host_signal(sig);
        }

        // Enter the handler.
        let siginfo = action.flags & signal::SA_SIGINFO != 0;
        regs.x[0] = sig;
        regs.x[1] = if siginfo { frame } else { 0 };
        regs.x[2] = if siginfo { frame + UC_OFF } else { 0 };
        regs.x[30] = if action.flags & signal::SA_RESTORER != 0 {
            action.restorer
        } else {
            self.sigreturn_tramp
        };
        regs.sp = frame;
        regs.pc = action.handler;
        // Entered as if by `blr`: with BTI in use, the handler's first
        // instruction needs to be a landing pad, as Linux makes it.
        regs.pstate = if BTI.load(std::sync::atomic::Ordering::Relaxed) { BTYPE_C } else { 0 };
        true
    }

    /// Deliver synchronous fault signal `sig` (at `addr`, of syndrome `esr`
    /// where the fault has one) to a guest handler, untraced (the unit
    /// tests'; the backends go through
    /// [`crate::klock::KernelLock::deliver_fault`], whose tracer sees it
    /// first), returning `true` if a handler was entered.
    #[cfg(test)]
    pub fn deliver_fault(
        &mut self,
        regs: &mut Regs,
        sig: u64,
        addr: u64,
        esr: Option<u64>,
    ) -> bool {
        self.deliver_to_handler(regs, sig, fault_info(sig, addr, esr), addr, esr)
    }

    /// Restore `regs` from the signal frame at `regs.sp` (the `rt_sigreturn`
    /// system call). False if the frame is not readable.
    pub(crate) fn sys_rt_sigreturn(&mut self, regs: &mut Regs) -> bool {
        let Ok(bytes) = uaccess::read_bytes(regs.sp, (MC_RESERVED_OFF + 528) as usize) else {
            return false;
        };
        let f = Buf(bytes);
        for (i, x) in regs.x.iter_mut().enumerate() {
            *x = f.get(MC_REGS_OFF + i as u64 * 8);
        }
        regs.sp = f.get(MC_SP_OFF);
        regs.pc = f.get(MC_PC_OFF);
        regs.pstate = f.get(MC_PSTATE_OFF);
        let fp = MC_RESERVED_OFF;
        if f.get32(fp) == signal::FPSIMD_MAGIC {
            regs.fp.fpsr = f.get32(fp + FPSIMD_FPSR_OFF);
            regs.fp.fpcr = f.get32(fp + FPSIMD_FPCR_OFF);
            for (i, v) in regs.fp.v.iter_mut().enumerate() {
                let at = fp + FPSIMD_VREGS_OFF + i as u64 * 16;
                *v = f.get(at) as u128 | (f.get(at + 8) as u128) << 64;
            }
        }
        thread::set_mask(f.get(UC_SIGMASK_OFF));
        let ss_sp = f.get(UC_STACK_OFF);
        let ss_flags = f.get(UC_STACK_OFF + 8) as i32;
        let ss_size = f.get(UC_STACK_OFF + 16);
        thread::set_altstack(Stack { ss_sp, ss_flags, _pad: 0, ss_size });
        true
    }

    /// `kill(pid, sig)`. A relayed signal is sent as the host signal to the
    /// process `pid` names, this one too ([`Kernel::send_one`]); `0` (the
    /// caller's process group) and `-pgid` send it to each process of the
    /// group the caller can signal ([`Kernel::kill_group`]). `-1` is every
    /// other process of the caller's pid namespace, or outside one, of the
    /// caller's run of fwe ([`Kernel::kill_every`]): never the host's other
    /// processes. A signal with no host equivalent is posted within this
    /// process, or to another fwe process queued in its mailbox
    /// ([`send_unhosted`]); a process that is not fwe's cannot take one
    /// (`EINVAL`).
    pub(crate) fn sys_kill(&mut self, pid: i64, sig: u64) -> i64 {
        if sig > signal::NSIG {
            return err(errno::EINVAL);
        }
        // A `pid_t`: the register's low half. Its least value has no
        // negation, so names no group (Linux refuses it so).
        let pid = pid as i32;
        if pid == i32::MIN {
            return err(errno::ESRCH);
        }
        let me = thread::tgid() as i64;
        // Another thread's id names its process, as on Linux (whose `kill`
        // finds the task and signals its thread group): this one's, or
        // another process's.
        let pid = if pid > 0 && thread::host_thread(pid).is_some() { me } else { pid as i64 };
        let thread_owner = || thread::named(pid as i32).map(|(_, p)| p);
        // The host process (or group) `pid` names in the guest's pid
        // namespace (a thread's number in one of fwe's names its process).
        let target = match pid {
            -1 => return self.kill_every(sig),
            0 => {
                let Some(pgid) = HostPid::new(crate::host::sys::getpgrp()) else {
                    return err(errno::ESRCH);
                };
                return self.kill_group(pgid, sig);
            }
            p if p > 0 => match thread_owner().or_else(|| crate::pidns::to_host(p as i32)) {
                Some(h) => h,
                None => return err(errno::ESRCH),
            },
            p => {
                return match crate::pidns::to_host(-p as i32) {
                    Some(pgid) => self.kill_group(pgid, sig),
                    None => err(errno::ESRCH),
                };
            }
        };
        if target != me_host() && !self.may_signal(target, sig) {
            return err(if host::probe(target).exists() { errno::EPERM } else { errno::ESRCH });
        }
        if sig == 0 {
            return match host::probe(target) {
                host::Probe::Live => 0,
                host::Probe::NoPermission => err(errno::EPERM),
                host::Probe::Gone => err(errno::ESRCH),
            };
        }
        self.send_one(target, sig)
    }

    /// `kill(-pgid, sig)` (and `kill(0, sig)`): `sig` to each process of
    /// host process group `pgid` the caller can signal, this one last, as
    /// Linux's `kill_pgrp` sends it: 0 if any took it, else the last
    /// error (`EPERM` when it can signal none; `ESRCH` for an empty
    /// group). A signal the host lacks reaches only fwe's processes.
    fn kill_group(&mut self, pgid: HostPid, sig: u64) -> i64 {
        let me = me_host();
        let mut members = host::group_members(pgid);
        // This process last: a fatal signal ends it.
        members.sort_by_key(|&p| p == me);
        let (mut any, mut last) = (false, err(errno::ESRCH));
        for m in members {
            let r = if m != me && !self.may_signal(m, sig) {
                err(errno::EPERM)
            } else if sig == 0 {
                0
            } else if host::signal_to_host(sig).is_none() && m != me && !host::is_fwe(m) {
                continue;
            } else {
                self.send_one(m, sig)
            };
            any |= r == 0;
            last = r;
        }
        if any { 0 } else { last }
    }

    /// Send `sig` (not 0) to host process `target`, which the caller can
    /// signal: this one, another of fwe's, or one fwe did not start.
    fn send_one(&mut self, target: HostPid, sig: u64) -> i64 {
        let to_self = target == me_host();
        // A pid namespace's init cannot be killed or stopped from inside it
        // (it has no handler for either), as on Linux.
        if matches!(sig, signal::SIGKILL | signal::SIGSTOP)
            && crate::pidns::current()
                .first()
                .is_some_and(|ns| ns.get().host_of(1) == Some(target.get()))
        {
            return 0;
        }
        // SIGSTOP to a process of fwe's goes as fwe's, which it takes where
        // it holds nothing shared ([`stop_process`]); a traced one answers
        // its tracer there.
        if sig == signal::SIGSTOP && (to_self || host::is_fwe(target)) {
            return stop_process(target, sig);
        }
        if sig == signal::SIGCONT && (to_self || host::is_fwe(target)) {
            crate::signote::continuing(target);
            if to_self {
                return post_own(sig);
            }
            // Another of fwe's: its SIGCONT through its mailbox, which with
            // the count ends a stop of fwe's; a stop on the host ended by
            // the host's ([`resume_process`]).
            let r = send_unhosted(target, sig, signal::SI_USER, 0);
            return if r != 0 { r } else { resume_process(target) };
        }
        // SIGTRAP to another of fwe's processes goes through its mailbox:
        // the host would merge it with the trap of that process's next
        // system call (fwe's `brk`, a SIGTRAP too), and it would be lost.
        if sig == signal::SIGTRAP && !to_self && host::is_fwe(target) {
            return send_unhosted(target, sig, signal::SI_USER, 0);
        }
        // One this thread sends itself and blocks is pending when `kill`
        // returns, as on Linux: the host would hand a signal for the
        // process to a thread that does not block it, which records it
        // only once it runs (another thread that does not block it is
        // woken to take it).
        if to_self && thread::mask() & bit(sig) != 0 {
            return post_own(sig);
        }
        if let Some(h) = host::signal_to_host(sig).filter(|_| !(to_self && owned(sig))) {
            // A namespace's init takes its namespace with it.
            let led = (sig == signal::SIGKILL).then(|| crate::pidns::led_by(target)).flatten();
            // A note of the sender for another process; and for this one's
            // own SIGIO, which without one is taken for the host's I/O signal.
            let noted = !to_self || sig == signal::SIGIO;
            if noted {
                crate::signote::note(target, h);
            }
            // Before the signal: the watcher of a reaper takes the target's
            // stop for one it was sent from now on.
            if matches!(
                sig,
                signal::SIGSTOP
                    | signal::SIGTSTP
                    | signal::SIGTTIN
                    | signal::SIGTTOU
                    | signal::SIGCONT
            ) {
                crate::reaper::stop_signal_sent(target);
            }
            let r = host::signal_named(target, h);
            if r != 0 && noted {
                crate::signote::unnote(target, h);
            }
            if r == 0
                && let Some(ns) = led
            {
                crate::pidns::zap(&ns, target.get());
            }
            return r;
        }
        if to_self {
            return post_own(sig);
        }
        send_unhosted(target, sig, signal::SI_USER, 0)
    }

    /// `kill(-1, sig)`: every process the caller can signal but itself
    /// and its namespace's init, as on Linux. In a pid namespace of fwe's,
    /// the processes in it; outside one, those of the caller's run of fwe
    /// ([`crate::procreg::run`]), so a guest never signals the host's other
    /// processes. As on Linux, one the caller cannot signal is passed
    /// over, and the result is that of the last one signalled otherwise.
    fn kill_every(&mut self, sig: u64) -> i64 {
        let me = me_host();
        let targets: Vec<i32> = match crate::pidns::current().first() {
            Some(ns) => ns
                .get()
                .pids
                .iter()
                .filter(|(n, e)| e.thread.is_none() && **n != 1 && e.host != 0)
                .map(|(_, e)| e.host)
                .collect(),
            None => crate::procreg::run().into_iter().map(HostPid::get).collect(),
        };
        let mut count = 0;
        let mut ret = 0;
        for host in targets.into_iter().filter_map(HostPid::new).filter(|&h| h != me) {
            count += 1;
            if !self.may_signal(host, sig) {
                continue;
            }
            let r = if sig == 0 { 0 } else { self.send_one(host, sig) };
            if r != err(errno::EPERM) {
                ret = r;
            }
        }
        if count == 0 { err(errno::ESRCH) } else { ret }
    }

    /// Whether the caller can send `sig` to host process `target` (Linux's
    /// `check_kill_permission`): when its real or effective user id is the
    /// target's real or saved one, with `CAP_KILL` in the target's user
    /// namespace, or `SIGCONT` within its session; and, in a Landlock
    /// domain that scopes signals, only to a process inside it. A process
    /// fwe has no record of counts as root's, in the initial user
    /// namespace.
    pub(crate) fn may_signal(&self, target: HostPid, sig: u64) -> bool {
        if crate::landlock::active() && crate::landlock::may_signal(target).is_err() {
            return false;
        }
        // `CAP_KILL` in the initial user namespace reaches every namespace:
        // no record to read.
        if self.creds.has(crate::caps::CAP_KILL) {
            return true;
        }
        let ids = crate::procreg::ids(target);
        if [self.creds.uid, self.creds.euid].iter().any(|&u| u == ids[0] || u == ids[2]) {
            return true;
        }
        if self.creds.has_in(&crate::procreg::user_ns(target), crate::caps::CAP_KILL) {
            return true;
        }
        sig == signal::SIGCONT
            && crate::host::sys::getsid(target.get()) == crate::host::sys::getsid(0)
    }

    /// `sig` for thread `tid` of host process `owner` (not this one): in the
    /// process's queue, the process woken to give it to the thread
    /// ([`crate::signote::queue_thread`]); SIGKILL ends the process.
    fn signal_other_thread(&mut self, owner: HostPid, tid: crate::ids::Tid, sig: u64) -> i64 {
        // The table of threads might name a process that has gone, its pid
        // since taken by one that is not fwe's.
        if !host::is_fwe(owner) {
            return err(errno::ESRCH);
        }
        if !self.may_signal(owner, sig) {
            return err(errno::EPERM);
        }
        match sig {
            0 => 0,
            signal::SIGKILL => {
                crate::signote::note(owner, libc::SIGKILL);
                host::kill_process(owner, libc::SIGKILL)
            }
            // A SIGCONT for any of its threads continues the process.
            signal::SIGCONT => {
                crate::signote::continuing(owner);
                match crate::signote::queue_thread(owner, tid, sig, signal::SI_TKILL, 0) {
                    Ok(()) => resume_process(owner),
                    Err(e) => err(e),
                }
            }
            _ => match crate::signote::queue_thread(owner, tid, sig, signal::SI_TKILL, 0) {
                Ok(()) => 0,
                Err(e) => err(e),
            },
        }
    }

    /// `tgkill(tgid, tid, sig)`, and `tkill(tid, sig)` as `tgid == -1`: send
    /// `sig` to one thread. To a thread of this process, a host signal the
    /// host does not catch is sent to that host thread; any other is
    /// recorded pending against the thread, which is woken to take it.
    pub(crate) fn sys_tgkill(&mut self, tgid: i64, tid: i64, sig: u64) -> i64 {
        if sig > signal::NSIG || tid <= 0 || tgid == 0 || tgid < -1 {
            return err(errno::EINVAL);
        }
        let me = thread::tgid() as i64;
        if tgid != -1 && tgid != me {
            // A thread of another process: its main thread through the
            // process, another through the process's queue.
            if tid == tgid {
                return self.sys_kill(tid, sig);
            }
            return match thread::named(tid as i32) {
                Some((t, owner)) if crate::pidns::to_host(tgid as i32) == Some(owner) => {
                    self.signal_other_thread(owner, t, sig)
                }
                _ => err(errno::ESRCH),
            };
        }
        // A tid not registered here is not a thread of this process (an
        // exited one's number might already be another process's pid); with
        // no process named (`tkill`), it might be another's.
        let Some(host_thread) = thread::host_thread(tid as i32) else {
            return match thread::named(tid as i32) {
                Some((t, owner)) if tgid == -1 => self.signal_other_thread(owner, t, sig),
                _ => err(errno::ESRCH),
            };
        };
        if sig == 0 {
            return 0;
        }
        if sig == signal::SIGKILL || sig == signal::SIGSTOP {
            // It ends, or stops, the whole process, whichever thread it
            // names.
            return self.sys_kill(me, sig);
        }
        if !thread::may_queue(sig, signal::SI_TKILL) {
            return err(errno::EAGAIN);
        }
        // SIGCONT for any thread continues the process: a stop signal sent
        // before is not taken.
        if sig == signal::SIGCONT {
            crate::signote::continuing(host::pid());
        }
        // A signal the backend's handler catches is posted to the thread
        // directly, with the wake signal to interrupt it: sent as a host
        // signal, it would land on a thread that blocks it as if it were the
        // process's (see [`thread::post_landed`]).
        let r = match host::signal_to_host(sig).filter(|_| !owned(sig) && caught() & bit(sig) == 0)
        {
            // SAFETY: [ffi] `host_thread` is a live registered guest thread.
            Some(h) if host_thread != 0 => unsafe { libc::pthread_kill(host_thread, h) },
            // Not started yet: it takes the signal at its first system call.
            Some(_) => {
                thread::post_thread(tid as i32, sig, own_info(signal::SI_TKILL));
                0
            }
            None => {
                thread::post_thread(tid as i32, sig, own_info(signal::SI_TKILL));
                if tid as i32 == thread::tid() || host_thread == 0 {
                    0
                } else {
                    // SAFETY: [ffi] as above; the wake signal interrupts a
                    // blocking call so the thread takes the signal promptly.
                    unsafe { libc::pthread_kill(host_thread, host::WAKE_SIGNAL) }
                }
            }
        };
        if r == 0 { 0 } else { err(host::HostErrno::new(r).linux()) }
    }

    /// Have the host catch the relayed signals in `want` for the duration of
    /// an [`sigtimedwait`]; [`Kernel::end_wait`] puts them back.
    pub fn catch_for_wait(&mut self, want: u64) {
        for sig in 1..=signal::NSIG {
            if want & bit(sig) != 0 {
                WAITERS[(sig - 1) as usize].fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.sync_host_signal(sig);
            }
        }
    }

    /// Restore the host dispositions [`Kernel::catch_for_wait`] changed.
    pub fn end_wait(&mut self, want: u64) {
        for sig in 1..=signal::NSIG {
            if want & bit(sig) != 0 {
                WAITERS[(sig - 1) as usize].fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                self.sync_host_signal(sig);
            }
        }
    }

    /// `rt_sigpending(set, size)`: the signals pending and blocked.
    pub(crate) fn sys_rt_sigpending(&mut self, set: u64, size: u64) -> i64 {
        if size > signal::SIGSET_SIZE {
            return err(errno::EINVAL);
        }
        let pending = (thread::pending() | host::pending_signals()) & thread::mask();
        guest!(uaccess::write(set, pending));
        0
    }
}

/// Run a waiting call that takes a signal mask (`ppoll`, `epoll_pwait`)
/// with the calling thread's mask replaced by the one at `set`, if non-null,
/// as Linux does. If a signal interrupts the call, the mask stays replaced
/// until it is delivered and the frame restores the original (as for
/// [`sigsuspend`]); otherwise it is restored as the call returns.
///
/// # Safety
/// `set` MUST be null or point to a guest `sigset_t`.
pub(crate) unsafe fn with_call_mask(set: u64, call: impl FnOnce() -> i64) -> i64 {
    if set == 0 {
        return call();
    }
    let new: u64 = guest!(uaccess::read(set));
    thread::save_mask(thread::mask());
    thread::set_mask(new);
    let during = host::MaskGuard::set(&host::host_mask_for(new));
    let r = if thread::deliverable() != 0 { err(errno::EINTR) } else { call() };
    drop(during);
    if r != err(errno::EINTR)
        && let Some(mask) = thread::take_saved_mask()
    {
        thread::set_mask(mask);
    }
    r
}

/// `rt_sigsuspend(set, size)`: replace the mask and wait for a signal.
/// Returns `EINTR` once one is pending; delivering it then restores the mask
/// from before the call (see [`Kernel::deliver_step`]). Runs without the
/// kernel lock.
///
/// # Safety
/// `set` MUST point to a guest `sigset_t`.
pub(crate) unsafe fn sigsuspend(set: u64, size: u64) -> i64 {
    if size != signal::SIGSET_SIZE {
        return err(errno::EINVAL);
    }
    let new: u64 = guest!(uaccess::read(set));
    thread::save_mask(thread::mask());
    thread::set_mask(new);
    loop {
        drain_to_signalfd();
        // Block every relayed signal while checking, so one that arrives
        // between the check and the wait is not lost: sigsuspend unblocks
        // atomically.
        let _checking = host::MaskGuard::block(&host::host_sigset(u64::MAX));
        if thread::wait_ends() {
            return err(errno::EINTR);
        }
        let wait = host::host_mask_for(thread::mask());
        // SAFETY: [ffi] a valid signal set; returns after a host handler ran.
        unsafe { libc::sigsuspend(&wait) };
    }
}

/// `rt_sigtimedwait(set, info, timeout, size)`: take one pending signal in
/// `set` (normally blocked), waiting up to `timeout`. Returns the signal, or
/// `EAGAIN` on timeout. Runs without the kernel lock.
///
/// The caller first has the host catch the signals in `set`
/// ([`Kernel::catch_for_wait`]): they are unblocked on the host while this
/// waits, so one already pending in the host, or arriving, is recorded with
/// its sender, and taken here instead of running a handler.
///
/// # Safety
/// `set` MUST point to a guest `sigset_t`, `info` (if non-null) to a
/// `siginfo_t`, and `timeout` (if non-null) to a `timespec`.
pub unsafe fn sigtimedwait(set: u64, info: u64, timeout: u64, size: u64) -> i64 {
    use std::time::{Duration, Instant};
    let _call = crate::thread::InCall::begin();
    if size != signal::SIGSET_SIZE {
        return err(errno::EINVAL);
    }
    let want: u64 = guest!(uaccess::read(set));
    let deadline = if timeout == 0 {
        None
    } else {
        let ts: fwe_abi::Timespec = guest!(uaccess::read(timeout));
        Some(
            Instant::now()
                + Duration::new(ts.tv_sec.max(0) as u64, ts.tv_nsec.clamp(0, 999_999_999) as u32),
        )
    };
    loop {
        drain_to_signalfd();
        // Block everything while checking, so a signal arriving between the
        // check and the wait is not lost: pselect unblocks atomically.
        let checking = host::MaskGuard::block(&host::host_sigset(u64::MAX));
        let sig = thread::next_pending(want);
        if sig != 0 {
            drop(checking);
            let Some(i) = thread::take_pending(sig) else { continue };
            if info != 0 {
                let mut b = Buf::zeroed(SIGINFO_SIZE);
                put_siginfo(&mut b, sig, i, 0);
                guest!(uaccess::write_from(info, &b.0));
            }
            return sig as i64;
        }
        let remaining = match deadline {
            Some(d) => {
                let now = Instant::now();
                if now >= d {
                    return err(errno::EAGAIN);
                }
                Some(d - now)
            }
            None => None,
        };
        let ts = remaining.map(|r| libc::timespec {
            tv_sec: r.as_secs() as libc::time_t,
            tv_nsec: r.subsec_nanos() as libc::c_long,
        });
        let wait = host::host_mask_for(thread::mask() & !want);
        // SAFETY: [ffi] valid signal set and timeout; no descriptors are
        // watched.
        unsafe {
            libc::pselect(
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                ts.as_ref().map_or(std::ptr::null(), |t| t as *const _),
                &wait,
            );
        }
        drop(checking);
        if thread::deliverable() & !want & !without_effect() != 0 || crate::moving::requested() {
            // A signal the guest handles arrived instead.
            return err(errno::EINTR);
        }
    }
}

/// A stop met delivering signals ([`Kernel::deliver_step`]), served
/// without the kernel lock.
#[must_use = "a stop is served"]
pub(crate) enum Met {
    /// A tracer's stop, and what follows it.
    Trace { stop: crate::ptrace::Stop, then: Then },
    /// This thread's park in its process's job-control stop ([`park`]).
    Park(Park),
}

pub(crate) enum Then {
    /// A signal-delivery stop for this signal: the tracer chooses what is
    /// delivered.
    Deliver(u64),
    /// A group-stop or an interrupt: a signal the tracer resumed with is
    /// raised.
    Raise,
}

impl Then {
    /// After the stop, which the tracer ended with `r`: the signal to
    /// deliver next, before any other pending one.
    pub(crate) fn after(self, r: crate::ptrace::Resume) -> Option<(u64, SigInfo)> {
        match self {
            Then::Deliver(sig) => crate::ptrace::chosen(sig, r),
            Then::Raise => {
                crate::ptrace::raise_resumed(r);
                None
            }
        }
    }
}

/// The `siginfo` of synchronous fault signal `sig` at `addr`, of syndrome
/// `esr` where the fault has one.
pub(crate) fn fault_info(sig: u64, addr: u64, esr: Option<u64>) -> SigInfo {
    SigInfo { code: fault_code(sig, addr, esr), ..SigInfo::default() }
}

/// The signals the process's dispositions ignore and catch, bit `n - 1`
/// for signal `n`: kept beside the dispositions, so that the wake handler
/// reads them without the kernel's lock, to tell another process that
/// asks ([`crate::signote::request_signals`]).
static IGNORING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CATCHING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Signal `sig`'s disposition is now `handler`.
fn keep_disposition(sig: u64, handler: u64) {
    use std::sync::atomic::Ordering::Relaxed;
    let b = bit(sig);
    let (ignored, caught) = match handler {
        signal::SIG_DFL => (false, false),
        signal::SIG_IGN => (true, false),
        _ => (false, true),
    };
    for (set, on) in [(&IGNORING, ignored), (&CATCHING, caught)] {
        if on {
            set.fetch_or(b, Relaxed);
        } else {
            set.fetch_and(!b, Relaxed);
        }
    }
}

/// The signals the process's dispositions ignore, and those they catch
/// (`/proc/<pid>/status`'s `SigIgn` and `SigCgt`). Async-signal-safe.
pub fn dispositions() -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (IGNORING.load(Relaxed), CATCHING.load(Relaxed))
}

/// The signals whose default action does nothing as they are delivered:
/// those it ignores, and `SIGCONT`, which continues a stopped process as
/// it is sent.
const DEFAULT_IGNORED: u64 =
    bit(signal::SIGCHLD) | bit(signal::SIGURG) | bit(signal::SIGWINCH) | bit(signal::SIGCONT);

/// The signals whose delivery does nothing now: those the process ignores
/// (`SIG_IGN`), and those it leaves to a default action that does nothing
/// then (`SIGCHLD`, `SIGURG`, `SIGWINCH`, `SIGCONT`). Linux discards such
/// a signal as it is sent, so it never ends a wait; fwe keeps one pending
/// until it is delivered and dropped. None while this thread is traced: a
/// tracee stops for every signal. Async-signal-safe.
pub fn without_effect() -> u64 {
    if crate::ptrace::traced() {
        return 0;
    }
    let (ignoring, catching) = dispositions();
    ignoring | DEFAULT_IGNORED & !catching
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Brk, Tracer};

    /// A namespace's init still dies of its own faults, which carry the
    /// kernel's code, but not of a fault signal a process sent it.
    #[test]
    fn only_own_faults_are_forced_on_an_init() {
        let _held = crate::thread::signals_held();
        let fault = SigInfo { code: 1, ..SigInfo::default() };
        let sent = SigInfo { code: signal::SI_USER, ..SigInfo::default() };
        assert!(forced_fault(signal::SIGSEGV, &fault));
        assert!(forced_fault(signal::SIGSYS, &fault));
        assert!(!forced_fault(signal::SIGSEGV, &sent));
        assert!(!forced_fault(signal::SIGTERM, &fault));
        let queued = SigInfo { code: signal::SI_QUEUE, ..SigInfo::default() };
        assert!(!forced_fault(signal::SIGBUS, &queued));
    }

    /// A pending signal ends a wait only if its delivery does something: one
    /// left to a default action that ignores it, or ignored, does not, as
    /// Linux discards it as it is sent; one caught, or whose default ends
    /// the process, does. In a process of its own: the dispositions are
    /// the process's.
    #[test]
    fn only_a_signal_that_acts_ends_a_wait() {
        if !crate::alone::in_own_process(module_path!(), "only_a_signal_that_acts_ends_a_wait") {
            return;
        }
        let _held = thread::signals_held();
        thread::set_mask(0);
        thread::post_self(signal::SIGCHLD, SigInfo::default());
        keep_disposition(signal::SIGCHLD, signal::SIG_DFL);
        assert!(!thread::wait_ends(), "SIGCHLD left to its default");
        keep_disposition(signal::SIGCHLD, signal::SIG_IGN);
        assert!(!thread::wait_ends(), "SIGCHLD ignored");
        keep_disposition(signal::SIGCHLD, 0x1000);
        assert!(thread::wait_ends(), "SIGCHLD caught");
        keep_disposition(signal::SIGCHLD, signal::SIG_DFL);
        thread::post_self(signal::SIGTERM, SigInfo::default());
        assert!(thread::wait_ends(), "SIGTERM left to its default, which ends the process");
    }

    /// The computed frame offsets match the arm64 kernel layout.
    #[test]
    fn frame_offsets() {
        let _held = crate::thread::signals_held();
        // `offsetof(struct rt_sigframe, uc.uc_mcontext)` and friends on arm64
        // Linux; glibc's `getcontext` stores `x18`/`x19` at
        // `uc_mcontext + 8 + 18 * 8` = 328 from `ucontext`, which is 456 here.
        assert_eq!(UC_MCONTEXT_OFF, 304);
        assert_eq!(MC_REGS_OFF, 312);
        assert_eq!(MC_REGS_OFF + 18 * 8 - UC_OFF, 328);
        assert_eq!(MC_SP_OFF, 560);
        assert_eq!(MC_PC_OFF, 568);
        assert_eq!(MC_PSTATE_OFF, 576);
        assert_eq!(MC_RESERVED_OFF, 592);
        assert_eq!(FRAME_SIZE, 4688);
    }

    struct NoPlatform;
    impl Platform for NoPlatform {
        fn prepare_exec(
            &mut self,
            _a: u64,
            _l: u64,
            _k: Option<&[(u64, u64)]>,
            _c: Option<&[u8]>,
        ) -> Result<(), crate::PrepareFailed> {
            Ok(())
        }
        fn exit(&mut self, code: i32) -> ! {
            panic!("exit({code})")
        }
        fn exit_thread(&mut self, code: i32) -> ! {
            panic!("exit_thread({code})")
        }
        fn kill_self(&mut self, sig: libc::c_int) -> ! {
            panic!("killed by {sig}")
        }
    }

    const HANDLER: u64 = 0x4444_0000;
    const TRAMP: u64 = 0x5555_0000;

    fn kernel() -> Kernel<NoPlatform> {
        // Pending signals are per thread; unregistered, they land in the
        // process-wide set the concurrently running tests share.
        thread::register_current();
        let mut k = Kernel::new(
            NoPlatform,
            16384,
            Brk { start: 0, current: 0, limit: 0 },
            None,
            Tracer::default(),
        );
        k.set_sigreturn_trampoline(TRAMP);
        k
    }

    #[test]
    fn delivers_handler_and_restores_on_sigreturn() {
        let _held = crate::thread::signals_held();
        let mut k = kernel();
        let act = Sigaction { handler: HANDLER, flags: signal::SA_SIGINFO, restorer: 0, mask: 0 };
        k.sigactions[(signal::SIGUSR1 - 1) as usize] = act;

        // A guest stack to build the frame on.
        let stack = vec![0u8; 64 * 1024];
        let top = (stack.as_ptr() as u64 + stack.len() as u64) & !15;
        let mut regs = Regs { sp: top, pc: 0x1000, ..Regs::default() };
        regs.x[5] = 0xdead_beef;
        regs.x[30] = 0xcafe; // caller's lr, saved and restored

        k.raise_pending(signal::SIGUSR1);
        k.deliver_pending(&mut regs);

        // Entered the handler with the Linux calling convention.
        assert_eq!(regs.pc, HANDLER);
        assert_eq!(regs.x[0], signal::SIGUSR1);
        let frame = regs.sp;
        assert_eq!(frame % 16, 0);
        assert!(frame < top && top - frame >= FRAME_SIZE);
        assert_eq!(regs.x[1], frame); // siginfo
        assert_eq!(regs.x[2], frame + UC_OFF); // ucontext
        assert_eq!(regs.x[30], TRAMP); // return to the sigreturn trampoline
        // The handler runs with the signal masked.
        assert_eq!(thread::mask(), 1 << (signal::SIGUSR1 - 1));
        // Pending bit cleared.
        assert_eq!(thread::pending(), 0);

        // Return from the handler.
        regs.x[8] = fwe_abi::nr::RT_SIGRETURN;
        k.enter_syscall(&mut regs);
        assert_eq!(regs.pc, 0x1000);
        assert_eq!(regs.sp, top);
        assert_eq!(regs.x[5], 0xdead_beef);
        assert_eq!(regs.x[30], 0xcafe);
        assert_eq!(thread::mask(), 0);
    }

    /// A second signal delivered while a handler runs on the alternate stack
    /// builds its frame below the running handler's sp, not over it.
    #[test]
    fn nested_delivery_stays_below_live_altstack_frame() {
        let _held = crate::thread::signals_held();
        let mut k = kernel();
        let act = Sigaction { handler: HANDLER, flags: signal::SA_ONSTACK, restorer: 0, mask: 0 };
        k.sigactions[(signal::SIGUSR1 - 1) as usize] = act;
        k.sigactions[(signal::SIGUSR2 - 1) as usize] = act;
        let alt = vec![0u8; 64 * 1024];
        let alt_base = alt.as_ptr() as u64;
        thread::set_altstack(Stack {
            ss_sp: alt_base,
            ss_flags: 0,
            _pad: 0,
            ss_size: alt.len() as u64,
        });

        let mut regs = Regs { sp: 0x9000, pc: 0x1000, ..Regs::default() };
        k.raise_pending(signal::SIGUSR1);
        k.deliver_pending(&mut regs);
        let first = regs.sp;
        assert!(first >= alt_base && first < alt_base + alt.len() as u64);

        // Pretend the handler used some stack, then a second signal arrives.
        regs.sp = first - 256;
        k.raise_pending(signal::SIGUSR2);
        k.deliver_pending(&mut regs);
        let second = regs.sp;
        assert!(second + FRAME_SIZE <= first - 256, "second frame {second:#x} overlaps {first:#x}");
        thread::set_altstack(Stack { ss_flags: signal::SS_DISABLE, ..Stack::default() });
        thread::set_mask(0);
    }

    #[test]
    fn ignored_signal_is_dropped() {
        let _held = crate::thread::signals_held();
        let mut k = kernel();
        k.sigactions[(signal::SIGUSR1 - 1) as usize].handler = signal::SIG_IGN;
        let mut regs = Regs { sp: 0x9000, pc: 0x1000, ..Regs::default() };
        k.raise_pending(signal::SIGUSR1);
        k.deliver_pending(&mut regs);
        assert_eq!(regs.pc, 0x1000); // unchanged
        assert_eq!(thread::pending(), 0);
    }

    #[test]
    fn blocked_signal_stays_pending() {
        let _held = crate::thread::signals_held();
        let mut k = kernel();
        k.sigactions[(signal::SIGUSR1 - 1) as usize].handler = HANDLER;
        thread::set_mask(1 << (signal::SIGUSR1 - 1));
        let mut regs = Regs { sp: 0x9000, pc: 0x1000, ..Regs::default() };
        k.raise_pending(signal::SIGUSR1);
        k.deliver_pending(&mut regs);
        assert_eq!(regs.pc, 0x1000); // not delivered
        assert_eq!(thread::pending(), 1 << (signal::SIGUSR1 - 1)); // still pending
        thread::take_pending(signal::SIGUSR1);
        thread::set_mask(0);
    }

    /// A signal the process sends itself while the thread blocks it is
    /// pending when `kill` returns, as on Linux.
    #[test]
    fn a_blocked_signal_sent_to_oneself_is_pending_at_once() {
        let _held = crate::thread::signals_held();
        let mut k = kernel();
        let urg = 1u64 << (signal::SIGURG - 1);
        thread::set_mask(urg);
        assert_eq!(k.sys_kill(thread::tgid() as i64, signal::SIGURG), 0);
        assert_eq!(thread::pending() & urg, urg);
        thread::take_pending(signal::SIGURG);
        thread::set_mask(0);
    }

    fn stack() -> (Vec<u8>, u64) {
        let stack = vec![0u8; 64 * 1024];
        let top = (stack.as_ptr() as u64 + stack.len() as u64) & !15;
        (stack, top)
    }

    /// The FP/SIMD registers are saved in an `fpsimd_context` record and
    /// restored on `rt_sigreturn`, whatever the handler did to them.
    #[test]
    fn fp_state_survives_a_handler() {
        let _held = crate::thread::signals_held();
        let mut k = kernel();
        k.sigactions[(signal::SIGUSR2 - 1) as usize].handler = HANDLER;
        let (_stack, top) = stack();
        let mut regs = Regs { sp: top, pc: 0x1000, ..Regs::default() };
        for (i, v) in regs.fp.v.iter_mut().enumerate() {
            *v = (i as u128 + 1) * 0x0101_0101_0101_0101_0101_0101_0101_0101;
        }
        regs.fp.fpsr = 0x10;
        regs.fp.fpcr = 0x0040_0000;
        let saved = regs.fp;
        k.raise_pending(signal::SIGUSR2);
        k.deliver_pending(&mut regs);
        let fp = regs.sp + MC_RESERVED_OFF;
        let peek32 = |a: u64| uaccess::read::<u32>(a).unwrap();
        let peek = |a: u64| uaccess::read::<u64>(a).unwrap();
        assert_eq!(peek32(fp), signal::FPSIMD_MAGIC);
        assert_eq!(peek32(fp + 4), signal::FPSIMD_CONTEXT_SIZE);
        assert_eq!(peek(fp + FPSIMD_VREGS_OFF + 16 * 3), saved.v[3] as u64);
        // The record after it is the terminator: no fault, no syndrome.
        assert_eq!(peek(fp + signal::FPSIMD_CONTEXT_SIZE as u64), 0);
        // The handler clobbers the FP state.
        regs.fp = crate::FpRegs::default();
        regs.x[8] = fwe_abi::nr::RT_SIGRETURN;
        k.enter_syscall(&mut regs);
        assert_eq!(regs.fp, saved);
        assert_eq!(regs.pc, 0x1000);
    }

    /// A fault's handler finds its syndrome after the FP/SIMD record, as
    /// Linux gives it, then the terminator.
    #[test]
    fn a_fault_frame_holds_its_syndrome() {
        let _held = crate::thread::signals_held();
        let mut k = kernel();
        k.sigactions[(signal::SIGSEGV - 1) as usize].handler = HANDLER;
        let (_stack, top) = stack();
        let mut regs = Regs { sp: top, pc: 0x1000, ..Regs::default() };
        // A data abort from EL0, a write (WnR), a permission fault.
        let esr = 0x9200_004f;
        assert!(k.deliver_fault(&mut regs, signal::SIGSEGV, 0x5000, Some(esr)));
        let at = regs.sp + MC_RESERVED_OFF + signal::FPSIMD_CONTEXT_SIZE as u64;
        assert_eq!(uaccess::read::<u32>(at).unwrap(), signal::ESR_MAGIC);
        assert_eq!(uaccess::read::<u32>(at + 4).unwrap(), signal::ESR_CONTEXT_SIZE);
        assert_eq!(uaccess::read::<u64>(at + 8).unwrap(), esr);
        assert_eq!(uaccess::read::<u64>(at + 16).unwrap(), 0);
    }

    /// A handler entered from `rt_sigsuspend` runs with the call's mask and
    /// returns to the mask from before the call.
    #[test]
    fn sigsuspend_mask_is_restored_by_sigreturn() {
        let _held = crate::thread::signals_held();
        let mut k = kernel();
        k.sigactions[(signal::SIGUSR1 - 1) as usize].handler = HANDLER;
        let (_stack, top) = stack();
        let before = 1 << (signal::SIGUSR1 - 1);
        thread::save_mask(before);
        thread::set_mask(1 << (signal::SIGHUP - 1));
        k.raise_pending(signal::SIGUSR1);
        let mut regs = Regs { sp: top, pc: 0x1000, ..Regs::default() };
        k.finish_syscall(&mut regs, fwe_abi::nr::RT_SIGSUSPEND, &[0; 6], err(errno::EINTR));
        assert_eq!(regs.pc, HANDLER);
        assert_eq!(thread::mask(), (1 << (signal::SIGHUP - 1)) | before);
        regs.x[8] = fwe_abi::nr::RT_SIGRETURN;
        k.enter_syscall(&mut regs);
        assert_eq!(thread::mask(), before);
        // sigsuspend is not restarted: it returned EINTR past the trap.
        assert_eq!(regs.pc, 0x1004);
        assert_eq!(regs.x[0] as i64, err(errno::EINTR));
        thread::set_mask(0);
    }

    /// An interrupted `read` reruns after an `SA_RESTART` handler, and also
    /// when no handler is waiting (the interruption was not the guest's).
    #[test]
    fn interrupted_calls_restart_as_on_linux() {
        let _held = crate::thread::signals_held();
        let mut k = kernel();
        let (_stack, top) = stack();
        let args = [7, 0, 0, 0, 0, 0];
        let mut regs = Regs { sp: top, pc: 0x1000, ..Regs::default() };
        regs.x[0] = 7;
        k.finish_syscall(&mut regs, fwe_abi::nr::READ, &args, err(errno::EINTR));
        assert_eq!((regs.pc, regs.x[0]), (0x1000, 7), "nothing to deliver: rerun");

        let act = Sigaction { handler: HANDLER, flags: signal::SA_RESTART, restorer: 0, mask: 0 };
        k.sigactions[(signal::SIGUSR1 - 1) as usize] = act;
        k.raise_pending(signal::SIGUSR1);
        k.finish_syscall(&mut regs, fwe_abi::nr::READ, &args, err(errno::EINTR));
        assert_eq!(regs.pc, HANDLER);
        regs.x[8] = fwe_abi::nr::RT_SIGRETURN;
        k.enter_syscall(&mut regs);
        assert_eq!((regs.pc, regs.x[0]), (0x1000, 7), "SA_RESTART: rerun after the handler");

        k.sigactions[(signal::SIGUSR1 - 1) as usize].flags = 0;
        k.raise_pending(signal::SIGUSR1);
        k.finish_syscall(&mut regs, fwe_abi::nr::READ, &args, err(errno::EINTR));
        regs.x[8] = fwe_abi::nr::RT_SIGRETURN;
        k.enter_syscall(&mut regs);
        assert_eq!(regs.pc, 0x1004);
        assert_eq!(regs.x[0] as i64, err(errno::EINTR), "no SA_RESTART: EINTR");
    }
}
