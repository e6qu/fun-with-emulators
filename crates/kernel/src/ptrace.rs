//! `ptrace`: a process traced by its parent (`PTRACE_TRACEME`) or by a
//! process that attached to it, which stops for its tracer and lets it
//! read and change its memory and registers.
//!
//! macOS gives no process another's memory or threads, so a tracee does
//! its tracer's work itself. Each traced thread has a mailbox, and each
//! tracer an inbox: pages of fwe's process store
//! ([`crate::procstore::page`]), kept while the tracer lives.
//! At a stop (a signal about to be delivered, a system call's entry or
//! exit, an `execve`) the tracee writes its registers, the stop's wait
//! status and the signal's `siginfo` there, tells its tracer (an entry in
//! the tracer's inbox, its generation moved, `SIGCHLD` and fwe's wake
//! signal, which ends a host wait the tracer is in), and waits for
//! requests: the tracer reads and writes the registers and `siginfo`
//! in the mailbox itself, and asks the tracee to read or write memory
//! (`PEEK`/`POKE`) and to go on (`CONT`, `SYSCALL`, `DETACH`, with the
//! signal to deliver, if any). The tracee is never stopped on the host,
//! so the tracer's `wait` learns of a stop from its inbox ([`take_stop`])
//! before it asks the host about its children.
//!
//! A tracee whose tracer has ended goes on as if detached: with the signal
//! its stop was for, unless the tracer's `wait` took that stop.
//!
//! A stop is served without the kernel lock ([`Stop`],
//! [`crate::klock::KernelLock::serve_stop`]): the process's other threads
//! go on, and stop for their tracer in their turn.

use crate::ids::HostPid;
use crate::shared::{busy_wait_word, guest_wait_word, wake_word};
use fwe_abi::errno;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::time::Duration;

pub const PTRACE_TRACEME: u64 = 0;
pub const PTRACE_PEEKTEXT: u64 = 1;
pub const PTRACE_PEEKDATA: u64 = 2;
pub const PTRACE_PEEKUSR: u64 = 3;
pub const PTRACE_POKETEXT: u64 = 4;
pub const PTRACE_POKEDATA: u64 = 5;
pub const PTRACE_POKEUSR: u64 = 6;
pub const PTRACE_CONT: u64 = 7;
pub const PTRACE_KILL: u64 = 8;
pub const PTRACE_SINGLESTEP: u64 = 9;
pub const PTRACE_ATTACH: u64 = 16;
pub const PTRACE_DETACH: u64 = 17;
pub const PTRACE_SYSCALL: u64 = 24;
pub const PTRACE_SETOPTIONS: u64 = 0x4200;
pub const PTRACE_GETEVENTMSG: u64 = 0x4201;
pub const PTRACE_GETSIGINFO: u64 = 0x4202;
pub const PTRACE_SETSIGINFO: u64 = 0x4203;
pub const PTRACE_GETREGSET: u64 = 0x4204;
pub const PTRACE_SETREGSET: u64 = 0x4205;
pub const PTRACE_SEIZE: u64 = 0x4206;
pub const PTRACE_INTERRUPT: u64 = 0x4207;
pub const PTRACE_LISTEN: u64 = 0x4208;
pub const PTRACE_GETSIGMASK: u64 = 0x420a;
pub const PTRACE_SETSIGMASK: u64 = 0x420b;
pub const PTRACE_GET_SYSCALL_INFO: u64 = 0x420e;

pub const PTRACE_O_TRACESYSGOOD: u64 = 1;
pub const PTRACE_O_TRACEFORK: u64 = 0x2;
pub const PTRACE_O_TRACEVFORK: u64 = 0x4;
pub const PTRACE_O_TRACECLONE: u64 = 0x8;
pub const PTRACE_O_TRACEEXEC: u64 = 0x10;
pub const PTRACE_O_TRACEVFORKDONE: u64 = 0x20;
pub const PTRACE_O_TRACEEXIT: u64 = 0x40;
pub const PTRACE_O_TRACESECCOMP: u64 = 0x80;
pub const PTRACE_O_EXITKILL: u64 = 0x10_0000;
/// The options fwe takes (not `PTRACE_O_SUSPEND_SECCOMP`, checkpointing's
/// switch that turns a tracee's seccomp off).
const KNOWN_OPTIONS: u64 = PTRACE_O_TRACESYSGOOD
    | PTRACE_O_TRACESECCOMP
    | PTRACE_O_TRACEFORK
    | PTRACE_O_TRACEVFORK
    | PTRACE_O_TRACECLONE
    | PTRACE_O_TRACEEXEC
    | PTRACE_O_TRACEVFORKDONE
    | PTRACE_O_TRACEEXIT
    | PTRACE_O_EXITKILL;
pub const PTRACE_EVENT_FORK: i32 = 1;
pub const PTRACE_EVENT_VFORK: i32 = 2;
pub const PTRACE_EVENT_CLONE: i32 = 3;
pub const PTRACE_EVENT_EXEC: i32 = 4;
pub const PTRACE_EVENT_VFORK_DONE: i32 = 5;
pub const PTRACE_EVENT_EXIT: i32 = 6;
pub const PTRACE_EVENT_SECCOMP: i32 = 7;
/// A seized tracee's stop that no signal or event made: an interrupt, a
/// group-stop, the end of one.
pub const PTRACE_EVENT_STOP: i32 = 128;

/// The `si_code` of the SIGSTOP fwe sends a seized tracee, through fwe's
/// own queue: no signal for the guest, but a nudge to look at its mailbox
/// (to begin being traced, or for an interrupt), which ends a wait it is
/// in as a signal would, and the call it was in starts again after.
pub const POKE_CODE: i32 = 0x4206;
/// `AUDIT_ARCH_AARCH64`, a system call's architecture.
const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;

const NT_PRSTATUS: u64 = 1;
const NT_PRFPREG: u64 = 2;
/// The system call's number (`x8` at a system call's stop), to read and
/// change (-1 skips the call).
const NT_ARM_SYSTEM_CALL: u64 = 0x404;
/// The thread pointer.
const NT_ARM_TLS: u64 = 0x401;
/// The hardware breakpoint and watchpoint registers: none here (their
/// `dbg_info` says 0 of each), so a debugger plants breakpoints in the
/// code and watches by stepping.
const NT_ARM_HW_BREAK: u64 = 0x402;
const NT_ARM_HW_WATCH: u64 = 0x403;
/// `struct user_pt_regs`: x0-x30, sp, pc, pstate.
const PRSTATUS_SIZE: usize = 34 * 8;
/// `struct user_fpsimd_state`: v0-v31, fpsr, fpcr, two reserved words.
const PRFPREG_SIZE: usize = 32 * 16 + 16;

/// The mailbox's words.
const W_STATE: usize = 0;
const W_REQ: usize = 1;
const W_DONE: usize = 2;
const W_TRACER: usize = 3;
const W_STATUS: usize = 4;
const W_OP: usize = 5;
const W_ADDR: usize = 6;
const W_DATA: usize = 7;
const W_RESULT: usize = 8;
const W_OPTIONS: usize = 9;
const W_EVENTMSG: usize = 10;
/// The host process the tracee (a process, or a thread of it) is.
const W_PROC: usize = 11;
/// The tracee's thread pointer (`TPIDR_EL0`, `NT_ARM_TLS`).
const W_TLS: usize = 12;
/// 1: attached by `PTRACE_SEIZE` (stops it did not ask for are event
/// stops, and `PTRACE_INTERRUPT` and `PTRACE_LISTEN` work).
const W_SEIZED: usize = 13;
/// 1: `PTRACE_INTERRUPT` asked for a stop not yet made.
const W_INTERRUPT: usize = 14;
/// The tracee's signal mask at its stop, and 1 in the next word if the
/// tracer set another (`PTRACE_SETSIGMASK`).
const W_SIGMASK: usize = 15;
const W_SIGMASK_SET: usize = 16;
/// The stop's system call, for `PTRACE_GET_SYSCALL_INFO`: 1 at its entry,
/// 2 at its exit, 0 for a stop of another kind.
const W_SYSCALL: usize = 17;
/// The tracer's start time: with [`W_TRACER`], the process that traces,
/// not another given its pid since.
const W_TRACER_START: usize = 18;
/// Where the `siginfo`, the general registers and the FP registers are
/// kept, in bytes.
const SIGINFO_AT: usize = 256;
const REGS_AT: usize = 512;
const FPREGS_AT: usize = 1024;
/// Memory the tracer reads or writes through the tracee (`OP_READ`,
/// `OP_WRITE`), a part at a time.
const MEMBUF_AT: usize = 2048;
const MEMBUF_LEN: usize = 2048;
const _: () = assert!(MEMBUF_AT + MEMBUF_LEN <= crate::procstore::PAGE_WORDS * 8);

/// [`W_STATE`]: running, stopped and not yet reported by `wait`, stopped
/// and reported.
const RUNNING: u64 = 0;
const STOPPED: u64 = 1;
const REPORTED: u64 = 2;
/// Ended, its wait status for a tracer that is not its parent (whose host
/// `wait` does not see it).
const EXITED: u64 = 3;
/// Stopped in a group-stop the tracer listens to (`PTRACE_LISTEN`): not
/// stopped as far as ptrace's requests go, until it reports again.
const LISTENING: u64 = 4;
/// Traced no more (detached, or ended with the host's `wait` to tell its
/// parent): nothing to report. Its tracer frees the mailbox as it next
/// looks ([`take_stop`]): a tracee never frees one its live tracer might
/// still be writing to, which would write into another's page made there
/// meanwhile.
const GONE: u64 = 5;

/// Whether mailbox `mb`'s tracee is traced no more.
fn ended(mb: &Page) -> bool {
    matches!(mb.word(W_STATE).load(Ordering::Acquire), EXITED | GONE)
}

/// Requests: memory, and going on (the signal in [`W_DATA`]).
const OP_PEEK: u64 = 1;
const OP_POKE: u64 = 2;
const OP_CONT: u64 = 3;
const OP_SYSCALL: u64 = 4;
const OP_DETACH: u64 = 5;
const OP_STEP: u64 = 6;
const OP_LISTEN: u64 = 7;
/// Read or write [`W_DATA`] bytes at [`W_ADDR`] through [`MEMBUF_AT`].
const OP_READ: u64 = 8;
const OP_WRITE: u64 = 9;

/// A mailbox or inbox page.
struct Page(&'static [AtomicU64]);

impl Page {
    fn word(&self, i: usize) -> &AtomicU64 {
        &self.0[i]
    }

    fn bytes(&self, at: usize, len: usize) -> Vec<u8> {
        (at..at + len)
            .step_by(8)
            .flat_map(|i| self.0[i / 8].load(Ordering::Acquire).to_le_bytes())
            .collect()
    }

    fn put(&self, at: usize, data: &[u8]) {
        for (i, chunk) in data.chunks(8).enumerate() {
            let mut w = [0u8; 8];
            w[..chunk.len()].copy_from_slice(chunk);
            self.0[at / 8 + i].store(u64::from_le_bytes(w), Ordering::Release);
        }
    }
}

/// Tracee thread `id`'s mailbox, and tracer `pid`'s inbox, by their tags
/// in the store.
fn mailbox_tag(id: i32) -> u64 {
    1 << 32 | u64::from(id as u32)
}

fn inbox_tag(pid: i32) -> u64 {
    2 << 32 | u64::from(pid as u32)
}

/// The page tagged `tag`, made if `make` names the tracer it is kept for.
fn open(tag: u64, make: Option<i32>) -> Option<Page> {
    crate::procstore::page(tag, make).map(|w| Page(&w[..]))
}

fn me() -> i32 {
    crate::host::pid().get()
}

/// Whether host process `pid` (a pid a mailbox keeps) is there.
fn alive(pid: i32) -> bool {
    HostPid::new(pid).is_some_and(|p| crate::host::probe(p).exists())
}

/// Whether the tracer mailbox `mb` names lives: the process that began to
/// trace, not ended (a zombie's tracees are detached, as Linux's tracer
/// lets them go as it exits) nor another given its pid since.
fn tracer_alive(mb: &Page) -> bool {
    let tracer = mb.word(W_TRACER).load(Ordering::Acquire) as i32;
    tracer > 0
        && crate::procreg::alive_kept((tracer, mb.word(W_TRACER_START).load(Ordering::Acquire)))
}

/// This thread's tracer lives ([`tracer_alive`]), as its mailbox names it.
fn my_tracer_alive() -> bool {
    open(mailbox_tag(self_id()), None).is_some_and(|mb| tracer_alive(&mb))
}

/// Host signal `sig` to tracer `tracer` (a pid its tracee keeps).
fn signal_tracer(tracer: i32, sig: libc::c_int) {
    if let Some(t) = HostPid::new(tracer) {
        crate::host::kill_process(t, sig);
    }
}

// --- the tracee ----------------------------------------------------------------

// A thread is traced, as on Linux: each traced thread has a mailbox of its
// own, named by its tid (the main thread's by the process's pid), and stops
// on its own while the others go on.
std::thread_local! {
    /// Whether this thread is traced, by whom (host pid), and whether it
    /// stops at system calls.
    static TRACED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TRACER: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
    static SYSCALLS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// How many of this process's threads are traced (the host catches every
/// signal while any is), and which besides the main thread.
static ANY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub(crate) static THREADS: std::sync::Mutex<Vec<i32>> = std::sync::Mutex::new(Vec::new());

/// Whether this thread is traced.
pub fn traced() -> bool {
    TRACED.with(std::cell::Cell::get)
}

/// Whether any thread of this process is traced.
pub fn any_traced() -> bool {
    ANY.load(Ordering::Acquire) > 0
}

fn tracer() -> i32 {
    TRACER.with(std::cell::Cell::get)
}

/// Whether this thread's tracer (if it has one) has `CAP_SYS_PTRACE` in
/// its user namespace, Linux's `ptracer_capable`: an exec it watches can
/// then grant what the program grants. The tracer's capabilities are the
/// ones its process record holds now.
pub fn tracer_capable() -> bool {
    let Some(t) = HostPid::new(tracer()).filter(|_| traced()) else {
        return true;
    };
    let sec = crate::procreg::security(t).unwrap_or_default();
    let euid = crate::procreg::ids(t)[1];
    let effective = sec.caps[0] & 1 << crate::caps::CAP_SYS_PTRACE != 0;
    crate::userns::capable_of(
        &crate::procreg::user_ns(t),
        &crate::userns::own_dir(),
        euid,
        effective,
    )
}

/// The host's signal dispositions are to be set again: a thread began or
/// ended being traced ([`crate::Kernel::resync_if_asked`]).
static RESYNC: AtomicBool = AtomicBool::new(false);

/// This thread is traced, or not.
fn set_traced(on: bool) {
    if TRACED.with(|t| t.replace(on)) != on {
        RESYNC.store(true, Ordering::Release);
        if on {
            ANY.fetch_add(1, Ordering::AcqRel);
        } else {
            ANY.fetch_sub(1, Ordering::AcqRel);
        }
        let id = self_id();
        if id != me() {
            let mut t = THREADS.lock().unwrap_or_else(|e| e.into_inner());
            t.retain(|&x| x != id);
            if on {
                t.push(id);
            }
        }
    }
}

/// Whether this thread stops at each system call's entry and exit.
pub fn stops_at_syscalls() -> bool {
    // Nothing traced in the process: no look at this thread's state.
    any_traced() && traced() && SYSCALLS.with(std::cell::Cell::get)
}

/// What names this thread's mailbox: the process's host pid for its main
/// thread, its tid for another.
fn self_id() -> i32 {
    let tid = crate::thread::tid();
    if tid == 0 || tid == crate::thread::tgid() { me() } else { crate::thread::id().get() }
}

/// The words a new tracing starts with at 0.
const FRESH: [usize; 10] = [
    W_STATE,
    W_REQ,
    W_DONE,
    W_OPTIONS,
    W_EVENTMSG,
    W_SEIZED,
    W_INTERRUPT,
    W_SIGMASK,
    W_SIGMASK_SET,
    W_SYSCALL,
];

/// This thread is traced by host process `tracer` from now on.
fn begin(tracer: i32) -> Result<(), i32> {
    link(self_id(), me(), tracer)?;
    start_traced(tracer);
    Ok(())
}

/// This thread traced by `tracer` from now on, its mailbox as it is.
fn start_traced(tracer: i32) {
    TRACER.with(|t| t.set(tracer));
    SYSCALLS.with(|t| t.set(false));
    set_traced(true);
}

/// Tracee `id` (a thread's tid, or a process's pid) of host process `proc`
/// traced by `tracer` from now on: its mailbox made afresh, naming them,
/// and it in the tracer's inbox, where the tracer's `wait` looks for it
/// (`EAGAIN` if the inbox has no room).
fn link(id: i32, proc: i32, tracer: i32) -> Result<Page, i32> {
    let start = if tracer == me() {
        crate::procreg::own_start()
    } else {
        HostPid::new(tracer).and_then(crate::procreg::host_info).map(|i| i.0)
    };
    // Its words set as the page is made, under the pages' lock: a tracer
    // freeing the mailbox a past tracee of this pid left it
    // ([`take_stop`]) sees it either as that left it or as this one's.
    let mb = crate::procstore::page_made(mailbox_tag(id), tracer, |w| {
        for i in FRESH {
            w[i].store(0, Ordering::Release);
        }
        w[W_TRACER_START].store(start.unwrap_or(0), Ordering::Release);
        w[W_TRACER].store(tracer as u64, Ordering::Release);
        w[W_PROC].store(proc as u64, Ordering::Release);
    })
    .map(|w| Page(&w[..]))
    .ok_or(errno::ENOMEM)?;
    let inbox = open(inbox_tag(tracer), Some(tracer)).ok_or(errno::ENOMEM)?;
    let slots = &inbox.0[1..];
    if !slots.iter().any(|s| s.load(Ordering::Acquire) == id as u64)
        && !slots
            .iter()
            .any(|s| s.compare_exchange(0, id as u64, Ordering::AcqRel, Ordering::Acquire).is_ok())
    {
        return Err(errno::EAGAIN);
    }
    Ok(mb)
}

/// The process Yama lets trace this one besides its ancestors
/// (`PR_SET_PTRACER`): a host pid, -1 for any, 0 for none. A fork child
/// starts with none.
static PTRACER: AtomicI32 = AtomicI32::new(0);

/// `PR_SET_PTRACER`.
pub fn set_ptracer(pid: i32) {
    PTRACER.store(pid, Ordering::Relaxed);
}

/// What `PR_SET_PTRACER` set.
pub fn ptracer() -> i32 {
    PTRACER.load(Ordering::Relaxed)
}

/// The host pid of the process tracing tracee `id` (a process's pid or a
/// thread's tid), 0 for none: `TracerPid` in `/proc/<pid>/status`.
pub fn tracer_of(id: i32) -> i32 {
    open(mailbox_tag(id), None)
        .filter(tracer_alive)
        .map_or(0, |mb| mb.word(W_TRACER).load(Ordering::Acquire) as i32)
}

/// Whether tracee `id` (as [`tracer_of`] names one) is in a ptrace stop,
/// where it serves its tracer's requests alone.
pub fn in_stop(id: i32) -> bool {
    open(mailbox_tag(id), None)
        .filter(tracer_alive)
        .is_some_and(|mb| !matches!(mb.word(W_STATE).load(Ordering::Acquire), RUNNING | LISTENING))
}

/// `PTRACE_TRACEME`: traced by the parent, host process `parent`.
pub fn traceme(parent: i32) -> Result<(), i32> {
    if traced() {
        return Err(errno::EPERM);
    }
    begin(parent)
}

/// This thread's tracing ends (detached, or the tracer gone): its mailbox
/// is freed, by its tracer if that lives ([`GONE`]).
fn end() {
    set_traced(false);
    SYSCALLS.with(|t| t.set(false));
    let tag = mailbox_tag(self_id());
    match open(tag, None) {
        Some(mb) if tracer_alive(&mb) => {
            mb.word(W_STATE).store(GONE, Ordering::Release);
            // A tracer waits for it in its detach ([`detached`]), or on a
            // request it answers no more ([`ask`]).
            wake_word(mb.word(W_STATE));
            wake_word(mb.word(W_DONE));
        }
        // Freed, unless made again meanwhile for another tracing.
        Some(mb) => {
            let (tracer, start) = (
                mb.word(W_TRACER).load(Ordering::Acquire),
                mb.word(W_TRACER_START).load(Ordering::Acquire),
            );
            crate::procstore::free_page_if(tag, |_, _, w| {
                w[W_TRACER].load(Ordering::Acquire) == tracer
                    && w[W_TRACER_START].load(Ordering::Acquire) == start
            });
        }
        None => {}
    }
}

/// In a fork child: not traced (its parent's tracer does not trace it),
/// and no tracer named by `PR_SET_PTRACER`.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn forked_child() {
    let (follow, opts, seized) = FOLLOW.with(|f| f.replace((0, 0, false)));
    PTRACER.store(0, Ordering::Relaxed);
    TRACED.with(|t| t.set(false));
    SYSCALLS.with(|t| t.set(false));
    ANY.store(0, Ordering::Release);
    THREADS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).clear();
    // Its parent's tracer follows it (`PTRACE_O_TRACEFORK`, `CLONE_PTRACE`):
    // traced from the start, and stopped first, as Linux starts it. A
    // native fork's parent linked it already ([`link_child`]), a VM
    // backend's child links itself before its parent's clone returns.
    if follow > 0 {
        follow_parent(follow, opts, seized);
    }
}

/// [`forked_child`], of a parent whose tracer `follow` follows its
/// children, with its options `opts`, attached by `PTRACE_SEIZE` if
/// `seized`.
#[inline(never)]
fn follow_parent(follow: i32, opts: u64, seized: bool) {
    let linked = open(mailbox_tag(self_id()), None).is_some_and(|mb| {
        mb.word(W_TRACER).load(Ordering::Acquire) == follow as u64
            && mb.word(W_PROC).load(Ordering::Acquire) == me() as u64
    });
    if linked {
        start_traced(follow);
    } else if begin(follow).is_err() {
        return;
    }
    let (sig, info) = first_stop(self_id(), opts, seized);
    crate::thread::post_process(sig, info);
}

/// In the parent, as the host fork made `child`, before it goes on: the
/// tracer that follows it ([`fork_event`]) traces it from now on, as
/// Linux's `ptrace_init_task` links it inside the call, so the tracer's
/// `wait` for it finds it the moment the clone has returned.
#[inline(never)]
pub fn link_child(child: HostPid) {
    let (tracer, opts, seized) = FOLLOW.with(std::cell::Cell::get);
    if tracer <= 0 {
        return;
    }
    if let Ok(mb) = link(child.get(), child.get(), tracer) {
        follow_words(&mb, opts, seized);
    }
}

/// A followed tracee's mailbox `mb`: its creator's options `opts`, and
/// whether seized (then interrupted, to stop with `PTRACE_EVENT_STOP`).
fn follow_words(mb: &Page, opts: u64, seized: bool) {
    mb.word(W_OPTIONS).store(opts, Ordering::Release);
    mb.word(W_SEIZED).store(u64::from(seized), Ordering::Release);
    mb.word(W_INTERRUPT).store(u64::from(seized), Ordering::Release);
}

/// A tracee followed from its start (`id`, with its creator's options
/// `opts`, seized if its creator was): its mailbox set so, and the signal
/// it first stops for: SIGSTOP, or for a seized one fwe's nudge, which
/// stops it with `PTRACE_EVENT_STOP`, as Linux starts each.
fn first_stop(id: i32, opts: u64, seized: bool) -> (u64, crate::thread::SigInfo) {
    use crate::thread::SigInfo;
    if let Some(mb) = open(mailbox_tag(id), None) {
        follow_words(&mb, opts, seized);
    }
    let code = if seized { POKE_CODE } else { fwe_abi::signal::SI_USER };
    (fwe_abi::signal::SIGSTOP, SigInfo { code, ..Default::default() })
}

/// Whether this thread was attached by `PTRACE_SEIZE`.
pub fn seized() -> bool {
    traced()
        && open(mailbox_tag(self_id()), None)
            .is_some_and(|mb| mb.word(W_SEIZED).load(Ordering::Acquire) == 1)
}

std::thread_local! {
    /// The tracer a fork child is to be traced by (0: none), its options
    /// and whether seized, set by the thread of its parent's that forks it
    /// just before it does ([`fork_event`]): that thread's own, as another
    /// thread's fork meanwhile is not followed (the child's one thread is
    /// that thread, and has it).
    static FOLLOW: std::cell::Cell<(i32, u64, bool)> = const { std::cell::Cell::new((0, 0, false)) };
}

/// The event a clone with `flags` raises in a traced thread, if its tracer
/// asked for it and the clone is not `CLONE_UNTRACED`. The new process or
/// thread is then traced too, as it is with `CLONE_PTRACE` (event or not),
/// as Linux's `ptrace_init_task` traces it: a thread once the backend
/// names it ([`new_thread`]).
pub fn fork_event(flags: u64) -> Option<i32> {
    use fwe_abi::clone as cl;
    if !traced() {
        return None;
    }
    let (event, option) = if flags & cl::CLONE_THREAD != 0 {
        (PTRACE_EVENT_CLONE, PTRACE_O_TRACECLONE)
    } else if flags & cl::CLONE_VFORK != 0 {
        (PTRACE_EVENT_VFORK, PTRACE_O_TRACEVFORK)
    } else if flags & cl::CSIGNAL == fwe_abi::signal::SIGCHLD {
        (PTRACE_EVENT_FORK, PTRACE_O_TRACEFORK)
    } else {
        (PTRACE_EVENT_CLONE, PTRACE_O_TRACECLONE)
    };
    let opts = options();
    let reported = flags & cl::CLONE_UNTRACED == 0 && opts & option != 0;
    if !reported && flags & cl::CLONE_PTRACE == 0 {
        return None;
    }
    if flags & cl::CLONE_THREAD != 0 {
        NEW_THREAD.with(|n| n.set(Some((tracer(), opts, seized()))));
    } else {
        FOLLOW.with(|f| f.set((tracer(), opts, seized())));
    }
    reported.then_some(event)
}

std::thread_local! {
    /// The tracer and options a thread this one is making is to be traced
    /// with, and whether seized ([`fork_event`]).
    static NEW_THREAD: std::cell::Cell<Option<(i32, u64, bool)>> = const { std::cell::Cell::new(None) };
}

/// New threads to be traced as they start, by tid: their tracer, options
/// and whether seized.
pub(crate) static PENDING: std::sync::Mutex<Vec<(i32, i32, u64, bool)>> =
    std::sync::Mutex::new(Vec::new());

/// A backend made thread `tid` for this thread's clone: traced as it
/// starts, if its tracer follows it.
pub fn new_thread(tid: i32) {
    if let Some((tracer, opts, seized)) = NEW_THREAD.with(std::cell::Cell::take) {
        PENDING.lock().unwrap_or_else(|e| e.into_inner()).push((tid, tracer, opts, seized));
    }
}

/// Thread `tid` starts: traced from the start if its tracer follows it,
/// with its creator's options, and stopped first ([`first_stop`]).
pub fn thread_started(tid: i32) {
    let found = {
        let mut p = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        let i = p.iter().position(|e| e.0 == tid);
        i.map(|i| p.swap_remove(i))
    };
    let Some((_, tracer, opts, seized)) = found else { return };
    if begin(tracer).is_ok() {
        let (sig, info) = first_stop(self_id(), opts, seized);
        crate::thread::post_thread(tid, sig, info);
    }
}

/// This thread ends (the process going on): a tracer is told, as of any
/// tracee that is not its child.
pub fn thread_exiting() {
    if traced() && self_id() != me() {
        report_end(self_id(), tracer(), 0);
        set_traced(false);
    }
}

/// Tell `tracer` that tracee `id` ended with wait status `status`, through
/// its mailbox, which the tracer then removes ([`take_stop`]).
fn report_end(id: i32, tracer: i32, status: i32) {
    let Some(mb) = open(mailbox_tag(id), None) else { return };
    mb.word(W_STATUS).store(status as u32 as u64, Ordering::Release);
    mb.word(W_STATE).store(EXITED, Ordering::Release);
    // A request the tracer is waiting on is answered no more ([`ask`]).
    wake_word(mb.word(W_DONE));
    if let Some(inbox) = open(inbox_tag(tracer), None) {
        inbox.word(0).fetch_add(1, Ordering::AcqRel);
        wake_word(inbox.word(0));
    }
    signal_tracer(tracer, libc::SIGCHLD);
    signal_tracer(tracer, crate::host::WAKE_SIGNAL);
}

/// Into a fork snapshot (the VM backend's child, a fresh process): the
/// tracer that follows the child, and its options.
pub fn save_fork(e: &mut crate::snapshot::Enc) {
    let (tracer, opts, seized) = FOLLOW.with(std::cell::Cell::get);
    e.i32(tracer);
    e.u64(opts);
    e.bool(seized);
}

/// From a fork snapshot, in the child: followed as [`forked_child`] is.
pub fn load_fork(d: &mut crate::snapshot::Dec) {
    let followed = (d.i32(), d.u64(), d.bool());
    FOLLOW.with(|f| f.set(followed));
    forked_child();
}

/// The fork is done (in the parent): no child is to follow any more.
pub fn fork_done() {
    FOLLOW.with(|f| f.set((0, 0, false)));
    NEW_THREAD.with(std::cell::Cell::take);
}

std::thread_local! {
    /// A fork's event waiting for the call's result to be in the
    /// registers: the event, the clone's flags and the child's pid.
    static NOTED: std::cell::Cell<Option<(i32, u64, u64)>> = const { std::cell::Cell::new(None) };
}

/// Note fork event `event` of a clone with `flags` that made `child`, for
/// [`take_noted_fork`] once the call's result is in the registers.
pub fn note_fork(event: i32, flags: u64, child: u64) {
    NOTED.with(|n| n.set(Some((event, flags, child))));
}

/// The fork event [`note_fork`] noted, if any.
pub fn take_noted_fork() -> Option<(i32, u64, u64)> {
    NOTED.with(std::cell::Cell::take)
}

/// As this process ends: its mailbox goes.
pub fn exiting(status: i32) {
    // Its other traced threads end with it: their tracers are told.
    let others = std::mem::take(&mut *THREADS.lock().unwrap_or_else(|e| e.into_inner()));
    if !others.is_empty() {
        others_end(others, status);
    }
    if traced() {
        traced_ends(status);
    }
    // A tracer that ends takes the tracees that asked it to with it
    // (`PTRACE_O_EXITKILL`): those still there.
    if let Some(inbox) = open(inbox_tag(me()), None) {
        tracer_ends(inbox);
    }
}

/// [`exiting`]: its traced threads `others` end with it, with status
/// `status`.
#[inline(never)]
fn others_end(others: Vec<i32>, status: i32) {
    for id in others {
        if id == self_id() {
            continue;
        }
        if let Some(mb) = open(mailbox_tag(id), None) {
            let t = mb.word(W_TRACER).load(Ordering::Acquire) as i32;
            report_end(id, t, status);
        }
    }
}

/// [`exiting`], of a traced process, with status `status`.
#[inline(never)]
fn traced_ends(status: i32) {
    let tracer = tracer();
    let parent = crate::host::sys::getppid();
    // A tracer that is not the parent learns of the end from the
    // mailbox (the parent from the host's `wait`).
    if (tracer != parent || self_id() != me()) && my_tracer_alive() {
        report_end(self_id(), tracer, status);
        set_traced(false);
    } else {
        end();
    }
}

/// [`exiting`], of a tracer with tracees in `inbox`.
#[inline(never)]
fn tracer_ends(inbox: Page) {
    for slot in &inbox.0[1..] {
        let pid = slot.load(Ordering::Acquire) as i32;
        if pid <= 0 {
            continue;
        }
        if let Some(mb) = open(mailbox_tag(pid), None)
            && mb.word(W_TRACER).load(Ordering::Acquire) == me() as u64
            && mb.word(W_OPTIONS).load(Ordering::Acquire) & PTRACE_O_EXITKILL != 0
            && !ended(&mb)
            && let Some(pid) = HostPid::new(pid)
            && crate::host::is_fwe(pid)
        {
            crate::host::kill_process(pid, libc::SIGKILL);
        }
    }
    crate::procstore::free_page_if(inbox_tag(me()), |owner, _, _| owner == me());
}

/// What a re-executed fwe needs to know: the tracer (0: none), and whether
/// it stops at system calls.
pub fn exec_state() -> (i32, bool) {
    if traced() { (tracer(), stops_at_syscalls()) } else { (0, false) }
}

/// In a re-executed fwe: traced by `tracer` again, as before `execve`,
/// with its mailbox as it was (its options, whether it was seized), and
/// stopping at system calls if it did (`syscalls`).
pub fn restore(tracer: i32, syscalls: bool) {
    if tracer <= 0 {
        return;
    }
    match open(mailbox_tag(self_id()), None) {
        // The mailbox as it was names the tracer that began.
        Some(mb) if tracer_alive(&mb) => {
            TRACER.with(|t| t.set(tracer));
            set_traced(true);
        }
        Some(_) => return,
        None if alive(tracer) => {
            let _ = begin(tracer);
        }
        None => return,
    }
    SYSCALLS.with(|t| t.set(syscalls));
}

/// How a stop ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resume {
    /// Go on, delivering this signal (0: none).
    Cont(u64),
    /// Go on, stopping at the next system call's entry or exit.
    Syscall(u64),
    /// Run one instruction, then stop ([`arm_step`]).
    Step(u64),
}

impl Resume {
    pub fn signal(self) -> u64 {
        match self {
            Resume::Cont(s) | Resume::Syscall(s) | Resume::Step(s) => s,
        }
    }
}

/// The options the tracer set.
pub fn options() -> u64 {
    open(mailbox_tag(self_id()), None).map_or(0, |mb| mb.word(W_OPTIONS).load(Ordering::Acquire))
}

/// Stop for the tracer with wait status `status` and `siginfo` (128
/// bytes), the registers `regs` its to read and change, until it says to
/// go on: how. `syscall` is 1 at a system call's entry, 2 at its exit (for
/// `PTRACE_GET_SYSCALL_INFO`). Not traced, or the tracer gone: `Cont(0)`,
/// or the signal the stop was for.
pub fn stop(
    regs: &mut crate::Regs,
    tls: &mut u64,
    status: i32,
    siginfo: &[u8; 128],
    event: u64,
    syscall: u64,
) -> Resume {
    let sig = ((status >> 8) & 0x7f) as u64;
    let passing = if status >> 16 == 0 && sig != libc::SIGTRAP as u64 { sig } else { 0 };
    let Some(mb) = open(mailbox_tag(self_id()), None) else {
        // Its tracer gone, which kept the mailbox.
        if traced() {
            end();
        }
        return Resume::Cont(passing);
    };
    let tracer = tracer();
    if !tracer_alive(&mb) {
        end();
        return Resume::Cont(passing);
    }
    let (mut status, mut siginfo, mut event, mut syscall) = (status, *siginfo, event, syscall);
    loop {
        report(&mb, tracer, regs, *tls, status, &siginfo, event, syscall);
        let r = match serve(&mb, tracer, regs, tls, passing) {
            Served::Resume(r) => r,
            // Listened to, then continued or interrupted: it reports so.
            Served::Listened => {
                (status, siginfo, event, syscall) = trap_stop();
                continue;
            }
        };
        // An interrupt asked for while it was stopped: it stops again at
        // once.
        if mb.word(W_INTERRUPT).swap(0, Ordering::AcqRel) == 1 && traced() {
            (status, siginfo, event, syscall) = trap_stop();
            continue;
        }
        break r;
    }
}

/// The stop an interrupt makes, or the end of a group-stop a seized
/// tracee was listened to in: `PTRACE_EVENT_STOP` with SIGTRAP.
fn trap_stop() -> (i32, [u8; 128], u64, u64) {
    let trap = fwe_abi::signal::SIGTRAP;
    let info =
        crate::thread::SigInfo { code: trap as i32 | PTRACE_EVENT_STOP << 8, ..Default::default() };
    (stop_status(trap, PTRACE_EVENT_STOP), crate::signal::siginfo_bytes(trap, info), 0, 0)
}

/// Publish a stop in mailbox `mb` and tell `tracer`.
#[allow(clippy::too_many_arguments)]
fn report(
    mb: &Page,
    tracer: i32,
    regs: &crate::Regs,
    tls: u64,
    status: i32,
    siginfo: &[u8; 128],
    event: u64,
    syscall: u64,
) {
    put_regs(mb, regs);
    mb.word(W_TLS).store(tls, Ordering::Release);
    mb.put(SIGINFO_AT, siginfo);
    mb.word(W_EVENTMSG).store(event, Ordering::Release);
    mb.word(W_SYSCALL).store(syscall, Ordering::Release);
    mb.word(W_SIGMASK).store(crate::thread::mask(), Ordering::Release);
    mb.word(W_SIGMASK_SET).store(0, Ordering::Release);
    mb.word(W_STATUS).store(status as u32 as u64, Ordering::Release);
    mb.word(W_STATE).store(STOPPED, Ordering::Release);
    wake_word(mb.word(W_STATE));
    // Its tracer is told: its inbox's generation, and `SIGCHLD`.
    if let Some(inbox) = open(inbox_tag(tracer), None) {
        inbox.word(0).fetch_add(1, Ordering::AcqRel);
        wake_word(inbox.word(0));
    }
    signal_tracer(tracer, libc::SIGCHLD);
    // fwe's wake signal too, which ends a host wait the tracer is in.
    signal_tracer(tracer, crate::host::WAKE_SIGNAL);
}

/// How serving a stop ended.
enum Served {
    Resume(Resume),
    /// Listened to (`PTRACE_LISTEN`), then continued (`SIGCONT`) or
    /// interrupted.
    Listened,
}

/// Whether a guest's `SIGKILL` waits for this process: its host form
/// pending ([`crate::host::kill_relay_waits`]), or (where a handler took
/// it, in the VM backend) the guest signal. A stop ends for it, as Linux
/// kills a stopped tracee.
fn killed() -> bool {
    crate::thread::pending() & 1 << (fwe_abi::signal::SIGKILL - 1) != 0
        || crate::host::kill_relay_waits()
}

/// Carry out the tracer's requests at a stop, until it says to go on.
fn serve(mb: &Page, tracer: i32, regs: &mut crate::Regs, tls: &mut u64, passing: u64) -> Served {
    let mut waited = false;
    loop {
        let req = mb.word(W_REQ).load(Ordering::Acquire);
        if req == mb.word(W_DONE).load(Ordering::Acquire) {
            // The tracer gone: the signal the stop was for is delivered,
            // unless its `wait` took the stop, which takes the signal with
            // it (Linux's `wait_task_stopped` clears the code the tracee
            // resumes with).
            if !tracer_alive(mb) {
                let reported = mb.word(W_STATE).load(Ordering::Acquire) == REPORTED;
                end();
                break Served::Resume(Resume::Cont(if reported { 0 } else { passing }));
            }
            // Its mailbox freed (its tracer gone) and made another's.
            if !ours(mb) {
                end();
                break Served::Resume(Resume::Cont(passing));
            }
            if killed() {
                mb.word(W_STATE).store(RUNNING, Ordering::Release);
                break Served::Resume(Resume::Cont(0));
            }
            // A stop its tracer has not taken after a whole wait: the
            // tracer is woken again. Its wake might have come as it was
            // about to sleep in the host's wait, before it knew it traced
            // this process (whose `PTRACE_TRACEME` it had not seen): that
            // wait slept on, the signal spent.
            if waited && mb.word(W_STATE).load(Ordering::Acquire) == STOPPED {
                signal_tracer(tracer, crate::host::WAKE_SIGNAL);
            }
            guest_wait_word(mb.word(W_REQ), req, Duration::from_millis(100));
            waited = true;
            continue;
        }
        // A request in a mailbox made another's is not its own.
        if !ours(mb) {
            end();
            break Served::Resume(Resume::Cont(passing));
        }
        let (op, addr, data) = (
            mb.word(W_OP).load(Ordering::Acquire),
            mb.word(W_ADDR).load(Ordering::Acquire),
            mb.word(W_DATA).load(Ordering::Acquire),
        );
        let mut resume = None;
        let result: i64 = match op {
            OP_PEEK => match peek(addr) {
                Ok(v) => {
                    mb.word(W_DATA).store(v, Ordering::Release);
                    0
                }
                Err(e) => -(e as i64),
            },
            OP_POKE => match poke(addr, data) {
                Ok(()) => 0,
                Err(e) => -(e as i64),
            },
            OP_READ => {
                let mut b = vec![0u8; (data as usize).min(MEMBUF_LEN)];
                let n = read_some(addr, &mut b);
                mb.put(MEMBUF_AT, &b[..n]);
                if n == 0 && !b.is_empty() { -(errno::EIO as i64) } else { n as i64 }
            }
            OP_WRITE => {
                let n = (data as usize).min(MEMBUF_LEN);
                let b = mb.bytes(MEMBUF_AT, n.div_ceil(8) * 8);
                match crate::procmem::write_forced(addr, &b[..n]) {
                    Ok(()) => n as i64,
                    Err(e) => -(e as i64),
                }
            }
            OP_CONT | OP_DETACH => {
                resume = Some(Resume::Cont(data));
                0
            }
            OP_SYSCALL => {
                resume = Some(Resume::Syscall(data));
                0
            }
            OP_STEP => {
                resume = Some(Resume::Step(data));
                0
            }
            OP_LISTEN => {
                mb.word(W_STATE).store(LISTENING, Ordering::Release);
                mb.word(W_RESULT).store(0, Ordering::Release);
                mb.word(W_DONE).store(req, Ordering::Release);
                wake_word(mb.word(W_DONE));
                if listen(mb) {
                    if killed() {
                        mb.word(W_STATE).store(RUNNING, Ordering::Release);
                        return Served::Resume(Resume::Cont(0));
                    }
                    return Served::Listened;
                }
                end();
                return Served::Resume(Resume::Cont(0));
            }
            _ => -(errno::EIO as i64),
        };
        mb.word(W_RESULT).store(result as u64, Ordering::Release);
        if let Some(r) = resume {
            get_regs(mb, regs);
            *tls = mb.word(W_TLS).load(Ordering::Acquire);
            // A signal mask the tracer set (`PTRACE_SETSIGMASK`).
            if mb.word(W_SIGMASK_SET).swap(0, Ordering::AcqRel) == 1 {
                crate::thread::set_mask(mb.word(W_SIGMASK).load(Ordering::Acquire));
            }
            SYSCALLS.with(|t| t.set(matches!(r, Resume::Syscall(_))));
            mb.word(W_STATE).store(RUNNING, Ordering::Release);
            mb.word(W_DONE).store(req, Ordering::Release);
            wake_word(mb.word(W_DONE));
            if op == OP_DETACH {
                end();
            }
            // One instruction to run: the step's breakpoints (none where
            // the instruction cannot be read, which then faults and stops).
            if matches!(r, Resume::Step(_)) {
                arm_step(regs);
            }
            break Served::Resume(r);
        }
        mb.word(W_DONE).store(req, Ordering::Release);
        wake_word(mb.word(W_DONE));
    }
}

/// Whether `mb` is this thread's mailbox still, the page its tag names.
fn ours(mb: &Page) -> bool {
    open(mailbox_tag(self_id()), None).is_some_and(|m| std::ptr::eq(m.0.as_ptr(), mb.0.as_ptr()))
}

/// Stay stopped, listened to (`PTRACE_LISTEN`), until `SIGCONT` (or
/// `SIGKILL`) comes or the tracer interrupts: true then, false if the
/// tracer is gone. A `SIGCONT` is looked for among the host's pending
/// signals ([`crate::host::pending_here`]), and delivered once the stop is
/// over.
fn listen(mb: &Page) -> bool {
    let cont = 1u64 << (fwe_abi::signal::SIGCONT - 1);
    let me = crate::host::pid_now();
    let continues = crate::signote::continued(me);
    loop {
        if mb.word(W_INTERRUPT).swap(0, Ordering::AcqRel) == 1
            || crate::thread::pending() & cont != 0
            || crate::signote::continued(me) != continues
            || crate::host::pending_here(libc::SIGCONT)
            || killed()
        {
            return true;
        }
        if !tracer_alive(mb) {
            return false;
        }
        guest_wait_word(mb.word(W_INTERRUPT), 0, Duration::from_millis(20));
    }
}

/// Read as much of `buf.len()` bytes at `addr` as is readable from the
/// start: how many.
fn read_some(addr: u64, buf: &mut [u8]) -> usize {
    if crate::procmem::read_forced(addr, buf).is_ok() {
        return buf.len();
    }
    // Up to the first page that cannot be read.
    let mut done = 0;
    while done < buf.len() {
        let at = addr + done as u64;
        let n = (4096 - (at % 4096) as usize).min(buf.len() - done);
        if crate::procmem::read_forced(at, &mut buf[done..done + n]).is_err() {
            break;
        }
        done += n;
    }
    done
}

fn put_regs(mb: &Page, regs: &crate::Regs) {
    let mut b = Vec::with_capacity(PRSTATUS_SIZE);
    for v in regs.x.iter().chain([regs.sp, regs.pc, regs.pstate].iter()) {
        b.extend_from_slice(&v.to_le_bytes());
    }
    mb.put(REGS_AT, &b);
    let mut f = Vec::with_capacity(PRFPREG_SIZE);
    for v in &regs.fp.v {
        f.extend_from_slice(&v.to_le_bytes());
    }
    f.extend_from_slice(&regs.fp.fpsr.to_le_bytes());
    f.extend_from_slice(&regs.fp.fpcr.to_le_bytes());
    f.extend_from_slice(&[0u8; 8]);
    mb.put(FPREGS_AT, &f);
}

fn get_regs(mb: &Page, regs: &mut crate::Regs) {
    let b = mb.bytes(REGS_AT, PRSTATUS_SIZE);
    let w = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    for (i, x) in regs.x.iter_mut().enumerate() {
        *x = w(i);
    }
    regs.sp = w(31);
    regs.pc = w(32);
    regs.pstate = w(33);
    let f = mb.bytes(FPREGS_AT, PRFPREG_SIZE);
    for (i, v) in regs.fp.v.iter_mut().enumerate() {
        *v = u128::from_le_bytes(f[i * 16..i * 16 + 16].try_into().unwrap());
    }
    regs.fp.fpsr = u32::from_le_bytes(f[512..516].try_into().unwrap());
    regs.fp.fpcr = u32::from_le_bytes(f[516..520].try_into().unwrap());
}

// --- single-stepping ------------------------------------------------------------
//
// One instruction is run by planting a breakpoint of fwe's (`brk #0x4c59`)
// where it can go next and going on: a branch's target and the next
// instruction for a conditional one, the register's address for one
// through a register, the next instruction for any other. Taking that
// breakpoint puts the instructions back and stops (`TRAP_TRACE`).

/// `brk #0x4c59`.
const STEP_BRK: u32 = 0xd420_0000 | (0x4c59 << 5);
std::thread_local! {
    /// Where breakpoints of this thread's step are, and the instructions
    /// they replaced.
    static STEPS: std::cell::RefCell<Vec<(u64, [u8; 4])>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// This host thread starts another guest thread ([`crate::thread_reused`]).
pub(crate) fn thread_reused() {
    TRACED.with(|t| t.set(false));
    TRACER.with(|t| t.set(0));
    SYSCALLS.with(|t| t.set(false));
    NEW_THREAD.with(|t| t.set(None));
    NOTED.with(|t| t.set(None));
    STEPS.with(|s| s.borrow_mut().clear());
}

/// Where the instruction `insn` at `pc` can go next, with registers `x`.
pub fn next_pcs(insn: u32, pc: u64, x: &[u64; 31]) -> Vec<u64> {
    let sext = |v: u32, bits: u32| ((v as i64) << (64 - bits)) >> (64 - bits);
    let rel = |imm: u32, bits: u32| pc.wrapping_add((sext(imm, bits) * 4) as u64);
    let next = pc.wrapping_add(4);
    let reg = |n: u32| if n == 31 { 0 } else { x[n as usize] };
    // An address with its pointer authentication code taken off.
    let strip = |a: u64| a & 0x0000_ffff_ffff_ffff;
    if insn & 0x7c00_0000 == 0x1400_0000 {
        // B, BL
        vec![rel(insn & 0x03ff_ffff, 26)]
    } else if insn & 0xff00_0010 == 0x5400_0000 || insn & 0x7e00_0000 == 0x3400_0000 {
        // B.cond; CBZ, CBNZ
        vec![next, rel((insn >> 5) & 0x7ffff, 19)]
    } else if insn & 0x7e00_0000 == 0x3600_0000 {
        // TBZ, TBNZ
        vec![next, rel((insn >> 5) & 0x3fff, 14)]
    } else if insn & 0xfe00_0000 == 0xd600_0000 {
        // BR, BLR, RET and their authenticated forms.
        let opc = (insn >> 21) & 0xf;
        let rn = (insn >> 5) & 0x1f;
        match opc {
            // RETAA, RETAB: through x30, which they name by none.
            2 if rn == 31 => vec![strip(x[30])],
            0..=2 | 8 | 9 => vec![strip(reg(rn))],
            _ => vec![next],
        }
    } else {
        vec![next]
    }
}

/// Plant the breakpoints of one step from `regs`: whether it could.
fn arm_step(regs: &crate::Regs) -> bool {
    // A step left unfinished (another stop came first) is put back.
    for (at, orig) in STEPS.with(|s| std::mem::take(&mut *s.borrow_mut())) {
        let _ = crate::procmem::write_forced(at, &orig);
    }
    let mut b = [0u8; 4];
    if crate::procmem::read_forced(regs.pc, &mut b).is_err() {
        return false;
    }
    let insn = u32::from_le_bytes(b);
    let mut steps = Vec::new();
    for at in next_pcs(insn, regs.pc, &regs.x) {
        if steps.iter().any(|&(a, _)| a == at) {
            continue;
        }
        let mut orig = [0u8; 4];
        if crate::procmem::read_forced(at, &mut orig).is_err()
            || crate::procmem::write_forced(at, &STEP_BRK.to_le_bytes()).is_err()
        {
            continue;
        }
        steps.push((at, orig));
    }
    let planted = !steps.is_empty();
    STEPS.with(|s| *s.borrow_mut() = steps);
    planted
}

/// Whether a breakpoint at `pc` is a step's: if so, every one of the step
/// is taken out.
pub fn step_hit(pc: u64) -> bool {
    let steps = STEPS.with(|s| {
        let mut s = s.borrow_mut();
        if s.iter().any(|&(a, _)| a == pc) { std::mem::take(&mut *s) } else { Vec::new() }
    });
    for &(at, orig) in &steps {
        let _ = crate::procmem::write_forced(at, &orig);
    }
    !steps.is_empty()
}

/// A word of this process's memory, as the tracer reads it (`EIO` where
/// none is mapped or readable, as Linux's).
fn peek(addr: u64) -> Result<u64, i32> {
    let mut b = [0u8; 8];
    crate::procmem::read_forced(addr, &mut b)?;
    Ok(u64::from_le_bytes(b))
}

/// Write a word of this process's memory, as the tracer does (read-only
/// private memory too, as Linux's forced write).
fn poke(addr: u64, value: u64) -> Result<(), i32> {
    crate::procmem::write_forced(addr, &value.to_le_bytes())
}

/// A wait status of a stop for signal `sig` (`event`: a ptrace event's
/// number, in the high half).
pub fn stop_status(sig: u64, event: i32) -> i32 {
    0x7f | ((sig as i32) << 8) | (event << 16)
}

// --- the tracer ----------------------------------------------------------------

/// The host process a tracee's mailbox says it is in.
fn proc_of(mb: &Page) -> i32 {
    mb.word(W_PROC).load(Ordering::Acquire) as i32
}

/// Tracee `pid`'s mailbox (a process's pid, or a thread's tid), if this
/// process traces it.
fn tracee(pid: i32) -> Result<Page, i32> {
    let mb = open(mailbox_tag(pid), None).ok_or(errno::ESRCH)?;
    if mb.word(W_TRACER).load(Ordering::Acquire) != me() as u64
        || ended(&mb)
        || !alive(proc_of(&mb))
    {
        return Err(errno::ESRCH);
    }
    Ok(mb)
}

/// The tracee a tracer names by `pid` (a thread's or a process's id as
/// its pid namespace numbers it), as its mailbox is named: a thread's
/// [`crate::ids::Tid`], a process's host pid.
pub fn target_of(pid: i32) -> Option<i32> {
    if let Some(t) = crate::pidns::thread_of(pid) {
        return Some(t.get());
    }
    // Outside a namespace of fwe's a thread's id is its `Tid`.
    if !crate::pidns::nested() && pid > 0 && open(mailbox_tag(pid), None).is_some() {
        return Some(pid);
    }
    crate::pidns::to_host(pid).map(HostPid::get)
}

/// The host process tracee `id` is in.
pub fn process_of(id: i32) -> Option<HostPid> {
    HostPid::new(open(mailbox_tag(id), None).map_or(id, |mb| proc_of(&mb)))
}

/// The tracee host process `pid`'s mailbox, if this process traces it and
/// it is stopped (`ESRCH` otherwise, as Linux's).
fn stopped(pid: i32) -> Result<Page, i32> {
    let mb = tracee(pid)?;
    if matches!(mb.word(W_STATE).load(Ordering::Acquire), RUNNING | LISTENING) {
        return Err(errno::ESRCH);
    }
    Ok(mb)
}

/// Whether this process traces `pid` (a tracee's id) and it is stopped.
pub fn traces_stopped(pid: i32) -> bool {
    stopped(pid).is_ok()
}

/// Copy between stopped tracee `pid`'s memory at `addr` and `buf` (into
/// it if `write`), a part at a time through its mailbox: the bytes moved
/// up to the first that cannot be (`EIO` if none).
pub fn tracee_memory(pid: i32, addr: u64, buf: &mut [u8], write: bool) -> Result<usize, i32> {
    let mb = stopped(pid)?;
    let mut done = 0;
    while done < buf.len() {
        let n = (buf.len() - done).min(MEMBUF_LEN);
        let at = addr.wrapping_add(done as u64);
        let r = if write {
            mb.put(MEMBUF_AT, &buf[done..done + n]);
            ask(&mb, pid, OP_WRITE, at, n as u64)
        } else {
            ask(&mb, pid, OP_READ, at, n as u64).inspect(|&got| {
                let got = got as usize;
                let b = mb.bytes(MEMBUF_AT, got.div_ceil(8) * 8);
                buf[done..done + got].copy_from_slice(&b[..got]);
            })
        };
        match r {
            Ok(got) if got as usize == n => done += n,
            Ok(got) => return Ok(done + got as usize),
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(done)
}

/// `PTRACE_SEIZE` of tracee `id` (of host process `proc`) with `options`:
/// traced without stopping it; its nudge sent by the caller.
fn seize(id: i32, proc: i32, options: u64) -> Result<(), i32> {
    attach_id(id, proc)?;
    let mb = open(mailbox_tag(id), None).ok_or(errno::ESRCH)?;
    mb.word(W_OPTIONS).store(options, Ordering::Release);
    mb.word(W_SEIZED).store(1, Ordering::Release);
    Ok(())
}

/// Whether tracee `pid` (traced by this process) was seized.
fn is_seized(mb: &Page) -> bool {
    mb.word(W_SEIZED).load(Ordering::Acquire) == 1
}

/// `PTRACE_INTERRUPT` of seized tracee `pid`: it stops as soon as it can
/// (once resumed, if stopped now; at once, if listened to). Whether it is
/// to be nudged (it runs).
pub fn interrupt(pid: i32) -> Result<bool, i32> {
    let mb = tracee(pid)?;
    if !is_seized(&mb) {
        return Err(errno::EIO);
    }
    mb.word(W_INTERRUPT).store(1, Ordering::Release);
    wake_word(mb.word(W_INTERRUPT));
    Ok(mb.word(W_STATE).load(Ordering::Acquire) == RUNNING)
}

/// `PTRACE_LISTEN` of seized tracee `pid`, in a group-stop: it stays
/// stopped, reporting again when continued or interrupted.
pub fn listen_to(pid: i32) -> Result<(), i32> {
    let mb = stopped(pid)?;
    let status = mb.word(W_STATUS).load(Ordering::Acquire) as i32;
    let sig = ((status >> 8) & 0xff) as u64;
    if !is_seized(&mb) || status >> 16 != PTRACE_EVENT_STOP || sig == fwe_abi::signal::SIGTRAP {
        return Err(errno::EIO);
    }
    ask(&mb, pid, OP_LISTEN, 0, 0).map(|_| ())
}

/// Stopped tracee `pid`'s signal mask.
pub fn sigmask(pid: i32) -> Result<u64, i32> {
    Ok(stopped(pid)?.word(W_SIGMASK).load(Ordering::Acquire))
}

/// Set stopped tracee `pid`'s signal mask (never SIGKILL or SIGSTOP), as
/// it goes on.
pub fn set_sigmask(pid: i32, mask: u64) -> Result<(), i32> {
    use fwe_abi::signal::{SIGKILL, SIGSTOP};
    let mb = stopped(pid)?;
    let mask = mask & !(1 << (SIGKILL - 1) | 1 << (SIGSTOP - 1));
    mb.word(W_SIGMASK).store(mask, Ordering::Release);
    mb.word(W_SIGMASK_SET).store(1, Ordering::Release);
    Ok(())
}

/// Stopped tracee `pid`'s `struct ptrace_syscall_info`: the call it is
/// stopped at the entry (its number and arguments) or exit (its result)
/// of, or the stop's place only.
pub fn syscall_info(pid: i32) -> Result<Vec<u8>, i32> {
    let mb = stopped(pid)?;
    let r = mb.bytes(REGS_AT, PRSTATUS_SIZE);
    let reg = |i: usize| u64::from_le_bytes(r[i * 8..i * 8 + 8].try_into().unwrap());
    let op = mb.word(W_SYSCALL).load(Ordering::Acquire);
    let mut b = vec![op as u8, 0, 0, 0];
    b.extend_from_slice(&AUDIT_ARCH_AARCH64.to_le_bytes());
    b.extend_from_slice(&reg(32).to_le_bytes());
    b.extend_from_slice(&reg(31).to_le_bytes());
    match op {
        1 => {
            b.extend_from_slice(&reg(8).to_le_bytes());
            for i in 0..6 {
                b.extend_from_slice(&reg(i).to_le_bytes());
            }
        }
        2 => {
            let rval = reg(0) as i64;
            b.extend_from_slice(&rval.to_le_bytes());
            b.push(u8::from((-4095..0).contains(&rval)));
        }
        _ => {}
    }
    Ok(b)
}

/// Ask stopped tracee `mb` (host process `pid`) to do `op`: its result;
/// `ESRCH` once it ends or its tracing does, which wakes the wait, as
/// Linux answers a request of a tracee no longer stopped for its tracer
/// (verify/tla/TraceAsk.tla).
fn ask(mb: &Page, pid: i32, op: u64, addr: u64, data: u64) -> Result<i64, i32> {
    mb.word(W_OP).store(op, Ordering::Release);
    mb.word(W_ADDR).store(addr, Ordering::Release);
    mb.word(W_DATA).store(data, Ordering::Release);
    let req = mb.word(W_REQ).fetch_add(1, Ordering::AcqRel) + 1;
    wake_word(mb.word(W_REQ));
    loop {
        // The state read first: an answer made before the tracee ended is
        // seen after it.
        let state = mb.word(W_STATE).load(Ordering::Acquire);
        let done = mb.word(W_DONE).load(Ordering::Acquire);
        if done == req {
            break;
        }
        if matches!(state, EXITED | GONE) || !alive(proc_of(mb)) {
            return Err(errno::ESRCH);
        }
        let _ = pid;
        // The tracer's request is fwe's work, as Linux does it in the
        // tracer's call.
        let busy = crate::procstore::Busy::new();
        busy_wait_word(&busy, mb.word(W_DONE), done, Duration::from_millis(100));
    }
    let r = mb.word(W_RESULT).load(Ordering::Acquire) as i64;
    if r < 0 { Err(-r as i32) } else { Ok(r) }
}

/// Whether this process traces any process.
pub fn tracing() -> bool {
    open(inbox_tag(me()), None).is_some()
}

/// The inbox's generation, which every tracee's stop moves.
pub fn inbox_generation() -> u64 {
    open(inbox_tag(me()), None).map_or(0, |i| i.word(0).load(Ordering::Acquire))
}

/// Sleep until a tracee stops (the inbox's generation moves from `seen`)
/// or `slice` passes.
pub fn wait_for_stop(seen: u64, slice: Duration) {
    if let Some(inbox) = open(inbox_tag(me()), None) {
        guest_wait_word(inbox.word(0), seen, slice);
    } else {
        crate::procstore::guest_sleep(slice);
    }
}

/// A tracee as a tracer's `wait` finds it: its mailbox's id (a thread's
/// [`crate::ids::Tid`], a process's host pid) and the host process it is
/// in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tracee {
    pub id: i32,
    pub process: HostPid,
}

impl Tracee {
    /// Whether it is a thread other than its process's main one.
    pub fn thread(self) -> bool {
        self.id != self.process.get()
    }

    /// It as the caller's pid namespace numbers it (0: outside it).
    pub fn number(self) -> i32 {
        match crate::ids::Tid::new(self.id).filter(|_| self.thread()) {
            Some(t) => crate::pidns::thread_number(t),
            None => crate::pidns::guest_ret(i64::from(self.id)) as i32,
        }
    }
}

/// A stop not yet reported of a tracee `wanted` accepts: the tracee and
/// the stop's wait status, reported now unless `peek`.
pub fn take_stop(wanted: impl Fn(Tracee) -> bool, peek: bool) -> Option<(Tracee, i32)> {
    let inbox = open(inbox_tag(me()), None)?;
    for slot in &inbox.0[1..] {
        let pid = slot.load(Ordering::Acquire) as i32;
        if pid <= 0 {
            continue;
        }
        let Some(mb) = open(mailbox_tag(pid), None) else {
            // Its tracing ended: the slot is free.
            let _ = slot.compare_exchange(pid as u64, 0, Ordering::AcqRel, Ordering::Acquire);
            continue;
        };
        let tracee = HostPid::new(proc_of(&mb)).map(|process| Tracee { id: pid, process });
        let Some(tracee) = tracee
            .filter(|&t| mb.word(W_TRACER).load(Ordering::Acquire) == me() as u64 && wanted(t))
        else {
            continue;
        };
        let state = mb.word(W_STATE).load(Ordering::Acquire);
        if state == GONE {
            if !peek {
                free_ended(pid, state);
                let _ = slot.compare_exchange(pid as u64, 0, Ordering::AcqRel, Ordering::Acquire);
            }
            continue;
        }
        if state == EXITED {
            let status = mb.word(W_STATUS).load(Ordering::Acquire) as i32;
            if !peek {
                free_ended(pid, state);
                let _ = slot.compare_exchange(pid as u64, 0, Ordering::AcqRel, Ordering::Acquire);
            }
            return Some((tracee, status));
        }
        if state == STOPPED {
            if !peek {
                mb.word(W_STATE).store(REPORTED, Ordering::Release);
                // A process's group stop is reported with it, as Linux's
                // one stop code is taken once: not again to its parent.
                if tracee.id == tracee.process.get() {
                    let _ = crate::signote::take_job_change(tracee.process, true, false, false);
                }
            }
            return Some((tracee, mb.word(W_STATUS).load(Ordering::Acquire) as i32));
        }
    }
    None
}

/// Free the mailbox of tracee `id` this tracer found ended (`state`),
/// unless another tracing made it again since (a tracee given its pid
/// since, which links the page anew under the pages' lock).
fn free_ended(id: i32, state: u64) {
    let me = me() as u64;
    crate::procstore::free_page_if(mailbox_tag(id), |_, _, w| {
        w[W_TRACER].load(Ordering::Acquire) == me && w[W_STATE].load(Ordering::Acquire) == state
    });
}

/// The `PTRACE_*` requests on tracee host process `pid`, `addr` and `data`
/// as the guest gave them. Requests that copy to or from the guest are
/// the caller's ([`crate::Kernel::sys_ptrace`]); this is what touches the
/// tracee.
pub fn peek_word(pid: i32, addr: u64) -> Result<u64, i32> {
    let mb = stopped(pid)?;
    ask(&mb, pid, OP_PEEK, addr, 0)?;
    Ok(mb.word(W_DATA).load(Ordering::Acquire))
}

pub fn poke_word(pid: i32, addr: u64, value: u64) -> Result<(), i32> {
    let mb = stopped(pid)?;
    ask(&mb, pid, OP_POKE, addr, value).map(|_| ())
}

/// Let stopped tracee `pid` go on as `op` says, delivering `sig`.
pub fn resume(pid: i32, op: u64, sig: u64) -> Result<(), i32> {
    let mb = stopped(pid)?;
    let op = match op {
        PTRACE_CONT => OP_CONT,
        PTRACE_SYSCALL => OP_SYSCALL,
        PTRACE_SINGLESTEP => OP_STEP,
        _ => OP_DETACH,
    };
    ask(&mb, pid, op, 0, sig)?;
    if op == OP_DETACH {
        detached(pid);
    }
    Ok(())
}

/// Wait until tracee `pid`, which took this process's detach, is traced
/// no more: Linux unlinks a tracee from its tracer in `PTRACE_DETACH`, so
/// an attach right after it finds the tracee untraced (gVisor's Sentry
/// detaches and attaches again). The tracee marks its mailbox so
/// ([`end`]) once it has answered, before it goes on; a mailbox freed
/// meanwhile (by another of this process's threads' `wait`) is ended too.
fn detached(pid: i32) {
    let busy = crate::procstore::Busy::new();
    while let Some(mb) = open(mailbox_tag(pid), None) {
        let state = mb.word(W_STATE).load(Ordering::Acquire);
        if matches!(state, EXITED | GONE) || !alive(proc_of(&mb)) {
            return;
        }
        busy_wait_word(&busy, mb.word(W_STATE), state, Duration::from_millis(100));
    }
}

/// The register set `kind` of stopped tracee `pid`.
pub fn get_regset(pid: i32, kind: u64) -> Result<Vec<u8>, i32> {
    let mb = stopped(pid)?;
    match kind {
        NT_PRSTATUS => Ok(mb.bytes(REGS_AT, PRSTATUS_SIZE)),
        NT_PRFPREG => Ok(mb.bytes(FPREGS_AT, PRFPREG_SIZE)),
        NT_ARM_SYSTEM_CALL => Ok(mb.bytes(REGS_AT + 8 * 8, 8)[..4].to_vec()),
        NT_ARM_TLS => Ok(mb.word(W_TLS).load(Ordering::Acquire).to_le_bytes().to_vec()),
        NT_ARM_HW_BREAK | NT_ARM_HW_WATCH => Ok(vec![0; 8]),
        _ => Err(errno::EINVAL),
    }
}

/// Set (the first `data.len()` bytes of) register set `kind` of stopped
/// tracee `pid`.
pub fn set_regset(pid: i32, kind: u64, data: &[u8]) -> Result<(), i32> {
    let mb = stopped(pid)?;
    let (at, size) = match kind {
        NT_PRSTATUS => (REGS_AT, PRSTATUS_SIZE),
        NT_PRFPREG => (FPREGS_AT, PRFPREG_SIZE),
        // `x8`, from the number's 32 bits, sign-extended.
        NT_ARM_SYSTEM_CALL => {
            let n = i32::from_le_bytes(data.get(..4).ok_or(errno::EINVAL)?.try_into().unwrap());
            mb.put(REGS_AT + 8 * 8, &(n as i64 as u64).to_le_bytes());
            return Ok(());
        }
        NT_ARM_TLS => {
            let tp = u64::from_le_bytes(data.get(..8).ok_or(errno::EINVAL)?.try_into().unwrap());
            mb.word(W_TLS).store(tp, Ordering::Release);
            return Ok(());
        }
        _ => return Err(errno::EINVAL),
    };
    let mut all = mb.bytes(at, size);
    let n = data.len().min(size);
    all[..n].copy_from_slice(&data[..n]);
    mb.put(at, &all);
    Ok(())
}

/// The `siginfo` of stopped tracee `pid`'s stop.
pub fn get_siginfo(pid: i32) -> Result<[u8; 128], i32> {
    let mb = stopped(pid)?;
    let b = mb.bytes(SIGINFO_AT, 128);
    Ok(b.try_into().unwrap())
}

pub fn set_siginfo(pid: i32, info: &[u8; 128]) -> Result<(), i32> {
    let mb = stopped(pid)?;
    mb.put(SIGINFO_AT, info);
    Ok(())
}

pub fn set_options(pid: i32, options: u64) -> Result<(), i32> {
    let mb = stopped(pid)?;
    if options & !KNOWN_OPTIONS != 0 {
        return Err(errno::EINVAL);
    }
    mb.word(W_OPTIONS).store(options, Ordering::Release);
    Ok(())
}

pub fn event_msg(pid: i32) -> Result<u64, i32> {
    Ok(stopped(pid)?.word(W_EVENTMSG).load(Ordering::Acquire))
}

/// Whether host process `pid` is traced by any process.
pub fn is_traced(pid: i32) -> bool {
    // (The process's main thread's mailbox.)
    open(mailbox_tag(pid), None).is_some_and(|mb| !ended(&mb) && tracer_alive(&mb))
}

/// Whether this process traces host process `pid`.
pub fn traces(pid: i32) -> bool {
    tracee(pid).is_ok()
}

/// Whether this process's `wait` has tracee `pid` to report: one it
/// traces, or one that ended and whose end it has not reported yet (its
/// end is its tracer's, as Linux keeps a traced zombie for its tracer).
pub fn owes(pid: i32) -> bool {
    traces(pid)
        || open(mailbox_tag(pid), None).is_some_and(|mb| {
            mb.word(W_TRACER).load(Ordering::Acquire) == me() as u64
                && mb.word(W_STATE).load(Ordering::Acquire) == EXITED
        })
}

/// `PTRACE_ATTACH` of host process `pid` by this process: its mailbox made
/// with this process as its tracer, ready for the SIGSTOP the caller sends
/// it, which it stops for ([`attached`]).
pub fn attach(pid: i32) -> Result<(), i32> {
    attach_id(pid, pid)
}

/// [`attach`] of tracee `id` (a thread's tid, or a process's pid) of host
/// process `proc`.
fn attach_id(pid: i32, proc: i32) -> Result<(), i32> {
    if is_traced(pid) {
        return Err(errno::EPERM);
    }
    link(pid, proc, me()).map(|_| ())
}

/// Whether a tracer attached to this thread and it is not traced yet: by
/// `PTRACE_ATTACH` (`Some(false)`), whose SIGSTOP it then takes
/// ([`attached`]), or by `PTRACE_SEIZE` (`Some(true)`). A job-control stop
/// ends for it, as Linux wakes a stopped task to stop again for its
/// tracer: a seized one in a group-stop its tracer sees.
pub fn attach_waiting() -> Option<bool> {
    if traced() {
        return None;
    }
    let mb = open(mailbox_tag(self_id()), None)?;
    (tracer_alive(&mb) && !ended(&mb)).then(|| mb.word(W_SEIZED).load(Ordering::Acquire) == 1)
}

/// What [`attach_waiting`] finds, for fwe's notes: this thread traced, no
/// mailbox of its id, its tracer gone, its tracing ended, or an attach (by
/// `PTRACE_SEIZE` or not) waiting.
pub fn attach_noted() -> String {
    let id = self_id();
    let what = if traced() {
        "traced"
    } else {
        match open(mailbox_tag(id), None) {
            None => "no mailbox",
            Some(mb) if !tracer_alive(&mb) => "its tracer gone",
            Some(mb) if ended(&mb) => "ended",
            Some(mb) if mb.word(W_SEIZED).load(Ordering::Acquire) == 1 => "seized",
            Some(_) => "waiting",
        }
    };
    format!("{what} as {id}")
}

/// Whether taking `sig` begins this thread's tracing: a SIGSTOP a tracer
/// sent as it attached, or any signal once seized (its mailbox names a
/// live tracer).
pub fn attached(sig: u64) -> bool {
    if traced() {
        return false;
    }
    if sig != fwe_abi::signal::SIGSTOP {
        return begin_seized();
    }
    let Some(mb) = open(mailbox_tag(self_id()), None) else { return false };
    if !tracer_alive(&mb) {
        return false;
    }
    if ended(&mb) {
        return false;
    }
    mb.word(W_PROC).store(me() as u64, Ordering::Release);
    let tracer = mb.word(W_TRACER).load(Ordering::Acquire) as i32;
    TRACER.with(|t| t.set(tracer));
    SYSCALLS.with(|t| t.set(false));
    set_traced(true);
    true
}

/// A thread seized (`PTRACE_SEIZE`) but not yet traced is traced from now
/// on: whether it was.
fn begin_seized() -> bool {
    let Some(mb) = open(mailbox_tag(self_id()), None) else { return false };
    if mb.word(W_SEIZED).load(Ordering::Acquire) != 1 || !tracer_alive(&mb) || ended(&mb) {
        return false;
    }
    mb.word(W_PROC).store(me() as u64, Ordering::Release);
    let tracer = mb.word(W_TRACER).load(Ordering::Acquire) as i32;
    TRACER.with(|t| t.set(tracer));
    SYSCALLS.with(|t| t.set(false));
    set_traced(true);
    true
}

/// A stop for the tracer: its wait status, `siginfo`, event message and
/// system call stop (1 entry, 2 exit, 0 none). It is made where the kernel
/// is held and served where it is not
/// ([`crate::klock::KernelLock::serve_stop`]), as Linux stops a task only
/// on its way back to user mode, holding no lock: the process's other
/// threads go on meanwhile, and stop for their tracer in their turn (a
/// debugger stopping each thread of a process, a crash reporter attaching
/// to each).
#[must_use = "a stop is served"]
#[derive(Clone, Copy)]
pub struct Stop {
    status: i32,
    siginfo: [u8; 128],
    event: u64,
    syscall: u64,
}

impl Stop {
    /// Wait for the tracer at this stop, with the thread's registers and
    /// thread pointer, until it says to go on ([`stop`]).
    pub(crate) fn serve(&self, regs: &mut crate::Regs, tls: &mut u64) -> Resume {
        stop(regs, tls, self.status, &self.siginfo, self.event, self.syscall)
    }

    /// A system call's entry stop (`entry`) or exit stop, if the tracer
    /// stops this thread at system calls (`PTRACE_SYSCALL`).
    pub fn syscall(entry: bool) -> Option<Stop> {
        if !stops_at_syscalls() {
            return None;
        }
        let good = options() & PTRACE_O_TRACESYSGOOD != 0;
        let trap = fwe_abi::signal::SIGTRAP | if good { 0x80 } else { 0 };
        let info =
            crate::thread::SigInfo { code: fwe_abi::signal::SIGTRAP as i32, ..Default::default() };
        Some(Stop {
            status: stop_status(trap, 0),
            siginfo: crate::signal::siginfo_bytes(fwe_abi::signal::SIGTRAP, info),
            event: 0,
            syscall: if entry { 1 } else { 2 },
        })
    }

    /// An event's stop (`event`, `PTRACE_EVENT_*`), with message `msg`
    /// (what `PTRACE_GETEVENTMSG` gives: a new child's pid, an exit
    /// status), if this thread is traced.
    pub fn event(event: i32, msg: u64) -> Option<Stop> {
        if !traced() {
            return None;
        }
        let trap = fwe_abi::signal::SIGTRAP;
        let info = crate::thread::SigInfo { code: trap as i32 | event << 8, ..Default::default() };
        Some(Stop {
            status: stop_status(trap, event),
            siginfo: crate::signal::siginfo_bytes(trap, info),
            event: msg,
            syscall: 0,
        })
    }

    /// The exit event's stop (`PTRACE_O_TRACEEXIT`), as the process ends
    /// with wait status `status`.
    pub fn exit(status: i32) -> Option<Stop> {
        if options() & PTRACE_O_TRACEEXIT == 0 {
            return None;
        }
        Stop::event(PTRACE_EVENT_EXIT, status as u32 as u64)
    }

    /// A fork's event stop for child `child`, of the event a backend noted
    /// ([`note_fork`]), and whether the vfork-done stop follows it.
    pub fn fork() -> Option<(Option<Stop>, u64, bool)> {
        let (event, flags, child) = take_noted_fork()?;
        let vfork = flags & fwe_abi::clone::CLONE_VFORK != 0;
        Some((Stop::event(event, child), child, vfork))
    }

    /// The vfork-done event's stop (`PTRACE_O_TRACEVFORKDONE`), the child
    /// `child` having let its parent go on.
    pub fn vfork_done(child: u64) -> Option<Stop> {
        if options() & PTRACE_O_TRACEVFORKDONE == 0 {
            return None;
        }
        Stop::event(PTRACE_EVENT_VFORK_DONE, child)
    }

    /// The stops after a successful `execve` of a traced process that
    /// surround the call's exit stop ([`Stop::syscall`], which the first
    /// decides on): the exec event (`PTRACE_O_TRACEEXEC`), and after it the
    /// SIGTRAP of a tracee without the event, a signal; a seized one stops
    /// only for the event.
    pub fn exec() -> [Option<Stop>; 2] {
        if !traced() {
            return [None; 2];
        }
        let trap = fwe_abi::signal::SIGTRAP;
        let event = if options() & PTRACE_O_TRACEEXEC != 0 { PTRACE_EVENT_EXEC } else { 0 };
        let legacy_trap = event == 0 && !seized();
        let info = crate::thread::SigInfo { code: fwe_abi::signal::SI_USER, ..Default::default() };
        let siginfo = crate::signal::siginfo_bytes(trap, info);
        let msg = crate::thread::tgid() as u64;
        let at = |event| Stop { status: stop_status(trap, event), siginfo, event: msg, syscall: 0 };
        [(event != 0).then(|| at(event)), legacy_trap.then(|| at(0))]
    }

    /// A signal-delivery stop for `sig` raised with `info`.
    pub(crate) fn signal(sig: u64, info: crate::thread::SigInfo) -> Stop {
        Stop {
            status: stop_status(sig, 0),
            siginfo: crate::signal::siginfo_bytes(sig, info),
            event: 0,
            syscall: 0,
        }
    }

    /// A stop signal `sig` (with `info`) whose default action stops a
    /// traced thread: a group-stop, which its tracer sees, as
    /// `PTRACE_EVENT_STOP` with the signal if it seized the thread, else
    /// as the signal's stop, and which ends as the tracer says (or,
    /// listened to, at `SIGCONT`).
    pub(crate) fn group(sig: u64, info: crate::thread::SigInfo) -> Stop {
        let event = if seized() { PTRACE_EVENT_STOP } else { 0 };
        Stop {
            status: stop_status(sig, event),
            siginfo: crate::signal::siginfo_bytes(sig, info),
            event: 0,
            syscall: 0,
        }
    }

    /// fwe's nudge ([`POKE_CODE`]) taken: a seized thread is traced from
    /// now on, and stops if its tracer asked it to (`PTRACE_INTERRUPT`, or
    /// as it first starts), with `PTRACE_EVENT_STOP` and SIGTRAP.
    pub(crate) fn poked() -> Option<Stop> {
        if !traced() && !begin_seized() {
            return None;
        }
        let mb = open(mailbox_tag(self_id()), None)?;
        if mb.word(W_INTERRUPT).swap(0, Ordering::AcqRel) != 1 {
            return None;
        }
        let (status, siginfo, event, syscall) = trap_stop();
        Some(Stop { status, siginfo, event, syscall })
    }
}

/// After a stop other than a signal's: the signal the tracer resumed the
/// thread with, if any, raised for the process.
pub fn raise_resumed(r: Resume) {
    if r.signal() != 0 {
        let info = crate::thread::SigInfo { code: fwe_abi::signal::SI_USER, ..Default::default() };
        crate::thread::post_process(r.signal(), info);
    }
}

/// After a signal-delivery stop for `sig`: the signal to deliver, as the
/// tracer chose (`None`: none). The same signal carries what the tracer
/// left of its `siginfo`; another one is raised by the tracer.
pub(crate) fn chosen(sig: u64, r: Resume) -> Option<(u64, crate::thread::SigInfo)> {
    let to = r.signal();
    if to == 0 || to > fwe_abi::signal::NSIG {
        return None;
    }
    let info = match get_own_siginfo() {
        Some(b) if to == sig => crate::signal::siginfo_parse(&b).1,
        _ => crate::thread::SigInfo { code: fwe_abi::signal::SI_USER, ..Default::default() },
    };
    Some((to, info))
}

impl<P: crate::Platform> crate::Kernel<P> {
    /// Set the host's signal dispositions again if a thread began or ended
    /// being traced since the last call: every signal is caught on the host
    /// while any thread is traced.
    pub(crate) fn resync_if_asked(&mut self) {
        if RESYNC.swap(false, Ordering::AcqRel) {
            for sig in 1..=fwe_abi::signal::NSIG {
                self.sync_host_signal(sig);
            }
        }
    }

    /// Serve `stop` holding the kernel: only where no other thread of the
    /// process needs to stop meanwhile (the exit event's stop, as the
    /// process ends), and in the unit tests, which have no lock.
    pub(crate) fn stop_held(&mut self, regs: &mut crate::Regs, stop: Stop) -> Resume {
        self.resync_if_asked();
        let mut tls = self.platform.thread_pointer();
        let before = tls;
        let r = stop.serve(regs, &mut tls);
        if tls != before {
            self.platform.set_thread_pointer(tls);
        }
        self.resync_if_asked();
        r
    }

    /// The exit event's stop (`PTRACE_O_TRACEEXIT`), as the process ends
    /// with wait status `status`.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub fn ptrace_exit_stop(&mut self, status: i32) {
        if traced()
            && let Some(stop) = Stop::exit(status)
        {
            let mut regs = crate::Regs::default();
            raise_resumed(self.stop_held(&mut regs, stop));
        }
    }

    /// Whether the caller can attach to host process `target` as a tracer
    /// (`PTRACE_MODE_ATTACH_REALCREDS`: `ptrace`, `process_vm_readv`,
    /// `pidfd_getfd`).
    pub(crate) fn may_trace(&self, target: crate::ids::HostPid) -> bool {
        self.may_access(target, true, false)
    }

    /// Linux's `__ptrace_may_access` of host process `target`, to attach
    /// (`attach`) or only read, with the caller's file-system ids
    /// (`fscreds`, for `/proc/<pid>` files) or real ones:
    /// - its ids: the target's real, effective and saved user ids each the
    ///   caller's, and its group ids likewise; else `CAP_SYS_PTRACE` in
    ///   the target's user namespace;
    /// - the target dumpable, else `CAP_SYS_PTRACE` there;
    /// - the target's permitted capabilities within the caller's (its
    ///   effective set with `fscreds`, else its permitted one) in the same
    ///   user namespace, else `CAP_SYS_PTRACE` there;
    /// - to attach, Yama's `kernel.yama.ptrace_scope`: 1, only a
    ///   descendant, or one the target named with `PR_SET_PTRACER`; 2,
    ///   only with `CAP_SYS_PTRACE` there; 3, none;
    /// - Landlock: the target in the caller's domain or one nested in it.
    pub(crate) fn may_access(
        &self,
        target: crate::ids::HostPid,
        attach: bool,
        fscreds: bool,
    ) -> bool {
        let ns = crate::procreg::user_ns(target);
        let cap = || self.creds.has_in(&ns, crate::caps::CAP_SYS_PTRACE);
        let c = &self.creds;
        let (uid, gid) = if fscreds { (c.fsuid, c.fsgid) } else { (c.uid, c.gid) };
        let ids = crate::procreg::ids(target);
        let same = ids[..3].iter().all(|&u| u == uid) && ids[4..7].iter().all(|&g| g == gid);
        if !same && !cap() {
            return false;
        }
        let sec = crate::procreg::security(target).unwrap_or_default();
        if sec.dumpable != crate::coredump::SUID_DUMP_USER && !cap() {
            return false;
        }
        let held = if fscreds { c.caps.effective } else { c.caps.permitted };
        let within = crate::userns::own_dir() == ns && sec.caps[1] & !held == 0;
        if !within && !cap() {
            return false;
        }
        if attach && !self.yama_allows(target, &sec, cap) {
            return false;
        }
        crate::landlock::may_trace(target).is_ok()
    }

    /// Yama's rule for attaching to host process `target` (whose security
    /// state is `sec`), `cap` telling whether the caller has
    /// `CAP_SYS_PTRACE` in its user namespace.
    fn yama_allows(
        &self,
        target: HostPid,
        sec: &crate::procreg::Security,
        cap: impl Fn() -> bool,
    ) -> bool {
        match crate::sysctl::number(b"kernel/yama/ptrace_scope").unwrap_or(1) {
            0 => true,
            1 => {
                let line =
                    |pid: HostPid| crate::procreg::read(pid).map(|r| r.lineage).unwrap_or_default();
                // A descendant; or the target named the caller, or a
                // process the caller descends from, or any.
                line(target).iter().any(|&(p, _)| p.get() == me())
                    || sec.ptracer == -1
                    || (sec.ptracer > 0
                        && (sec.ptracer == me()
                            || line(crate::host::pid())
                                .iter()
                                .any(|&(p, _)| p.get() == sec.ptracer)))
                    || cap()
            }
            2 => cap(),
            _ => false,
        }
    }

    /// Whether the caller can be traced by its parent, host process
    /// `parent` (`PTRACE_TRACEME`): Yama refuses it at scope 3, and at
    /// scope 2 unless the parent has `CAP_SYS_PTRACE` over the caller;
    /// Landlock unless the parent's domain holds the caller's.
    fn may_be_traced_by(&self, parent: HostPid) -> bool {
        let allowed = match crate::sysctl::number(b"kernel/yama/ptrace_scope").unwrap_or(1) {
            0 | 1 => true,
            2 => {
                let sec = crate::procreg::security(parent).unwrap_or_default();
                let euid = crate::procreg::ids(parent)[1];
                let effective = sec.caps[0] & 1 << crate::caps::CAP_SYS_PTRACE != 0;
                crate::userns::capable_of(
                    &crate::procreg::user_ns(parent),
                    &crate::userns::own_dir(),
                    euid,
                    effective,
                )
            }
            _ => false,
        };
        allowed && crate::landlock::may_be_traced_by(parent).is_ok()
    }

    /// `ptrace(request, pid, addr, data)`.
    pub(crate) fn sys_ptrace(&mut self, request: u64, pid: u64, addr: u64, data: u64) -> i64 {
        use crate::uaccess;
        use fwe_abi::err;
        if request == PTRACE_TRACEME {
            let Some(parent) = crate::host::parent_pid() else { return err(errno::EPERM) };
            if !traced() && !self.may_be_traced_by(parent) {
                return err(errno::EPERM);
            }
            return match traceme(parent.get()) {
                Ok(()) => {
                    self.resync_if_asked();
                    0
                }
                Err(e) => err(e),
            };
        }
        // Seizing takes its options, and nothing at `addr`.
        if request == PTRACE_SEIZE && (addr != 0 || data & !KNOWN_OPTIONS != 0) {
            return err(errno::EIO);
        }
        // A thread of another process, attached to on its own: fwe's
        // SIGSTOP for it, through its process's queue (seized: the nudge).
        if matches!(request, PTRACE_ATTACH | PTRACE_SEIZE)
            && let Some((t, owner)) = crate::thread::named(pid as i32)
        {
            if owner.get() == me() || !self.may_trace(owner) {
                return err(errno::EPERM);
            }
            let (r, code) = if request == PTRACE_SEIZE {
                (seize(t.get(), owner.get(), data), POKE_CODE)
            } else {
                (attach_id(t.get(), owner.get()), 0)
            };
            if let Err(e) = r {
                return err(e);
            }
            let stop = fwe_abi::signal::SIGSTOP;
            return match crate::signote::queue_thread(owner, t, stop, code, 0) {
                Ok(()) => {
                    // In a job-control stop, it stops again for its tracer.
                    crate::signote::nudge_stopped(owner);
                    0
                }
                Err(e) => err(e),
            };
        }
        let Some(target) = target_of(pid as i32)
            .filter(|&t| process_of(t).is_some_and(|p| crate::host::probe(p).exists()))
        else {
            return err(errno::ESRCH);
        };
        if matches!(request, PTRACE_ATTACH | PTRACE_SEIZE) {
            if target == me() || crate::thread::host_thread(pid as i32).is_some() {
                return err(errno::EPERM);
            }
            if !HostPid::new(target)
                .is_some_and(|t| self.may_trace(t) && crate::procreg::read(t).is_some())
            {
                return err(errno::EPERM);
            }
            let (r, code) = if request == PTRACE_SEIZE {
                (seize(target, target, data), POKE_CODE)
            } else {
                (attach(target), fwe_abi::signal::SI_USER)
            };
            if let Err(e) = r {
                return err(e);
            }
            let Some(target) = HostPid::new(target) else { return err(errno::ESRCH) };
            // For its main thread, whose attach it is, as Linux sends it to
            // the task: taken by another thread of the process, it would be
            // that thread's job-control stop, and the main thread's attach
            // never served.
            let me = (crate::host::pid().get(), crate::creds::real_uid());
            let stop = fwe_abi::signal::SIGSTOP;
            let main = crate::ids::Tid::main_of(target);
            let r = crate::signote::queue_thread_from(target, main, stop, code, 0, me);
            // In a job-control stop, it stops again for its tracer.
            crate::signote::nudge_stopped(target);
            return match r {
                Ok(()) => 0,
                Err(e) => err(e),
            };
        }
        if request == PTRACE_INTERRUPT {
            return match interrupt(target) {
                Ok(true) => self.nudge(target),
                Ok(false) => 0,
                Err(e) => err(e),
            };
        }
        if request == PTRACE_KILL {
            if !traces(target) {
                return err(errno::ESRCH);
            }
            if let Some(p) = process_of(target) {
                crate::host::kill_process(p, libc::SIGKILL);
            }
            return 0;
        }
        let r: Result<i64, i32> = (|| match request {
            PTRACE_PEEKTEXT | PTRACE_PEEKDATA => {
                let v = peek_word(target, addr)?;
                uaccess::write(data, v)?;
                Ok(0)
            }
            PTRACE_POKETEXT | PTRACE_POKEDATA => poke_word(target, addr, data).map(|()| 0),
            // No `struct user` on arm64.
            PTRACE_PEEKUSR | PTRACE_POKEUSR => {
                stopped(target)?;
                Err(errno::EIO)
            }
            PTRACE_CONT | PTRACE_SYSCALL | PTRACE_DETACH | PTRACE_SINGLESTEP => {
                if data > fwe_abi::signal::NSIG {
                    stopped(target)?;
                    return Err(errno::EIO);
                }
                resume(target, request, data).map(|()| 0)
            }
            PTRACE_GETREGSET | PTRACE_SETREGSET => {
                let iov: [u64; 2] = uaccess::read(data)?;
                if request == PTRACE_GETREGSET {
                    let set = get_regset(target, addr)?;
                    let n = set.len().min(iov[1] as usize);
                    uaccess::write_from(iov[0], &set[..n])?;
                    uaccess::write(data + 8, n as u64)?;
                } else {
                    stopped(target)?;
                    let bytes = uaccess::read_bytes(iov[0], iov[1].min(4096) as usize)?;
                    set_regset(target, addr, &bytes)?;
                }
                Ok(0)
            }
            PTRACE_GETSIGINFO => {
                let si = get_siginfo(target)?;
                uaccess::write_from(data, &si)?;
                Ok(0)
            }
            PTRACE_SETSIGINFO => {
                stopped(target)?;
                let b: [u8; 128] = uaccess::read(data)?;
                set_siginfo(target, &b).map(|()| 0)
            }
            PTRACE_SETOPTIONS => set_options(target, data).map(|()| 0),
            PTRACE_GETEVENTMSG => {
                let m = event_msg(target)?;
                uaccess::write(data, m)?;
                Ok(0)
            }
            PTRACE_LISTEN => listen_to(target).map(|()| 0),
            PTRACE_GETSIGMASK | PTRACE_SETSIGMASK if addr != 8 => Err(errno::EINVAL),
            PTRACE_GETSIGMASK => {
                uaccess::write(data, sigmask(target)?)?;
                Ok(0)
            }
            PTRACE_SETSIGMASK => set_sigmask(target, uaccess::read(data)?).map(|()| 0),
            PTRACE_GET_SYSCALL_INFO => {
                let info = syscall_info(target)?;
                let n = info.len().min(addr as usize);
                uaccess::write_from(data, &info[..n])?;
                Ok(info.len() as i64)
            }
            _ => {
                stopped(target)?;
                Err(errno::EIO)
            }
        })();
        match r {
            Ok(v) => v,
            Err(e) => err(e),
        }
    }
}

impl<P: crate::Platform> crate::Kernel<P> {
    /// fwe's nudge ([`POKE_CODE`]) to tracee `id`: a thread through its
    /// process's queue, a process through its own.
    fn nudge(&self, id: i32) -> i64 {
        let Some(proc) = process_of(id) else { return fwe_abi::err(errno::ESRCH) };
        let stop = fwe_abi::signal::SIGSTOP;
        if let Some(t) = crate::ids::Tid::new(id).filter(|_| proc.get() != id) {
            return match crate::signote::queue_thread(proc, t, stop, POKE_CODE, 0) {
                Ok(()) => 0,
                Err(e) => fwe_abi::err(e),
            };
        }
        crate::signal::send_unhosted(proc, stop, POKE_CODE, 0)
    }
}

/// The `siginfo` this process's tracer left in its mailbox.
fn get_own_siginfo() -> Option<[u8; 128]> {
    let mb = open(mailbox_tag(self_id()), None)?;
    mb.bytes(SIGINFO_AT, 128).try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_step_follows_every_kind_of_branch() {
        let mut x = [0u64; 31];
        x[3] = 0x9000;
        x[30] = 0x7000;
        let pc = 0x1000;
        // b .+8; bl .-4
        assert_eq!(next_pcs(0x1400_0002, pc, &x), vec![0x1008]);
        assert_eq!(next_pcs(0x97ff_ffff, pc, &x), vec![0xffc]);
        // b.eq .+16; cbz x0, .+8; tbnz w1, #3, .-8
        assert_eq!(next_pcs(0x5400_0080, pc, &x), vec![0x1004, 0x1010]);
        assert_eq!(next_pcs(0xb400_0040, pc, &x), vec![0x1004, 0x1008]);
        assert_eq!(next_pcs(0x371f_ffc1, pc, &x), vec![0x1004, 0xff8]);
        // br x3; ret; retaa (x30, its code taken off); an add
        assert_eq!(next_pcs(0xd61f_0060, pc, &x), vec![0x9000]);
        assert_eq!(next_pcs(0xd65f_03c0, pc, &x), vec![0x7000]);
        x[30] = 0x0012_0000_0000_7000;
        assert_eq!(next_pcs(0xd65f_0bff, pc, &x), vec![0x7000]);
        assert_eq!(next_pcs(0x9100_0400, pc, &x), vec![0x1004]);
    }

    #[test]
    fn stop_statuses_are_linuxs() {
        // WIFSTOPPED, WSTOPSIG: a signal-delivery stop of SIGUSR2.
        let s = stop_status(12, 0);
        assert_eq!(s & 0xff, 0x7f);
        assert_eq!((s >> 8) & 0xff, 12);
        // A system call's stop with PTRACE_O_TRACESYSGOOD.
        assert_eq!((stop_status(5 | 0x80, 0) >> 8) & 0xff, 0x85);
        // The exec event: SIGTRAP with the event in the high half.
        assert_eq!(stop_status(5, PTRACE_EVENT_EXEC), 0x7f | 5 << 8 | 4 << 16);
    }

    #[test]
    fn a_mailbox_keeps_registers_and_siginfo() {
        let words: &'static [AtomicU64] = Box::leak(
            (0..crate::procstore::PAGE_WORDS).map(|_| AtomicU64::new(0)).collect::<Vec<_>>().into(),
        );
        let mb = std::mem::ManuallyDrop::new(Page(words));
        let mut regs = crate::Regs::default();
        for (i, x) in regs.x.iter_mut().enumerate() {
            *x = i as u64 * 3;
        }
        regs.sp = 0x7ff0;
        regs.pc = 0x4000;
        regs.fp.v[31] = u128::MAX - 1;
        regs.fp.fpcr = 7;
        put_regs(&mb, &regs);
        let mut back = crate::Regs::default();
        get_regs(&mb, &mut back);
        assert_eq!(back, regs);
        let si: [u8; 128] = std::array::from_fn(|i| i as u8);
        mb.put(SIGINFO_AT, &si);
        assert_eq!(mb.bytes(SIGINFO_AT, 128), si.to_vec());
        // The tracer's view of the general registers: x0 first, pc at 32.
        let set = mb.bytes(REGS_AT, PRSTATUS_SIZE);
        assert_eq!(u64::from_le_bytes(set[32 * 8..33 * 8].try_into().unwrap()), 0x4000);
    }
}
