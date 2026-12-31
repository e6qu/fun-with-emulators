//! Guest entry and trap handling on macOS arm64.
//!
//! Guest code runs on the host thread that entered it. Rewritten system calls
//! call the gate ([`crate::gate`]), whose Rust half ([`fwe_gate_call`]) runs
//! the plain ones; the rest, and those rewritten as a `brk` where no stub
//! fits, raise `SIGTRAP`: the handler runs on its own signal stack, executes
//! the Linux system call against the guest's saved registers and returns,
//! which resumes the guest after the call with `x0` holding the result.
//!
//! Signals for the guest arrive as host signals too (see
//! `fwe_kernel::signal`): [`on_async`] records each one pending for the
//! guest, and when it interrupted guest code it delivers it at once by
//! rewriting the interrupted context, as a Linux kernel would on the way
//! back to user space. Each guest thread runs under the host signal mask its
//! guest mask calls for ([`fwe_kernel::host::host_mask_for`]): the signals
//! fwe catches are never blocked on the host, and one that lands on a
//! thread whose guest mask blocks it is recorded against the process
//! ([`fwe_kernel::thread::post_landed`]).
//!
//! Every handler here runs with all signals blocked on entry and exit, so
//! [`IN_GUEST`], with the gate's own state ([`guest_interrupted`]), reliably
//! tells whether an interrupted context is guest code;
//! in between it unblocks the guest's mask, so a blocking host call made for
//! the guest is interrupted (`EINTR`) by a signal the guest takes (a
//! fault's handler, which waits for nothing but a tracer, unblocks only the
//! access faults).

use crate::rewrite::TRAP;
use crate::{KERNEL, NativePlatform, X18Abi};
use fwe_kernel::{FpRegs, Regs, host, thread};
use std::cell::Cell;

/// `__darwin_arm_thread_state64`.
#[repr(C)]
pub struct ThreadState {
    pub x: [u64; 29],
    pub fp: u64,
    pub lr: u64,
    pub sp: u64,
    pub pc: u64,
    pub cpsr: u32,
    pub pad: u32,
}
const _: () =
    assert!(size_of::<ThreadState>() == 272 && std::mem::offset_of!(ThreadState, cpsr) == 264);

/// `__darwin_arm_exception_state64`.
#[repr(C)]
pub struct ExceptionState {
    pub far: u64,
    pub esr: u32,
    pub exception: u32,
}
const _: () = assert!(size_of::<ExceptionState>() == 16);

/// `__darwin_arm_neon_state64`.
#[repr(C, align(16))]
pub struct NeonState {
    pub v: [u128; 32],
    pub fpsr: u32,
    pub fpcr: u32,
}
const _: () =
    assert!(size_of::<NeonState>() == 528 && std::mem::offset_of!(NeonState, fpsr) == 512);

/// `__darwin_mcontext64`.
#[repr(C)]
pub struct Mcontext {
    pub es: ExceptionState,
    pub ss: ThreadState,
    pub ns: NeonState,
}
const _: () = assert!(
    size_of::<Mcontext>() == 816
        && std::mem::offset_of!(Mcontext, ss) == 16
        && std::mem::offset_of!(Mcontext, ns) == 288
);

/// `__darwin_ucontext`.
#[repr(C)]
pub struct Ucontext {
    pub uc_onstack: libc::c_int,
    pub uc_sigmask: u32,
    pub uc_stack: libc::stack_t,
    pub uc_link: *mut Ucontext,
    pub uc_mcsize: usize,
    pub uc_mcontext: *mut Mcontext,
}
const _: () =
    assert!(size_of::<Ucontext>() == 56 && std::mem::offset_of!(Ucontext, uc_mcontext) == 48);

const SIGNAL_STACK_SIZE: usize = 1 << 20;

fn kernel() -> fwe_kernel::klock::Exclusive<'static, Option<fwe_kernel::Kernel<NativePlatform>>> {
    KERNEL.lock()
}

/// Write a diagnostic directly to the host's standard error, and to the
/// trace file when the run traces to one (a process's standard error can
/// lead nowhere: a sandbox's stub's). Async-signal-safe.
pub(crate) fn report(message: &str) {
    // SAFETY: [ffi] `message` is a valid buffer of its length.
    unsafe { libc::write(2, message.as_ptr().cast(), message.len()) };
    fwe_kernel::trace::write_raw(message.as_bytes());
}

/// A line of at most [`Line::CAP`] bytes made without allocating, for a
/// report from where the allocator might be held.
struct Line {
    buf: [u8; Line::CAP],
    len: usize,
}

impl Line {
    const CAP: usize = 192;

    fn new() -> Line {
        Line { buf: [0; Line::CAP], len: 0 }
    }

    fn as_str(&self) -> &str {
        // Only whole `str`s are written into it ([`std::fmt::Write`]).
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl std::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let end = self.len + s.len();
        if end > Line::CAP {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Read an instruction word, if `addr` is the address of one.
///
/// # Safety
/// `addr` MUST be mapped if it is 4-byte aligned.
unsafe fn insn(addr: u64) -> Option<u32> {
    // SAFETY: [guest] guaranteed by the caller.
    addr.is_multiple_of(4).then(|| unsafe { (addr as *const u32).read() })
}

thread_local! {
    /// Whether this thread is executing guest code (as opposed to fwe's own
    /// code, including the handlers here).
    static IN_GUEST: Cell<bool> = const { Cell::new(false) };
    /// The registers this thread is entering guest code with
    /// ([`prepare_guest_entry`]), until its first call of fwe's: a signal
    /// that lands between the unblocking of its signals and its jump into
    /// guest code finishes the entry ([`finish_entry`]).
    static ENTRY: Cell<*const Regs> = const { Cell::new(std::ptr::null()) };
    /// [`reroute_parked`] is taking a signal parked on this thread: record
    /// it against the process rather than the thread.
    static REROUTING: Cell<bool> = const { Cell::new(false) };
    /// When [`reroute_parked`] last looked at this thread's signals pending
    /// on the host, by the virtual counter (0: it has not).
    static LOOKED: Cell<u64> = const { Cell::new(0) };
}

/// How often a thread whose calls only glance ([`glances`]) looks at the
/// signals the host parked on it ([`reroute_parked`]), at most: every
/// 100 µs.
const LOOK_EVERY_PER_SECOND: u64 = 10_000;

/// Whether system call `nr`, with second argument `op`, neither waits nor
/// reads signal state, whatever its other arguments: it reads ids or
/// clocks, yields, or wakes futex waiters.
fn glances(nr: u64, op: u64) -> bool {
    use fwe_abi::futex;
    use fwe_abi::nr::*;
    match nr {
        GETPID | GETPPID | GETTID | GETUID | GETEUID | GETGID | GETEGID | GETPGID | GETSID
        | CLOCK_GETTIME | CLOCK_GETRES | GETTIMEOFDAY | GETCPU | SCHED_YIELD => true,
        FUTEX => matches!(
            op & futex::FUTEX_CMD_MASK,
            futex::FUTEX_WAKE | futex::FUTEX_WAKE_OP | futex::FUTEX_WAKE_BITSET
        ),
        _ => false,
    }
}

/// This host thread starts another guest thread
/// ([`crate::threads::wait_for_next`]): its flags are a new thread's.
pub fn thread_reused() {
    IN_GUEST.with(|g| g.set(false));
    REROUTING.with(|r| r.set(false));
    LOOKED.set(0);
    UNBLOCKED.with(|u| u.set(false));
}

/// Whether the host delivers `sig` to [`on_async`] (the guest catches it).
fn caught(sig: libc::c_int) -> bool {
    let mut act: libc::sigaction = fwe_kernel::host::sys::zeroed();
    // SAFETY: [ffi] a valid out parameter; no change is made.
    unsafe { libc::sigaction(sig, std::ptr::null(), &mut act) };
    act.sa_sigaction == on_async as *const () as usize
}

/// Hand signals the host parked on this thread back to the whole process.
///
/// Linux keeps a process-wide signal that every thread blocks pending for
/// the process, and the first thread to unblock it takes it. macOS instead
/// parks it on one thread for good, so a signal sent while every thread
/// blocked it for a moment (each does while it is in fwe's handlers) could
/// stay pending on a thread that never unblocks it while another thread
/// accepts it. At a system call, a caught signal pending on the host that
/// this thread's guest mask blocks might be such a signal: unblocking it
/// here, in fwe's code, has the host deliver it to [`take_async`] now,
/// which records it against the process (where Linux keeps it), and the
/// other threads are woken to take it. A signal with the default action
/// or ignored stays where it is: unblocking it would apply that action to
/// a signal Linux keeps pending.
///
/// A caught signal is parked so only if it came while every thread was in
/// fwe's handlers (out of them, the host does not block it: the handler
/// takes it whatever the guest's mask). The look costs a host call, so a
/// call that neither waits nor reads signal state ([`glances`]) looks
/// only once [`LOOK_EVERY_PER_SECOND`] says it is time again: a thread
/// making such calls by the thousand (a runtime timing itself at each
/// step) still looks thousands of times a second. Any other call (one
/// that can wait, or reads what is pending) looks every time.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn reroute_parked(blocked: u64, glance: impl FnOnce() -> bool) {
    let blocked = blocked & fwe_kernel::signal::caught();
    if blocked == 0 {
        return;
    }
    let (now, hz): (u64, u64);
    // SAFETY: [asm] reads of the virtual counter and its frequency, which macOS
    // lets every thread read.
    unsafe {
        std::arch::asm!(
            "mrs {}, cntvct_el0",
            "mrs {}, cntfrq_el0",
            out(reg) now,
            out(reg) hz,
            options(nomem, nostack, preserves_flags)
        );
    }
    if now.wrapping_sub(LOOKED.get()) < hz / LOOK_EVERY_PER_SECOND && glance() {
        return;
    }
    LOOKED.set(now);
    let parked = host::pending_signals() & blocked;
    if parked == 0 {
        return;
    }
    let parked = (1..=fwe_abi::signal::NSIG)
        .filter(|&sig| parked & (1 << (sig - 1)) != 0)
        .filter(|&sig| host::signal_to_host(sig).is_some_and(caught))
        .fold(0u64, |m, sig| m | 1 << (sig - 1));
    if parked == 0 {
        return;
    }
    let set = host::host_sigset(parked);
    REROUTING.set(true);
    // The mask as it was is put back, not the signals blocked: a caught
    // signal the host showed pending might be one this thread never blocked
    // (it landed during the look, and is delivered as the look returns),
    // which blocked now would wait unseen on the host.
    // The pending signals are delivered to this thread as they unblock.
    drop(host::MaskGuard::unblock(&set));
    REROUTING.set(false);
    thread::wake_others(host::WAKE_SIGNAL);
}

/// Block every signal the guest can receive on this thread.
fn block_async_signals() {
    let mut all = host::host_sigset(u64::MAX);
    // SAFETY: [ffi] `all` is an initialized signal set.
    unsafe { libc::sigaddset(&mut all, host::WAKE_SIGNAL) };
    host::block_signals(&all);
    UNBLOCKED.with(|u| u.set(false));
}

/// [`block_async_signals`], in a handler's host code: only if
/// [`HostCode`] unblocked them (the handler was entered with them blocked).
fn reblock() {
    if UNBLOCKED.with(Cell::get) {
        block_async_signals();
    }
}

/// Unblock `SIGSEGV` and `SIGBUS` on this thread, in a handler's host code
/// that leaves the other signals blocked: a fault of a guest pointer fwe
/// copies through is recovered from ([`fwe_kernel::uaccess::fixup`]),
/// where macOS ends a process whose fault it holds blocked.
fn unblock_access_faults() {
    let mut set = host::empty_sigset();
    // SAFETY: [ffi] `set` is an initialized signal set.
    unsafe {
        libc::sigaddset(&mut set, libc::SIGSEGV);
        libc::sigaddset(&mut set, libc::SIGBUS);
    }
    host::unblock_signals(&set);
}

/// Run under the host mask this thread's guest mask calls for.
fn apply_guest_mask() {
    host::set_signal_mask(&host::host_mask_for(thread::mask()));
    UNBLOCKED.with(|u| u.set(true));
}

thread_local! {
    /// Whether a handler's host code runs with the guest's signals
    /// unblocked ([`HostCode`]).
    static UNBLOCKED: Cell<bool> = const { Cell::new(false) };
}

/// Whether system call `nr` neither waits nor touches guest memory,
/// whatever its arguments: it runs with signals still blocked as the
/// handler was entered, saving two host calls. A signal that arrives
/// meanwhile is delivered as the handler returns, before the guest's next
/// instruction, as Linux delivers it on the way back from the call. (A
/// fault in guest memory needs `SIGSEGV` unblocked, to be recovered; so
/// does the tracer, which reads arguments.)
fn never_waits(nr: u64) -> bool {
    use fwe_abi::nr::*;
    !TRACING.load(std::sync::atomic::Ordering::Relaxed)
        && matches!(
            nr,
            GETPID
                | GETPPID
                | GETTID
                | GETUID
                | GETEUID
                | GETGID
                | GETEGID
                | GETPGID
                | GETSID
                | BRK
                | MMAP
                | MUNMAP
                | MPROTECT
                | MADVISE
                | SET_TID_ADDRESS
                | UMASK
                | LSEEK
                | SCHED_YIELD
        )
}

/// Whether the run traces its system calls (`--strace`).
static TRACING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Note whether the run traces its system calls.
pub fn set_tracing(on: bool) {
    TRACING.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// The guest goes on as `ctx` has it when the handler owning `ctx`
/// returns: with its current mask, the one the host restores, and, with 4
/// KiB pages (where all of its code runs by translation), at the
/// translation of the program address in its `pc` (one fwe set: a
/// handler's, or one a call such as `rt_sigreturn` gave), entered as a
/// fetch from there would enter it, without the fault.
///
/// # Safety
/// `ctx` is the ucontext passed to the running handler.
unsafe fn resume_guest(ctx: *mut libc::c_void) {
    // SAFETY: [shared] guaranteed by the caller.
    let uc = unsafe { &mut *(ctx as *mut Ucontext) };
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if crate::small::active() {
        // SAFETY: [shared] the handler's machine context.
        let ss = unsafe { &mut (*uc.uc_mcontext).ss };
        let pc = ss.pc;
        if !crate::jit::in_cache(pc) {
            let held = (0..31)
                .filter(|&r| match r {
                    29 => ss.fp,
                    30 => ss.lr,
                    r => ss.x[r],
                } == pc)
                .fold(0, |m, r| m | 1 << r);
            if let Some(t) = crate::jit::enter(pc, ss.lr, held, (ss.x[16], ss.x[17])) {
                ss.pc = t;
            }
        }
    }
    // macOS's sigset_t is a u32.
    uc.uc_sigmask = host::host_mask_for(thread::mask());
}

/// Fwe's own code is running on this thread for the life of the value: out
/// of guest code ([`IN_GUEST`]), with the guest's signals unblocked so a
/// blocking host call is interruptible. On drop it blocks signals again and
/// goes back to guest code if it came from there.
struct HostCode {
    was_in_guest: bool,
}

impl HostCode {
    fn enter() -> HostCode {
        let h = HostCode::enter_blocked();
        apply_guest_mask();
        h
    }

    /// [`HostCode::enter`] leaving signals blocked, for host code that does
    /// not wait ([`never_waits`]).
    fn enter_blocked() -> HostCode {
        let was_in_guest = IN_GUEST.with(|g| g.replace(false));
        crate::quiesce::leave();
        // Handlers are entered with every signal blocked.
        UNBLOCKED.with(|u| u.set(false));
        HostCode { was_in_guest }
    }
}

impl Drop for HostCode {
    fn drop(&mut self) {
        reblock();
        IN_GUEST.with(|g| g.set(self.was_in_guest));
        if self.was_in_guest {
            // Back to guest code, unless a fork is copying memory.
            crate::quiesce::enter();
        }
    }
}

/// Prepare this thread to jump into guest code (a new program, a forked
/// child, a new thread): it runs guest code from here, under its guest
/// mask.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn prepare_guest_entry(entry: &Regs) {
    crate::gate::ensure_block();
    // No call of the gate's is under way on this thread from here: a fork's
    // child made in the gate's Rust half goes into the program from there.
    if let Some(b) = crate::gate::block() {
        b.active.store(0, std::sync::atomic::Ordering::SeqCst);
    }
    block_async_signals();
    IN_GUEST.with(|g| g.set(true));
    ENTRY.with(|e| e.set(entry));
    // A guest's SIGKILL that lands from here on is delivered into the
    // program's registers ([`on_kill_relay`]).
    if !TAKES_KILL.load(std::sync::atomic::Ordering::Relaxed) {
        takes_kill();
    }
    crate::quiesce::register();
    crate::quiesce::enter();
    apply_guest_mask();
}

/// The registers of a guest entry under way on this thread, if a signal
/// whose context is `mc` landed in it: signals unblocked
/// ([`prepare_guest_entry`]), the jump into guest code not yet made (the
/// pc in fwe's code or the host's libraries, never guest code). The entry
/// is then finished by the handler's return: its context is the guest's
/// registers, under the guest's mask, which the host sets together, as the
/// jump would have but for the signal, which is delivered into them.
fn finish_entry(mc: &Mcontext) -> Option<Regs> {
    let p = ENTRY.with(Cell::get);
    // SAFETY: [ptr] the entry's registers live on the entering thread's stack
    // until its first call of fwe's, which forgets them ([`left_guest`]);
    // its jump zeroes their pc as it reads it.
    if p.is_null() || unsafe { (*p).pc } == 0 || !host_code(mc.ss.pc) {
        return None;
    }
    ENTRY.with(|e| e.set(std::ptr::null()));
    // SAFETY: [ptr] as above.
    let mut regs = unsafe { *p };
    // As the thread's state stands, for what the entry does not set.
    regs.pstate = mc.ss.cpsr as u64;
    Some(regs)
}

/// This thread is in a call of fwe's, made from guest code: an entry it
/// made is over ([`finish_entry`]).
fn left_guest() {
    ENTRY.with(|e| {
        if !e.get().is_null() {
            e.set(std::ptr::null());
        }
    });
}

/// Whether `pc` is in fwe's own code or the host's libraries (the shared
/// cache), never guest code. Async-signal-safe: the ranges are read once,
/// at start-up ([`install_handlers`]).
fn host_code(pc: u64) -> bool {
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering::Relaxed;
    let within =
        |(s, e): (&AtomicU64, &AtomicU64)| (s.load(Relaxed)..e.load(Relaxed)).contains(&pc);
    within((&FWE_TEXT.0, &FWE_TEXT.1)) || within((&SHARED_CACHE.0, &SHARED_CACHE.1))
}

/// fwe's code and the host's shared cache of libraries ([`host_code`]).
static FWE_TEXT: (std::sync::atomic::AtomicU64, std::sync::atomic::AtomicU64) =
    (std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0));
static SHARED_CACHE: (std::sync::atomic::AtomicU64, std::sync::atomic::AtomicU64) =
    (std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0));

/// Note where fwe's code and the host's shared cache lie ([`host_code`]).
fn note_host_code() {
    use std::sync::atomic::Ordering::Relaxed;
    if let Some(r) = fwe_kernel::mm::region::query(note_host_code as *const () as u64) {
        FWE_TEXT.0.store(r.start, Relaxed);
        FWE_TEXT.1.store(r.start + r.size, Relaxed);
    }
    unsafe extern "C" {
        fn _dyld_get_shared_cache_range(length: *mut usize) -> *const libc::c_void;
    }
    let mut len = 0usize;
    // SAFETY: [ffi] a valid out-parameter; dyld answers from its own state.
    let base = unsafe { _dyld_get_shared_cache_range(&mut len) } as u64;
    if base != 0 {
        SHARED_CACHE.0.store(base, Relaxed);
        SHARED_CACHE.1.store(base + len as u64, Relaxed);
    }
}

/// Whether the signal whose context is `ctx` interrupted guest code: not
/// fwe's, which the gate is too, from its first instruction to its last
/// ([`crate::gate`]).
fn guest_interrupted(ctx: *mut libc::c_void) -> bool {
    // SAFETY: [shared] the kernel passes a valid ucontext for SA_SIGINFO
    // handlers.
    let pc = unsafe { (*(*(ctx as *mut Ucontext)).uc_mcontext).ss.pc };
    IN_GUEST.with(Cell::get) && !crate::gate::in_gate(pc) && !crate::gate::active()
}

/// The Rust half of the system-call gate ([`crate::gate`]): run the call
/// in `b`, if it is a plain one. 0: it ran and changed nothing but `x0`,
/// and nothing is to be delivered (the gate returns to the guest); 1: the
/// trap is to finish it (`b.ran` says whether it ran); 2: it ran and left
/// the program elsewhere (a signal's handler returned), nothing to
/// deliver, and the gate goes on at the translation the block names, as
/// the exit gate does ([`crate::jit::resume`]).
#[unsafe(no_mangle)]
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
extern "C" fn fwe_gate_call(b: *mut crate::gate::Block) -> u64 {
    use fwe_abi::nr::*;
    use std::sync::atomic::Ordering::SeqCst;
    // SAFETY: [ptr] the gate passes this thread's block, which only it uses
    // now.
    let b = unsafe { &mut *b };
    left_guest();
    // `IN_GUEST` stays as it is: while the block is active, a signal's
    // handler takes the thread for out of guest code ([`guest_interrupted`]).
    if b.slot == 0 {
        b.slot = crate::quiesce::mine_addr();
    }
    crate::quiesce::leave_at(b.slot);
    // A call from a translation is the program's `svc`'s.
    let site = crate::gate::site_of(b.ret);
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let site = if crate::jit::in_cache(site) { crate::jit::syscall_site(site) } else { site };
    b.regs.pc = site;
    b.regs.x[18] = guest_x18();
    b.ran = 0;
    // SAFETY: [ptr] words of the stub that called the gate, mapped.
    if let Some(rt) = crate::rewrite::flush_reg(|a| unsafe { (a as *const u32).read() }, b.ret) {
        flush_line(if rt == 31 { 0 } else { b.regs.x[rt as usize] }, rt == 18);
        b.regs.pc = site + 4;
        b.ran = 1;
        b.seen = b.signals.load(SeqCst);
        let (pending, mask) = thread::state();
        if pending & !mask != 0 || !crate::quiesce::enter_at(b.slot) {
            return 1;
        }
        return 0;
    }
    let nr = b.regs.x[8];
    // A `clone`'s flags, or `clone3`'s (glibc's) in its arguments'
    // structure.
    let clone_flags = match nr {
        CLONE => Some(b.regs.x[0]),
        CLONE3 => fwe_kernel::uaccess::read::<u64>(b.regs.x[0]).ok(),
        _ => None,
    };
    // A new thread or process (a fork) of a thread no tracer follows is
    // made here, from the registers the trap would make it from (a
    // tracer's fork events are the trap's to stop at).
    let untraced_clone = clone_flags.is_some() && !fwe_kernel::ptrace::traced();
    // What the trap runs its own way, or stops at, it runs.
    let plain = fwe_kernel::seccomp::mode() == 0
        && !fwe_kernel::ptrace::stops_at_syscalls()
        && !matches!(nr, EXIT | EXECVE | EXECVEAT | PIDFD_GETFD | RT_SIGTIMEDWAIT)
        && (!matches!(nr, CLONE | CLONE3) || untraced_clone);
    // A thread that is not the last ends here, as the trap would end it,
    // with every host signal blocked first: one for the process is then
    // taken by another thread, as when the trap's handler runs.
    if nr == EXIT
        && fwe_kernel::seccomp::mode() == 0
        && !fwe_kernel::ptrace::stops_at_syscalls()
        && !fwe_kernel::ptrace::traced()
    {
        host::block_signals(&host::full_sigset());
        fwe_kernel::thread_exit_cleanup();
        crate::exit_current_thread(b.regs.x[0] as i32, true);
    }
    if !plain {
        return 1;
    }
    let mask = thread::mask();
    reroute_parked(mask, || glances(nr, b.regs.x[1]));
    // What a plain return keeps: the general registers but `x0`, `sp` and
    // the flags (the vector registers change only with the pc, as a
    // signal's delivery or return changes them).
    let (before_x, before_sp, before_pstate) = (b.regs.x, b.regs.sp, b.regs.pstate);
    let regs = &mut b.regs;
    let args = [regs.x[0], regs.x[1], regs.x[2], regs.x[3], regs.x[4], regs.x[5]];
    KERNEL.before_call(nr, &args);
    if fwe_kernel::timing::on() {
        mark_child_call(nr, "entered");
    }
    let began = fwe_kernel::timing::guest_call_began();
    if untraced_clone {
        let a = if nr == CLONE {
            Ok(fwe_kernel::CloneArgs::from_clone(&regs.x))
        } else {
            fwe_kernel::CloneArgs::from_clone3(regs.x[0], regs.x[1])
        };
        // A fork's child goes into the program from inside the call
        // ([`crate::process::do_fork`]); only the parent returns here.
        let r = match a.and_then(|a| a.check().map(|()| a)) {
            Ok(a) => crate::threads::do_clone(regs, a),
            Err(e) => fwe_abi::err(e),
        };
        KERNEL.finish(regs, nr, &args, r);
    } else if nr == WAIT4 {
        // It waits without the kernel lock, as the trap runs it.
        let r = crate::process::do_wait4(regs);
        KERNEL.finish(regs, nr, &args, r);
    } else if nr == WAITID {
        let r = crate::process::do_waitid(regs);
        KERNEL.finish(regs, nr, &args, r);
    } else if nr == EXIT || nr == EXIT_GROUP {
        // Told apart before the tables that pick the calls run without the
        // lock are read: a fork child's end reads none of their pages.
        KERNEL.syscall(regs);
    } else if fwe_kernel::ipcops::waits(nr) {
        // A semaphore or message queue wait: what it needs of the kernel is
        // taken under the lock, and it waits without it (a guest signal
        // ends the wait as it looks between slices).
        let ctx = kernel().as_ref().unwrap().ipc_context();
        let r = fwe_kernel::ipcops::blocking(ctx, nr, args);
        KERNEL.finish(regs, nr, &args, r);
    // SAFETY: [guest] guest pointers in `args` reference guest memory.
    } else if let Some(r) = unsafe { fwe_kernel::blocking_syscall(nr, args) } {
        KERNEL.finish(regs, nr, &args, r);
    } else {
        KERNEL.syscall(regs);
    }
    fwe_kernel::timing::guest_call_done(nr, began);
    if fwe_kernel::timing::on() {
        mark_child_call(nr, "returned");
    }
    b.ran = 1;
    // A changed mask is the host thread's now (the guest's is in force in
    // its code): a signal it unblocks that is pending is seen below. (A
    // handler's return changes the mask by its own signal, which the host
    // mask often leaves out: a fault's, one fwe's handler takes.)
    let (_, now_mask) = thread::state();
    if now_mask != mask && !host::same_host_mask(mask, now_mask) {
        apply_guest_mask();
        UNBLOCKED.with(|u| u.set(false));
    }
    // A signal from here on is seen by the gate's way out.
    b.seen = b.signals.load(SeqCst);
    let regs = &b.regs;
    let plain_return = regs.pc == site + 4
        && regs.sp == before_sp
        && regs.x[1..].iter().zip(&before_x[1..]).fold(0, |d, (a, b)| d | (a ^ b)) == 0
        && regs.pstate == before_pstate
        && {
            let (pending, mask) = thread::state();
            pending & !mask == 0
        };
    if plain_return {
        return if crate::quiesce::enter_at(b.slot) { 0 } else { 1 };
    }
    // A signal's handler returned (`rt_sigreturn`): on where its frame
    // says, every register as it left them, by translation, rather than
    // through the trap's host signal.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if nr == RT_SIGRETURN
        && thread::deliverable() == 0
        && let Some((t, g)) = crate::jit::resume(b.regs.pc)
    {
        if !crate::quiesce::enter_at(b.slot) {
            return 1;
        }
        set_guest_x18(b.regs.x[18]);
        (b.jit_t, b.jit_g) = (t, g);
        return 2;
    }
    1
}

/// The program's `ic ivau` of the line at `addr` (its stub ran it, but
/// through `x18`, `native`): the translations made from it go
/// ([`crate::jit::flushed`]).
#[inline(never)]
fn flush_line(addr: u64, native: bool) {
    let line = 4 << (crate::hwcap::CTR_EL0 & 15);
    if native {
        // Code that runs as it is might be there: the host's cache line
        // too, where it is mapped (as the instruction faults elsewhere,
        // which a stub through `x18` leaves to its translations).
        let mapped = !fwe_kernel::maps::record().areas_in(addr, addr.saturating_add(1)).is_empty();
        if mapped {
            // SAFETY: [guest] a mapped line of the program's memory.
            unsafe { crate::prepare::flush_icache(addr & !(line - 1), line) };
        }
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    crate::jit::flushed(addr);
}

/// The Rust half of the exit gate ([`crate::gate`]): take the way out of
/// a translation whose state is in `b` (its `pc` the way out), as fwe's
/// trap would. 0: it leads into a translation, which the gate enters (the
/// block says which); 1: the trap is to go on (`b.ran` set: the state in
/// the block is where the way out led, with anything pending delivered).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[unsafe(no_mangle)]
extern "C" fn fwe_exit_call(b: *mut crate::gate::Block) -> u64 {
    use std::sync::atomic::Ordering::SeqCst;
    // SAFETY: [ptr] the gate passes this thread's block, which only it uses
    // now.
    let b = unsafe { &mut *b };
    if b.slot == 0 {
        b.slot = crate::quiesce::mine_addr();
    }
    crate::quiesce::leave_at(b.slot);
    b.regs.x[18] = guest_x18();
    let into = crate::jit::gate_exit(&mut b.regs);
    b.ran = 1;
    b.seen = b.signals.load(SeqCst);
    let (pending, mask) = thread::state();
    match into {
        Some((t, g)) if pending & !mask == 0 && crate::quiesce::enter_at(b.slot) => {
            (b.jit_t, b.jit_g) = (t, g);
            0
        }
        _ => 1,
    }
}

fn guest_site(site: u64) -> u64 {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if crate::jit::in_cache(site) {
        return crate::jit::guest_pc(site).expect("a system call's site in a translation");
    }
    site
}

/// The TSD key of the guest `x18` slot (see [`crate::x18_slot`]).
fn x18_key() -> libc::pthread_key_t {
    (crate::x18_slot() / 8) as libc::pthread_key_t
}

/// The calling thread's guest `x18`. Rewritten guest code keeps `x18` in a
/// per-thread slot rather than the hardware register (which macOS clears), so
/// the slot, not the saved register, is the guest's value.
pub fn guest_x18() -> u64 {
    // SAFETY: [ffi] reading this thread's value for a key fwe created.
    unsafe { libc::pthread_getspecific(x18_key()) as u64 }
}

/// Set the calling thread's guest `x18`.
pub fn set_guest_x18(value: u64) {
    // SAFETY: [ffi] setting this thread's value for a key fwe created.
    unsafe { libc::pthread_setspecific(x18_key(), value as *const libc::c_void) };
}

/// Read the backend thread state into the kernel's register view.
fn regs_from(mc: &Mcontext) -> Regs {
    let ss = &mc.ss;
    let mut regs = Regs { sp: ss.sp, pc: ss.pc, pstate: ss.cpsr as u64, ..Regs::default() };
    regs.x[..29].copy_from_slice(&ss.x);
    regs.x[18] = guest_x18();
    regs.x[29] = ss.fp;
    regs.x[30] = ss.lr;
    regs.fp = FpRegs { v: mc.ns.v, fpsr: mc.ns.fpsr, fpcr: mc.ns.fpcr };
    regs
}

/// Write the kernel's register view back into the backend thread state.
fn regs_to(mc: &mut Mcontext, regs: &Regs) {
    let ss = &mut mc.ss;
    ss.x.copy_from_slice(&regs.x[..29]);
    set_guest_x18(regs.x[18]);
    ss.fp = regs.x[29];
    ss.lr = regs.x[30];
    ss.sp = regs.sp;
    ss.pc = regs.pc;
    ss.cpsr = regs.pstate as u32;
    mc.ns.v = regs.fp.v;
    mc.ns.fpsr = regs.fp.fpsr;
    mc.ns.fpcr = regs.fp.fpcr;
}

/// Under `--strace`, an instruction fetch that faulted, with what led
/// there: the registers (the guest's `x18` among them), the code before
/// the return address, and, where that is a call, the code it called. Code
/// is read only where the guest's mappings say it is readable, and none
/// where its address would wrap (a return address of 0, as a stub thread
/// of gVisor's has).
fn fetch_fault_report(regs: &Regs) {
    if !kernel().as_ref().is_some_and(|k| k.tracer.enabled) {
        return;
    }
    let readable = |a: u64| {
        a.checked_add(4).is_some_and(|end| {
            fwe_kernel::maps::record()
                .areas_in(a, end)
                .iter()
                .any(|p| p.value.prot & fwe_abi::mman::PROT_READ != 0)
        })
    };
    // (Read as the kernel reads guest memory: where fwe sees it.)
    let word = |a: u64| -> Option<u32> {
        readable(a).then(|| fwe_kernel::uaccess::read(a).ok()).flatten()
    };
    let dump = |from: u64, n: u64| -> String {
        (0..n)
            .map(|i| from.wrapping_add(4 * i))
            .map(|a| match word(a) {
                Some(w) => format!("{a:#x}:{w:08x}"),
                None => format!("{a:#x}:-"),
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut r = format!(
        "fetch fault at {:#x} (stub region {:?}); sp {:#x}; x18 {:#x}; regs",
        regs.pc,
        crate::prepare::stub_region(regs.pc),
        regs.sp,
        regs.x[18]
    );
    for (i, x) in regs.x.iter().enumerate() {
        r.push_str(&format!(" x{i}={x:#x}"));
    }
    // What the pc is in: the guest's mapping there, the host's
    // protections, the code fwe runs by translation, and the address
    // space's group (whose code runs by translation).
    let pc = regs.pc;
    let areas = fwe_kernel::maps::record().areas_in(pc, pc.saturating_add(4));
    match areas.first() {
        Some(a) => r.push_str(&format!(
            "; mapped {:#x}..{:#x} prot {:#x} shared {} ino {} offset {:#x}",
            a.start, a.end, a.value.prot, a.value.shared, a.value.object.ino, a.value.object.offset
        )),
        None => r.push_str("; not mapped"),
    }
    match fwe_kernel::mm::region::query(pc).filter(|h| h.start <= pc) {
        Some(h) => {
            r.push_str(&format!("; host prot {:#x} max {:#x}", h.protection, h.max_protection))
        }
        None => r.push_str("; host: none"),
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    r.push_str(&format!("; translated: {}", !crate::jit::regions_in(pc, 4).is_empty()));
    r.push_str(&format!("; group {:#x}", fwe_kernel::mmgroup::group()));
    let lr = regs.x[30];
    r.push_str(&format!("; before lr: {}", dump(lr.wrapping_sub(32), 10)));
    if let Some(w) = word(lr.wrapping_sub(4)) {
        if w & 0xfc00_0000 == 0x9400_0000 {
            let to = lr.wrapping_sub(4).wrapping_add_signed(i64::from(((w << 6) as i32) >> 4));
            r.push_str(&format!("; called {to:#x}: {}", dump(to, 48)));
        } else if w & 0xffff_fc1f == 0xd63f_0000 {
            let n = ((w >> 5) & 31) as usize;
            r.push_str(&format!("; called through x{n} = {:#x}", regs.x[n]));
        }
    }
    if let Some(k) = kernel().as_ref() {
        k.tracer.note(&r);
    }
}

/// Whether `word` is a `brk` instruction (any immediate).
fn is_brk(word: u32) -> bool {
    word & 0xffe0_001f == 0xd420_0000
}

/// Deliver what became pending while a handler ran, just before it returns
/// to guest code. A signal can arrive after the handler's own delivery and
/// before it blocks signals to return; recorded but not delivered, it would
/// otherwise wait for the thread's next system call.
fn settle(regs: &mut Regs) {
    reblock();
    if thread::deliverable() != 0 || fwe_kernel::signal::group_stop_stands() {
        // Going on in a stub (past an `mrs` emulated in one) or in a
        // translation (a way out's target): a handler's frame holds the
        // program's state, as at the instruction fwe's code stands for. A
        // stub's own state would hold a register in a scratch slot, which
        // the handler's own stubs use, and a translation might be gone
        // when the handler returns.
        to_program(regs);
        KERNEL.deliver_pending(regs);
    }
}

/// `regs` stopped in fwe's code for the program (a stub fwe prepared, a
/// translation): made the program's state, as at the instruction that code
/// stands for. Unchanged elsewhere.
fn to_program(regs: &mut Regs) {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if !prepared_to_guest(regs) && crate::jit::stands_for_program(regs.pc) {
        crate::jit::to_guest(regs);
    }
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    let _ = regs;
}

extern "C" fn on_sigtrap(sig: libc::c_int, _info: *mut libc::siginfo_t, ctx: *mut libc::c_void) {
    fwe_kernel::timing::signal(sig);
    left_guest();
    let in_guest = IN_GUEST.with(Cell::get);
    // SAFETY: [shared] the kernel passes a valid ucontext for SA_SIGINFO
    // handlers.
    let pc = unsafe { (*(*(ctx as *mut Ucontext)).uc_mcontext).ss.pc };
    // macOS's siginfo does not tell a trap from a sent SIGTRAP (both have
    // code 0), so look at the instruction. Anything but a `brk` is a trap
    // the host left pending (a thread's `brk` trapped as another signal was
    // being delivered to it, and this one came once that handler unblocked
    // signals, somewhere else), or a signal from a process fwe did not
    // start, which is taken as a fault: dropped. The `brk` traps again when
    // its thread gets back to it. fwe's own processes never send each other
    // the host's SIGTRAP: theirs goes through the mailbox, and a process's
    // own is recorded directly (`Kernel::sys_kill`).
    // SAFETY: [guest] the thread was executing at `pc`, so it is mapped.
    if !unsafe { insn(pc) }.is_some_and(is_brk) {
        fwe_kernel::timing::faulted(
            fwe_kernel::timing::Fault::Sent,
            fwe_kernel::timing::call_began(),
        );
        return;
    }
    // SAFETY: [shared] the kernel passes a valid ucontext for SA_SIGINFO
    // handlers.
    let mc = unsafe { &mut *(*(ctx as *mut Ucontext)).uc_mcontext };
    // The exit gate's trap: the state the way out led to is in the block.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    // SAFETY: [guest] the thread was executing at `pc`, so it is mapped.
    if crate::gate::in_gate(pc) && unsafe { insn(pc) } == Some(crate::gate::EXIT_GATE_TRAP) {
        fwe_kernel::timing::trapped(fwe_kernel::timing::Trap::ExitGate);
        let b = crate::gate::block().expect("the exit gate's thread has a block");
        let mut regs = b.regs;
        b.active.store(0, std::sync::atomic::Ordering::SeqCst);
        let _host = HostCode::enter_blocked();
        settle(&mut regs);
        regs_to(mc, &regs);
        // SAFETY: [shared] `ctx` is this handler's ucontext.
        unsafe { resume_guest(ctx) };
        return;
    }
    // A site no stub space reaches, or its out-of-line stub's end.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    // SAFETY: [guest] the thread was executing at `pc`, so it is mapped.
    if let Some(w @ (crate::rewrite::SITE_TRAP | crate::rewrite::SITE_RETURN)) = unsafe { insn(pc) }
        && site_trap(ctx, pc, w)
    {
        return;
    }
    // The gate's trap: the guest's state is in this thread's block.
    // SAFETY: [guest] the thread was executing at `pc`, so it is mapped.
    let from_gate = crate::gate::in_gate(pc) && unsafe { insn(pc) } == Some(crate::gate::GATE_TRAP);
    if from_gate {
        let b = crate::gate::block().expect("the gate's thread has a block");
        let mut regs = b.regs;
        let ran = b.ran != 0;
        fwe_kernel::timing::trapped(if ran {
            fwe_kernel::timing::Trap::GateRan
        } else {
            fwe_kernel::timing::Trap::Gate
        });
        b.active.store(0, std::sync::atomic::Ordering::SeqCst);
        if ran {
            // The call ran: what is pending is delivered, and the guest
            // goes on where the call left it.
            let _host = HostCode::enter_blocked();
            settle(&mut regs);
            regs_to(mc, &regs);
            // SAFETY: [shared] `ctx` is this handler's ucontext.
            unsafe { resume_guest(ctx) };
            return;
        }
        // As if the guest had trapped at its system call.
        regs_to(mc, &regs);
    }
    if !from_gate {
        fwe_kernel::timing::trapped(fwe_kernel::timing::Trap::Call);
    }
    syscall_trap(ctx, in_guest, from_gate);
}

/// The trap `w` at `pc`: a site no stub space reaches
/// ([`crate::rewrite::SITE_TRAP`]), carried out here or sent to its
/// out-of-line stub, or that stub's end ([`crate::rewrite::SITE_RETURN`]),
/// gone on past its site, the guest resumed; false, nothing done, for a
/// `brk` of the program's own with that immediate. `ctx` is the handler's
/// ucontext.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn site_trap(ctx: *mut libc::c_void, pc: u64, w: u32) -> bool {
    use crate::prepare::{stub_slot, trapped_site, trapped_stub_site};
    // The site, and what carries it out: past it (its stub's end), its
    // stub, or the handler (a stub of 0).
    let (site, to) = if w == crate::rewrite::SITE_RETURN {
        let Some(at) = stub_slot(pc).and_then(|(stub, _)| trapped_stub_site(stub)) else {
            return false;
        };
        fwe_kernel::timing::trapped(fwe_kernel::timing::Trap::SiteReturn);
        (None, at + 4)
    } else {
        let Some((site, stub)) = trapped_site(pc) else { return false };
        fwe_kernel::timing::trapped(fwe_kernel::timing::Trap::Site);
        ((stub == 0).then_some(site), stub)
    };
    // SAFETY: [shared] the kernel passes a valid ucontext for SA_SIGINFO
    // handlers.
    let mc = unsafe { &mut *(*(ctx as *mut Ucontext)).uc_mcontext };
    let _host = HostCode::enter_blocked();
    let mut regs = regs_from(mc);
    regs.pc = to;
    if let Some(site) = site {
        let key = (crate::thread_pointer_slot() / 8) as libc::pthread_key_t;
        // SAFETY: [ffi] `key` is the process-wide key fwe allocated for the
        // thread pointer's slot.
        let tp = unsafe { libc::pthread_getspecific(key) } as u64;
        let (to, set) = crate::rewrite::carry_out(site, pc, &mut regs.x, tp)
            .expect("a site made a trap is carried out from it");
        if let Some(tp) = set {
            // SAFETY: [ffi] as above.
            unsafe { libc::pthread_setspecific(key, tp as *const libc::c_void) };
        }
        regs.pc = to;
    }
    settle(&mut regs);
    regs_to(mc, &regs);
    // SAFETY: [shared] `ctx` is this handler's ucontext.
    unsafe { resume_guest(ctx) };
    true
}

/// The guest at a system call, its state in `ctx` with `pc` on the call's
/// site: run it, as `on_sigtrap` does for its trap. `known`: the site is a
/// system call's whatever its instruction (the gate's, or its stub's);
/// otherwise a `brk` that is not fwe's trap is the guest's own, and
/// `in_guest` says whether guest code ran it.
fn syscall_trap(ctx: *mut libc::c_void, in_guest: bool, known: bool) {
    // SAFETY: [shared] the kernel passes a valid ucontext for SA_SIGINFO
    // handlers.
    let mc = unsafe { &mut *(*(ctx as *mut Ucontext)).uc_mcontext };
    // A system call that cannot wait runs with signals still blocked,
    // unless a tracer or a seccomp filter can make it wait.
    let quick = never_waits(mc.ss.x[8])
        && fwe_kernel::seccomp::mode() == 0
        && !fwe_kernel::ptrace::stops_at_syscalls();
    let _host = if quick { HostCode::enter_blocked() } else { HostCode::enter() };
    // The saved pc is the trapping instruction for `brk`.
    // SAFETY: [guest] the guest was executing at `pc`, so it is mapped.
    if !known && unsafe { insn(mc.ss.pc) } != Some(TRAP) {
        // Not one of our system call traps: a guest `brk` is a SIGTRAP for
        // the guest; one in fwe's own code is fatal.
        if in_guest {
            let mut regs = regs_from(mc);
            // In a translation: the trap is at the program's own `brk`,
            // with its registers as there.
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            if crate::jit::in_cache(regs.pc) {
                crate::jit::to_guest(&mut regs);
            }
            let addr = regs.pc;
            let delivered = KERNEL.deliver_fault(&mut regs, fwe_abi::signal::SIGTRAP, addr, None);
            if delivered {
                settle(&mut regs);
                regs_to(mc, &regs);
                // SAFETY: [shared] `ctx` is this handler's ucontext.
                unsafe { resume_guest(ctx) };
                return;
            }
        }
        restore_default(libc::SIGTRAP);
        return;
    }
    let mut regs = regs_from(mc);
    regs.pc = guest_site(regs.pc);
    if kernel().is_none() {
        report("fwe: system call before the kernel was initialized\n");
        fwe_kernel::host::sys::_exit(127)
    }
    reroute_parked(thread::mask(), || false);
    // A traced process stopping at system calls: the entry's stop, where
    // the tracer can change the registers.
    let syscall_stops = fwe_kernel::ptrace::stops_at_syscalls();
    if syscall_stops {
        KERNEL.syscall_stop(&mut regs, true);
    }
    let mut nr = regs.x[8];
    let mut args = [regs.x[0], regs.x[1], regs.x[2], regs.x[3], regs.x[4], regs.x[5]];
    // The process's seccomp filters decide first, for every call.
    if fwe_kernel::seccomp::mode() != 0 {
        let mut action = fwe_kernel::seccomp::check(nr, &args, fwe_kernel::SvcSite(regs.pc));
        // A tracer's turn (`SECCOMP_RET_TRACE`): the call as it leaves it.
        if let fwe_kernel::seccomp::Action::Trace(data) = action {
            action = KERNEL.seccomp_trace(&mut regs, data);
            nr = regs.x[8];
            args = [regs.x[0], regs.x[1], regs.x[2], regs.x[3], regs.x[4], regs.x[5]];
        }
        if action == fwe_kernel::seccomp::Action::KillThread
            && fwe_kernel::thread::live_threads() > 1
        {
            // The thread ends without the kernel lock, as `exit` does.
            fwe_kernel::thread_exit_cleanup();
            crate::exit_current_thread(128 + fwe_abi::signal::SIGSYS as i32, false);
        }
        if action != fwe_kernel::seccomp::Action::Allow {
            kernel().as_mut().unwrap().seccomp_refuse(&mut regs, nr, &args, action);
            KERNEL.deliver_pending(&mut regs);
            settle(&mut regs);
            regs_to(mc, &regs);
            // SAFETY: [shared] `ctx` is this handler's ucontext.
            unsafe { resume_guest(ctx) };
            return;
        }
    }

    // `clone` and the blocking system calls run without holding the kernel
    // lock, so a blocked or spawning thread does not stall the others; the
    // kernel is then locked only briefly to record the result and deliver a
    // pending signal.
    if nr == fwe_abi::nr::EXIT {
        // A thread exits without the kernel lock: pthread_exit never returns,
        // so a held lock would never be released.
        fwe_kernel::thread_exit_cleanup();
        crate::exit_current_thread(regs.x[0] as i32, false);
    }
    if nr == fwe_abi::nr::EXECVE || nr == fwe_abi::nr::EXECVEAT {
        // On success this enters the new program and never returns; on
        // failure it reports an errno the guest can handle.
        let r = if nr == fwe_abi::nr::EXECVE {
            crate::process::do_execve(&regs)
        } else {
            crate::process::do_execveat(&regs)
        };
        match r {
            // Return from the handler into the new program, which also
            // leaves the signal stack and restores the guest's mask; a
            // traced process stops there first.
            Ok(new) => {
                regs = new;
                KERNEL.exec_stops(&mut regs);
            }
            Err(r) => {
                kernel().as_mut().unwrap().complete_syscall(&mut regs, nr, &args, r);
                KERNEL.deliver_pending(&mut regs);
            }
        }
        settle(&mut regs);
        regs_to(mc, &regs);
        // SAFETY: [shared] `ctx` is this handler's ucontext.
        unsafe { resume_guest(ctx) };
        return;
    }
    KERNEL.before_call(nr, &args);
    let began = fwe_kernel::timing::guest_call_began();
    if nr == fwe_abi::nr::CLONE || nr == fwe_abi::nr::CLONE3 {
        let a = if nr == fwe_abi::nr::CLONE {
            Ok(fwe_kernel::CloneArgs::from_clone(&regs.x))
        } else {
            fwe_kernel::CloneArgs::from_clone3(regs.x[0], regs.x[1])
        };
        let mut event = None;
        let r = match a.and_then(|a| a.check().map(|()| a)) {
            Ok(a) => {
                // A traced parent whose tracer follows its children.
                event = fwe_kernel::ptrace::fork_event(a.flags).map(|e| (e, a.flags));
                let r = crate::threads::do_clone(&regs, a);
                fwe_kernel::ptrace::fork_done();
                r
            }
            Err(e) => fwe_abi::err(e),
        };
        let mut guard = kernel();
        let k = guard.as_mut().unwrap();
        // A `CLONE_PIDFD` descriptor, in a table shared with other
        // processes ([`fwe_kernel::fdgroup`]).
        let r = if fwe_kernel::fdgroup::active() { k.fds_after(nr, &args, r) } else { r };
        k.complete_syscall(&mut regs, nr, &args, r);
        drop(guard);
        // The parent's event stop, the child's pid its message, before
        // what is pending is delivered, as Linux's in the call.
        if r > 0
            && let Some((e, flags)) = event
        {
            KERNEL.clone_stops(&mut regs, e, r as u64, flags & fwe_abi::clone::CLONE_VFORK != 0);
        }
        KERNEL.deliver_pending(&mut regs);
    } else if nr == fwe_abi::nr::WAIT4 {
        // wait4 blocks; run it without the kernel lock.
        let r = crate::process::do_wait4(&regs);
        KERNEL.finish(&mut regs, nr, &args, r);
    } else if nr == fwe_abi::nr::WAITID {
        let r = crate::process::do_waitid(&regs);
        KERNEL.finish(&mut regs, nr, &args, r);
    } else if nr == fwe_abi::nr::PIDFD_GETFD {
        // The target is asked for its descriptor without the kernel lock.
        let req = kernel().as_ref().unwrap().getfd_request(args[0], args[1], args[2]);
        let r = fwe_kernel::pidfd::getfd(req);
        KERNEL.finish(&mut regs, nr, &args, r);
    } else if fwe_kernel::ipcops::waits(nr) {
        // A semaphore or message queue wait: what it needs of the kernel is
        // taken under the lock, and it waits without it.
        let ctx = kernel().as_ref().unwrap().ipc_context();
        let r = fwe_kernel::ipcops::blocking(ctx, nr, args);
        KERNEL.finish(&mut regs, nr, &args, r);
    } else if nr == fwe_abi::nr::RT_SIGTIMEDWAIT {
        // The awaited signals are caught on the host while the call waits,
        // without the kernel lock.
        // A bad set is reported by the call itself.
        let want: u64 = fwe_kernel::uaccess::read(args[0]).unwrap_or(0);
        kernel().as_mut().unwrap().catch_for_wait(want);
        // SAFETY: [guest] guest pointers in `args` reference guest memory.
        let r = unsafe { fwe_kernel::signal::sigtimedwait(args[0], args[1], args[2], args[3]) };
        {
            let mut guard = kernel();
            let k = guard.as_mut().unwrap();
            k.end_wait(want);
            k.complete_syscall(&mut regs, nr, &args, r);
        }
        KERNEL.deliver_pending(&mut regs);
    } else if let Some(r) = {
        // SAFETY: [guest] guest pointers in `args` reference guest memory.
        unsafe { fwe_kernel::blocking_syscall(nr, args) }
    } {
        KERNEL.finish(&mut regs, nr, &args, r);
    } else {
        KERNEL.syscall(&mut regs);
    }
    fwe_kernel::timing::guest_call_done(nr, began);
    // The exit's stop, its result in `x0`.
    if syscall_stops {
        KERNEL.syscall_stop(&mut regs, false);
    }
    settle(&mut regs);
    regs_to(mc, &regs);
    // SAFETY: [shared] `ctx` is this handler's ucontext.
    unsafe { resume_guest(ctx) };
}

/// The host handler for every signal the guest catches (and for the wake
/// signal). It records the signal pending against this thread; if it
/// interrupted guest code, it delivers it now, as Linux does on the way back
/// to user space. Otherwise fwe was running a system call for this thread,
/// and the signal is delivered when that call returns — a blocking call was
/// interrupted by it.
extern "C" fn on_async(sig: libc::c_int, info: *mut libc::siginfo_t, ctx: *mut libc::c_void) {
    fwe_kernel::timing::signal(sig);
    // SAFETY: [shared] `info` is valid for SA_SIGINFO handlers.
    let sent = || unsafe { host::signal_info(sig, info) };
    take_async(sig, sent, ctx, guest_interrupted(ctx));
}

/// Whether a guest's `SIGKILL` is taken as the guest's own signal
/// ([`on_kill_relay`]): from the moment a guest thread enters the program
/// ([`prepare_guest_entry`]) until the process hands itself over to a
/// fresh fwe ([`kill_at_once`]).
static TAKES_KILL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// From now on a guest's `SIGKILL` ends this process at once
/// ([`on_kill_relay`]): it hands itself over to a fresh fwe (an
/// `execve`'s, a move's), which would not carry one that came meanwhile.
/// Whether one came before, which the caller then takes.
pub fn kill_at_once() -> bool {
    TAKES_KILL.store(false, std::sync::atomic::Ordering::SeqCst);
    thread::pending() & 1 << (fwe_abi::signal::SIGKILL - 1) != 0
}

/// The hand-over [`kill_at_once`] was for failed: a guest's `SIGKILL` is
/// taken as the guest's own again.
pub fn takes_kill() {
    TAKES_KILL.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// A guest's `SIGKILL`, relayed by the fwe process that sent it
/// ([`host::KILL_RELAY`]): taken as the guest's own signal, pending for
/// the process, as Linux takes it ([`take_async`]). The first thread to
/// come to it (this one, if it interrupted guest code; else as its call
/// ends; the others woken) ends the process as Linux ends a killed one:
/// the other threads held out of the program's code, the robust futexes
/// they hold released, its accounting record written
/// ([`crate::end_of_signal`]). Before a guest thread has entered the
/// program, in a fork child not yet set up, and once the process hands
/// itself over to a fresh fwe ([`kill_at_once`]), it ends at once instead
/// ([`fwe_kernel::procstore::kill_holding_nothing`]), as it did before the
/// backend's handlers were installed ([`crate::install_kill_relay`]).
/// The host's own `SIGINFO` (Ctrl-T), which leaves no note, is no kill
/// and is dropped. The protocol is verify/tla/ProcessEnd.tla's.
extern "C" fn on_kill_relay(sig: libc::c_int, info: *mut libc::siginfo_t, ctx: *mut libc::c_void) {
    let relayed = host::kill_relayed();
    let takes = TAKES_KILL.load(std::sync::atomic::Ordering::SeqCst) && !in_fork_child();
    let in_guest = guest_interrupted(ctx);
    fwe_kernel::trace::note_raw(&[
        ("kill relay landed: noted ", i64::from(relayed)),
        (", taken as the guest's ", i64::from(takes)),
        (", in the program's code ", i64::from(in_guest)),
    ]);
    if !relayed {
        return;
    }
    if !takes {
        fwe_kernel::procstore::kill_holding_nothing();
        return;
    }
    fwe_kernel::timing::signal(sig);
    // SAFETY: [shared] `info` is valid for SA_SIGINFO handlers.
    let sent = || unsafe { host::signal_info(sig, info) };
    take_async(sig, sent, ctx, in_guest);
}

/// The body of [`on_async`], also used for a fault signal that was sent
/// rather than raised by an instruction, and for a guest's `SIGKILL`
/// ([`on_kill_relay`]). `sent` gives the signal's Linux `siginfo`.
fn take_async(
    sig: libc::c_int,
    sent: impl Fn() -> thread::SigInfo,
    ctx: *mut libc::c_void,
    in_guest: bool,
) {
    if sig == libc::SIGXCPU && !fwe_kernel::rlimits::cpu_signal() {
        // Past the hard CPU limit: the process ends.
        return;
    }
    // A wait this thread is about to begin, or is in, ends for it.
    thread::poke_wait();
    let record = || {
        if sig == host::WAKE_SIGNAL {
            // Signals the host lacks, queued by another process.
            fwe_kernel::signal::take_notes();
        } else if sig == host::KILL_RELAY {
            // A guest's SIGKILL ([`on_kill_relay`]): the process's.
            thread::post_kill(sent());
        } else {
            let info = sent();
            let lsig = host::signal_to_linux(sig);
            // A stop signal from the host (its terminal's), or one fwe sends
            // as the host's, is pending as of now.
            if fwe_kernel::signal::stops(lsig) {
                fwe_kernel::signal::stop_sent_now();
            }
            // The host's SIGCONT is the guest's only from outside fwe.
            if lsig == fwe_abi::signal::SIGCONT && !fwe_kernel::signal::host_continued(info.pid) {
                return;
            }
            // The end of the process that started a move's keeper.
            if lsig == fwe_abi::signal::SIGCHLD
                && fwe_kernel::moving::is_dropped_child_signal(info.pid)
            {
                return;
            }
            if in_fork_child() {
                // Kept until the child forgets its parent's signals.
                keep_early(lsig, info);
            } else if REROUTING.with(Cell::get) {
                fwe_kernel::trace::note_raw(&[
                    ("a parked signal rerouted: ", lsig as i64),
                    (" from pid ", i64::from(info.pid)),
                    (", code ", i64::from(info.code)),
                ]);
                thread::post_process(lsig, info);
            } else {
                thread::post_landed(lsig, info);
            }
        }
    };
    if !in_guest {
        // fwe's own code was interrupted (a system call being made for the
        // guest, which delivers what is pending as it ends): the signal is
        // only recorded, under the handler's mask, which blocks every
        // signal. Entering `HostCode` would apply the guest's mask and let
        // signals nest in this handler without bound, each frame further
        // down the thread's signal stack until the host cannot deliver one
        // and ends the process. That code might be in the host allocator.
        let _no_allocation = host::NoAllocation::enter();
        record();
        if thread::foreign() {
            // A thread a host library made (the Mac's Vulkan driver's,
            // started in a guest's call, its mask the guest's): the signal
            // is the process's (posted above), for the guest's threads to
            // take, woken; and this thread takes no more, the host's own
            // mask on it, which the handler's return sets, blocking all.
            thread::wake_others(host::WAKE_SIGNAL);
            // SAFETY: [shared] the kernel passes a valid ucontext for
            // SA_SIGINFO handlers.
            unsafe { (*(ctx as *mut Ucontext)).uc_sigmask = !0 };
            return;
        }
        // A system call made through the gate delivers it as it ends; one
        // on its way out starts that again, to look for it.
        crate::gate::note_signal();
        // SAFETY: [shared] the kernel passes a valid ucontext for SA_SIGINFO
        // handlers.
        let ss = unsafe { &mut (*(*(ctx as *mut Ucontext)).uc_mcontext).ss };
        if let Some(to) = crate::gate::rewind(ss.pc) {
            ss.pc = to;
        }
        return;
    }
    let _host = HostCode::enter();
    record();
    // Guest code holds none of fwe's locks, so taking the kernel lock here
    // cannot deadlock against this thread.
    if kernel().is_none() {
        return;
    }
    // SAFETY: [shared] the kernel passes a valid ucontext for SA_SIGINFO
    // handlers.
    let mc = unsafe { &mut *(*(ctx as *mut Ucontext)).uc_mcontext };
    // An entry into guest code under way finishes here, the signal
    // delivered into the guest's registers, not fwe's.
    let mut regs = finish_entry(mc).unwrap_or_else(|| regs_from(mc));
    // In a stub, or a translation: the guest's state as at the instruction
    // it stands for, which is what a tracer, a handler's frame or a core
    // sees.
    to_program(&mut regs);
    KERNEL.deliver_pending(&mut regs);
    settle(&mut regs);
    regs_to(mc, &regs);
    // SAFETY: [shared] `ctx` is this handler's ucontext.
    unsafe { resume_guest(ctx) };
}

/// The `T` at host address `addr`, or `None` where nothing readable is,
/// read through the host's copy of this task's memory, which reports a hole
/// rather than fault. Async-signal-safe.
pub(crate) fn read_host<T: Copy + Default>(addr: u64) -> Option<T> {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn mach_vm_read_overwrite(
                task: u32,
                a: u64,
                size: u64,
                data: u64,
                out: *mut u64,
            ) -> i32;
            static mach_task_self_: u32;
        }
        let mut v = T::default();
        let size = std::mem::size_of::<T>() as u64;
        let mut out = 0u64;
        // SAFETY: [ffi] copying `size` bytes into `v`, which has room for them.
        let r = unsafe {
            mach_vm_read_overwrite(mach_task_self_, addr, size, &mut v as *mut T as u64, &mut out)
        };
        (r == 0 && out == size).then_some(v)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = addr;
        None
    }
}

/// `regs` stopped in a stub fwe prepared: the program's state, as at its
/// site or past it ([`crate::prepare::stub_to_guest`]). `false` if
/// `regs.pc` is in none.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn prepared_to_guest(regs: &mut Regs) -> bool {
    match crate::prepare::stub_to_guest(regs.pc, &mut regs.x) {
        Some(pc) => {
            regs.pc = pc;
            true
        }
        None => false,
    }
}

/// A fault on an access through `x18` (fwe's TSD base, which the host
/// zeroed when it last entered the kernel): its group starts again from
/// its `mrs x18` ([`crate::rewrite::TSD18`]), or from the branch that
/// replaced it in a way out linked meanwhile ([`crate::rewrite::restart_at`]),
/// or the gate from its start ([`crate::gate::restart`]). True if so.
/// Async-signal-safe.
fn x18_restart(ss: &mut ThreadState, addr: u64) -> bool {
    if addr >= 1 << 32 {
        return false;
    }
    if let Some(to) = crate::gate::restart(ss.pc) {
        ss.pc = to;
        return true;
    }
    // Through a zeroed `x18`, a group's access lands at its slot's offset:
    // any other address (a null pointer's, a JIT's null checks) is no
    // such access, told without reading the code.
    if !crate::is_tsd_slot(addr) {
        return false;
    }
    match crate::rewrite::restart_at(read_host::<u32>, ss.pc, crate::jit::in_cache(ss.pc)) {
        Some(to) => {
            ss.pc = to;
            true
        }
        None => false,
    }
}

/// Set the host disposition of relayed Linux signal `sig`.
pub fn set_host_signal(sig: u64, how: fwe_kernel::HostSignal) {
    let Some(h) = host::signal_to_host(sig) else { return };
    // SAFETY: [ffi] installing a fully initialized sigaction.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        libc::sigfillset(&mut sa.sa_mask);
        match how {
            fwe_kernel::HostSignal::Default => sa.sa_sigaction = libc::SIG_DFL,
            fwe_kernel::HostSignal::Ignore => sa.sa_sigaction = libc::SIG_IGN,
            fwe_kernel::HostSignal::Catch { flags, restart } => {
                sa.sa_sigaction = on_async as *const () as usize;
                sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
                if restart {
                    sa.sa_flags |= libc::SA_RESTART;
                }
                if sig == fwe_abi::signal::SIGCHLD {
                    if flags & fwe_abi::signal::SA_NOCLDSTOP != 0 {
                        sa.sa_flags |= libc::SA_NOCLDSTOP;
                    }
                    if flags & fwe_abi::signal::SA_NOCLDWAIT != 0 {
                        sa.sa_flags |= libc::SA_NOCLDWAIT;
                    }
                }
            }
        }
        libc::sigaction(h, &sa, std::ptr::null_mut());
    }
}

/// The Linux signal number for a host synchronous fault.
fn fault_signal(host: libc::c_int) -> u64 {
    use fwe_abi::signal::*;
    match host {
        libc::SIGSEGV => SIGSEGV,
        libc::SIGBUS => SIGBUS,
        libc::SIGILL => SIGILL,
        libc::SIGFPE => SIGFPE,
        libc::SIGTRAP => SIGTRAP,
        _ => SIGSEGV,
    }
}

/// The Linux signal of host fault `host`, whose access the page's
/// protection allowed (`allowed`, read once for the fault) or not: macOS
/// reports an access the protection forbids, on some mappings, as
/// `SIGBUS`, which Linux reports as `SIGSEGV` (keeping `SIGBUS` for memory
/// past a mapped file's end, whose protection allows the access).
fn linux_fault_signal(host: libc::c_int, allowed: bool) -> u64 {
    if host == libc::SIGBUS && !allowed {
        return fwe_abi::signal::SIGSEGV;
    }
    fault_signal(host)
}

/// Whether the host's protection of the page at `addr` allows the access
/// whose syndrome is `esr`. Below the lowest address the host lets a
/// process map (a null pointer's access, as a JIT's implicit null checks
/// make), nothing is mapped, and the host is not asked.
fn allowed_now(addr: u64, esr: u32) -> bool {
    if addr < crate::loader::host_min_address() {
        return false;
    }
    let Some(r) = fwe_kernel::mm::region::query(addr).filter(|r| r.start <= addr) else {
        return false;
    };
    let needed = if (esr >> 26) & 0x3f == ESR_EC_INSTRUCTION_ABORT_LOWER {
        libc::PROT_EXEC
    } else if esr & (1 << 6) != 0 {
        libc::PROT_WRITE
    } else {
        libc::PROT_READ
    };
    r.protection & needed == needed
}

thread_local! {
    /// The address of the fault this thread last tried again as allowed,
    /// and [`fwe_kernel::mm::protection_changes`] then.
    static RETRIED: Cell<(u64, u64)> = const { Cell::new((0, u64::MAX)) };
}

/// A fault at `addr` that the page allows now is tried again, unless it is
/// the one this thread last tried again and no mapping or protection has
/// changed since.
fn stale_fault(addr: u64) -> bool {
    let now = (addr, fwe_kernel::mm::protection_changes());
    RETRIED.with(|r| r.replace(now)) != now
}

/// The `ESR_EL1` exception class of an instruction fetch fault at EL0.
const ESR_EC_INSTRUCTION_ABORT_LOWER: u32 = 0x20;

/// The pid of a process forking, from before its host `fork` until its
/// child is set up (in the child) or the fork has returned (in the
/// parent); 0 otherwise.
/// For `FWE_TIMING`: how many of a fork child's first system calls
/// through the gate were marked ([`mark_child_call`]); none are marked
/// in a process no fork made.
static CHILD_CALLS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(u32::MAX);

/// How many of a fork child's first system calls [`mark_child_call`]
/// marks.
const CHILD_CALLS_MARKED: u32 = 8;

/// For `FWE_TIMING`, in a fork child: its first system calls through the
/// gate marked as each is `entered` and `returned`, so that its steps show
/// the guest's run between them.
pub fn mark_child_calls() {
    CHILD_CALLS.store(0, std::sync::atomic::Ordering::Relaxed);
}

/// For `FWE_TIMING`: system call `nr` `what` (entered, returned), marked
/// if it is one of a fork child's first ([`mark_child_calls`]).
#[cold]
#[inline(never)]
fn mark_child_call(nr: u64, what: &str) {
    use std::io::Write;
    use std::sync::atomic::Ordering::Relaxed;
    let n = CHILD_CALLS.load(Relaxed);
    if n >= CHILD_CALLS_MARKED * 2 {
        return;
    }
    CHILD_CALLS.store(n + 1, Relaxed);
    // Made on the stack, as a mark is: no page written but the mark's.
    let mut name = [0u8; 64];
    let mut at = std::io::Cursor::new(&mut name[..]);
    let call = fwe_abi::syscall_name(nr).unwrap_or("another");
    let _ = write!(at, "fork child: {call} {what}");
    let len = at.position() as usize;
    fwe_kernel::timing::mark(
        std::str::from_utf8(&name[..len]).unwrap_or("fork child: a system call"),
    );
}

pub static FORKING: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// A signal another process sent a fork child before it was set up (one
/// of those not held across the host `fork`, [`FORKING`]): the Linux
/// signal (0: none), then what it carries.
/// The signals a fork child was sent before it was set up
/// ([`keep_early`]): each slot's signal (0: free), then its sender, code
/// and status, and value.
static EARLY: [[std::sync::atomic::AtomicU64; 4]; 4] =
    [const { [const { std::sync::atomic::AtomicU64::new(0) }; 4] }; 4];

/// Whether this is a fork child not yet set up, whose pending signals are
/// still to be forgotten as its parent's. Async-signal-safe.
fn in_fork_child() -> bool {
    let forking = FORKING.load(std::sync::atomic::Ordering::SeqCst);
    forking != 0 && forking != host::pid_now().get()
}

/// Keep Linux signal `sig`, carrying `info`, for [`post_early`], in a free
/// slot (a fifth one is not kept: the child is not yet set up for long).
/// Async-signal-safe.
fn keep_early(sig: u64, info: thread::SigInfo) {
    use std::sync::atomic::Ordering::SeqCst;
    for [s, from, code, value] in &EARLY {
        if s.compare_exchange(0, u64::MAX, SeqCst, SeqCst).is_ok() {
            from.store(u64::from(info.pid as u32) | u64::from(info.uid) << 32, SeqCst);
            code.store(u64::from(info.code as u32) | u64::from(info.status as u32) << 32, SeqCst);
            value.store(info.value, SeqCst);
            s.store(sig, SeqCst);
            return;
        }
    }
}

/// In a fork child, set up: post the signals it was sent before it was
/// ([`keep_early`]), as the process's.
pub fn post_early() {
    use std::sync::atomic::Ordering::SeqCst;
    FORKING.store(0, SeqCst);
    for [s, from, code, value] in &EARLY {
        let sig = s.load(SeqCst);
        if sig == 0 || sig == u64::MAX {
            continue;
        }
        s.store(0, SeqCst);
        let (from, code) = (from.load(SeqCst), code.load(SeqCst));
        let info = thread::SigInfo {
            code: code as u32 as i32,
            pid: from as u32 as i32,
            uid: (from >> 32) as u32,
            status: (code >> 32) as u32 as i32,
            value: value.load(SeqCst),
            poll: None,
        };
        thread::post_process(sig, info);
    }
}

/// The bytes `DC ZVA` zeroes (`DCZID_EL0`'s block size on Apple's
/// processors: 4-byte words, 2 to the 4th).
const ZVA_BLOCK: u64 = 64;

/// ESR's exception classes for a misaligned `pc` and `sp`.
const ESR_EC_PC_ALIGNMENT: u32 = 0x22;
const ESR_EC_SP_ALIGNMENT: u32 = 0x26;

extern "C" fn on_fault(sig: libc::c_int, info: *mut libc::siginfo_t, ctx: *mut libc::c_void) {
    let began = fwe_kernel::timing::call_began();
    fwe_kernel::timing::signal(sig);
    // A process that sends itself one of these signals has it emulated (see
    // `Kernel::sys_kill`), so here it is a fault, or a signal sent by
    // another process, which macOS's siginfo does not tell apart (it gives
    // a sent one the thread's last fault). Another fwe process leaves a
    // note before it sends one ([`fwe_kernel::signote`]): that one is a
    // signal for the guest, whatever this thread was running. (A genuine
    // fault that coincides with a note faults again, without one.)
    if let Some(note) = fwe_kernel::signote::take(sig) {
        fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::Sent, began);
        let lsig = host::signal_to_linux(sig);
        take_async(sig, || host::sent_info(lsig, note), ctx, guest_interrupted(ctx));
        return;
    }
    // A fault signal whose syndrome is no abort of the instruction it
    // interrupts was left pending by the host: a thread's instruction
    // faulted as another signal was being delivered to it, and this one
    // came once the handler unblocked signals, somewhere else (in fwe's
    // code, or the guest's handler). The instruction runs again when its
    // thread gets back to it, and faults again if it still does, as if the
    // other signal had come just before it. One another process sent is a
    // signal for the guest.
    if matches!(sig, libc::SIGSEGV | libc::SIGBUS) {
        // SAFETY: [shared] the kernel passes a valid ucontext for SA_SIGINFO
        // handlers.
        let esr = unsafe { (*(*(ctx as *mut Ucontext)).uc_mcontext).es.esr };
        if !matches!((esr >> 26) & 0x3f, 0x20 | 0x21 | 0x22 | 0x24 | 0x25 | 0x26) {
            fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::Sent, began);
            // SAFETY: [shared] `info` is valid for SA_SIGINFO handlers.
            if unsafe { (*info).si_code } > 0 && unsafe { (*info).si_code } < 0x10000 {
                return;
            }
            // SAFETY: [shared] `info` is valid for SA_SIGINFO handlers.
            take_async(
                sig,
                || unsafe { host::signal_info(sig, info) },
                ctx,
                guest_interrupted(ctx),
            );
            return;
        }
    }
    // An access through `x18` that the host zeroed meanwhile: its group
    // runs again (in a stub, a translation or the gate).
    if matches!(sig, libc::SIGSEGV | libc::SIGBUS) {
        // SAFETY: [shared] the kernel passes a valid ucontext for SA_SIGINFO
        // handlers; `info` is valid for them.
        let (ss, addr) =
            unsafe { (&mut (*(*(ctx as *mut Ucontext)).uc_mcontext).ss, (*info).si_addr() as u64) };
        if x18_restart(ss, addr) {
            fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::X18, began);
            return;
        }
    }
    let in_guest = guest_interrupted(ctx);
    if in_guest {
        // SAFETY: [shared] the kernel passes a valid ucontext for SA_SIGINFO
        // handlers.
        let ss = unsafe { &mut (*(*(ctx as *mut Ucontext)).uc_mcontext).ss };
        // The first run of a page of code whose preparation was left until
        // it runs: finished, and the guest runs on. Out of guest code while
        // it is (it allocates and takes a lock): a fork waits for it, never
        // suspends it holding them.
        // SAFETY: [shared] `info` is valid for SA_SIGINFO handlers.
        let addr = unsafe { (*info).si_addr() } as u64;
        let finished = {
            let _host = HostCode::enter_blocked();
            fwe_kernel::lazycode::fault(ss.pc, addr)
        };
        if finished {
            fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::FirstRun, began);
            return;
        }
    }
    if !in_guest {
        // SAFETY: [shared] the kernel passes a valid ucontext for SA_SIGINFO
        // handlers.
        let ss = unsafe { &mut (*(*(ctx as *mut Ucontext)).uc_mcontext).ss };
        if let Some(resume) = fwe_kernel::uaccess::fixup(ss.pc) {
            // A guest pointer the kernel was copying through was bad: the
            // copy reports EFAULT.
            ss.pc = resume;
            fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::Copy, began);
            return;
        }
        // Anywhere else in fwe's own code (the kernel lock might be held):
        // fatal, reported without allocating (the allocator might be held).
        let (pc, fp, lr) = (ss.pc, ss.fp, ss.lr);
        // SAFETY: [shared] `info` is valid for SA_SIGINFO handlers, and the
        // kernel passes a valid ucontext for them.
        let (addr, esr) =
            unsafe { ((*info).si_addr() as u64, (*(*(ctx as *mut Ucontext)).uc_mcontext).es.esr) };
        let mut line = Line::new();
        let _ = std::fmt::Write::write_fmt(
            &mut line,
            format_args!(
                "fwe: signal {sig} in fwe's own code at pc {pc:#x}, address {addr:#x}, esr {esr:#x}\n"
            ),
        );
        report(line.as_str());
        report_frames(pc, lr, fp);
        end_by_fault(sig);
        return;
    }
    // What follows waits for nothing but a tracer: it runs with the other
    // signals blocked, as the handler was entered, and one that arrives
    // meanwhile is taken as the handler returns, before the guest's next
    // instruction. Only the access faults are unblocked, so that a guest
    // pointer fwe copies through is recovered from: one host call, where
    // the guest's mask would take two (it, and the block again).
    let _host = if fwe_kernel::ptrace::traced() {
        HostCode::enter()
    } else {
        let host = HostCode::enter_blocked();
        unblock_access_faults();
        host
    };
    // SAFETY: [shared] the kernel passes a valid ucontext for SA_SIGINFO
    // handlers.
    let mc = unsafe { &mut *(*(ctx as *mut Ucontext)).uc_mcontext };
    // SAFETY: [shared] `info` is valid for SA_SIGINFO handlers.
    let addr = unsafe { (*info).si_addr() } as u64;

    // An `mrs` of a register Linux lets user space read and macOS traps
    // (`CTR_EL0`, the ID registers): the value is emulated.
    if let Some((rt, value)) = (sig == libc::SIGILL)
        // SAFETY: [guest] a SIGILL's instruction was fetched, so `pc` is mapped
        // (a fetch's fault can leave it unmapped).
        .then(|| unsafe { insn(mc.ss.pc) })
        .flatten()
        .and_then(crate::hwcap::emulated_mrs)
    {
        let mut regs = regs_from(mc);
        if rt != 31 {
            regs.x[rt] = value;
        }
        regs.pc += 4;
        settle(&mut regs);
        regs_to(mc, &regs);
        fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::Emulated, began);
        // SAFETY: [shared] `ctx` is this handler's ucontext.
        unsafe { resume_guest(ctx) };
        return;
    }

    // Code the guest made executable after mapping it runs by translation:
    // a fetch from it goes on at its translation.
    let exec = (mc.es.esr >> 26) & 0x3f == ESR_EC_INSTRUCTION_ABORT_LOWER;
    let held = (0..31)
        .filter(|&r| match r {
            29 => mc.ss.fp,
            30 => mc.ss.lr,
            r => mc.ss.x[r],
        } == addr)
        .fold(0, |m, r| m | 1 << r);
    if exec && let Some(t) = crate::jit::enter(addr, mc.ss.lr, held, (mc.ss.x[16], mc.ss.x[17])) {
        mc.ss.pc = t;
        fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::Translated, began);
        return;
    }
    // An access a 4 KiB page allows, refused by its host page, whose
    // other parts have other protections: carried out here.
    if crate::small::active() && !exec && matches!(sig, libc::SIGSEGV | libc::SIGBUS) {
        // SAFETY: [guest] the instruction that faulted on its data was fetched.
        if let Some(word) = unsafe { insn(mc.ss.pc) } {
            let mut regs = regs_from(mc);
            match crate::small::fault(addr, word, &mut regs, ZVA_BLOCK) {
                crate::small::Completed::Done => {
                    regs_to(mc, &regs);
                    fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::Emulated, began);
                    return;
                }
                crate::small::Completed::Again => {
                    fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::Stale, began);
                    return;
                }
                crate::small::Completed::No => {}
            }
        }
    }
    // An access to memory below 4 GiB, which the host keeps from the
    // process: carried out on fwe's shadow of it.
    if !exec
        && addr < fwe_kernel::lowmem::TOP
        && matches!(sig, libc::SIGSEGV | libc::SIGBUS)
        && let Some(bias) = fwe_kernel::lowmem::bias()
        // SAFETY: [guest] the instruction that faulted on its data was fetched.
        && let Some(word) = unsafe { insn(mc.ss.pc) }
    {
        let mut regs = regs_from(mc);
        if crate::low::fault(bias, addr, word, &mut regs, ZVA_BLOCK) {
            regs_to(mc, &regs);
            fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::Emulated, began);
            return;
        }
    }
    // A page of a private mapping of a file with no name, first written:
    // it becomes a copy, and the write is tried again.
    let write = !exec && mc.es.esr & (1 << 6) != 0;
    if write && kernel().as_mut().is_some_and(|k| k.view_fault(addr)) {
        fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::Copied, began);
        return;
    }
    // Below a stack that grows down (`MAP_GROWSDOWN`): it grows, and the
    // access is retried. The guest's records decide, not the host's
    // signal: below the stack is the guest's room, reserved without
    // access, where macOS raises `SIGBUS` rather than `SIGSEGV`. (Only
    // an access's fault: an instruction's, `SIGILL` or `SIGFPE`, has its
    // `pc` for an address.)
    if matches!(sig, libc::SIGSEGV | libc::SIGBUS)
        && !exec
        && kernel().as_mut().is_some_and(|k| k.stack_fault(addr))
    {
        fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::Grown, began);
        return;
    }
    // An access the page allows now: another thread changed its protection
    // (or mapped it) after this one faulted, so it is tried again; one that
    // faults again with nothing changed meanwhile (memory past a mapped
    // file's end) stands.
    let allowed = allowed_now(addr, mc.es.esr);
    if allowed && !fwe_kernel::mm::poisoned(addr) && stale_fault(addr) {
        fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::Stale, began);
        return;
    }
    fwe_kernel::timing::faulted(fwe_kernel::timing::Fault::Guest, began);

    // Offer the fault to a guest handler; if one is installed, enter it.
    let mut regs = regs_from(mc);
    if exec {
        fetch_fault_report(&regs);
    }
    // A fault in a stub is the program's own instruction's, at its site
    // (a JIT's null checks fault on purpose, and its handler looks for
    // the instruction it wrote); in a translation, the guest's instruction
    // it stands for.
    to_program(&mut regs);
    // Memory `MADV_HWPOISON` poisoned fails with a bus error, and so does
    // a misaligned `sp` or `pc`, at it (macOS gives a `SIGSEGV` without
    // an address for `sp`).
    let ec = (mc.es.esr >> 26) & 0x3f;
    let (lsig, addr) = if ec == ESR_EC_SP_ALIGNMENT {
        (fwe_abi::signal::SIGBUS, regs.sp)
    } else if ec == ESR_EC_PC_ALIGNMENT {
        (fwe_abi::signal::SIGBUS, regs.pc)
    } else if fwe_kernel::mm::poisoned(addr) {
        (fwe_abi::signal::SIGBUS, addr)
    } else {
        (linux_fault_signal(sig, allowed), addr)
    };
    // The fault's syndrome, as the host had it from the processor.
    let esr = Some(u64::from(mc.es.esr));
    let delivered = KERNEL.deliver_fault(&mut regs, lsig, addr, esr);
    if delivered {
        settle(&mut regs);
        regs_to(mc, &regs);
        // SAFETY: [shared] `ctx` is this handler's ucontext.
        unsafe { resume_guest(ctx) };
        return;
    }

    // It ends of the fault: its core first, as Linux dumps it.
    if let Some(k) = kernel().as_mut() {
        k.dump_core(lsig, Some(&regs));
    }
    // Logged as Linux logs it, where the signal's action is the default or
    // to ignore it and no tracer traces the thread (Linux's
    // `unhandled_signal`), and said in the host's crash report with where
    // the program's frames are.
    let places = guest_places(regs.pc, regs.x[30], regs.x[29]);
    let handler = kernel().as_ref().map_or(0, |k| k.action_of(lsig).handler);
    match fwe_kernel::klog::unhandled_fault(handler, u64::from(mc.es.esr), &regs) {
        Some(logged) => crate::crashinfo::note(&format!("{logged}\n{places}")),
        None => crate::crashinfo::note(&format!("signal {lsig} at pc {:#x}\n{places}", regs.pc)),
    }
    fwe_kernel::procreg::ending(lsig as i32 | fwe_kernel::coredump::status_bit());
    let tracing = kernel().as_ref().is_some_and(|k| k.tracer.enabled);
    if tracing {
        // SAFETY: [shared] `info` is valid for SA_SIGINFO handlers.
        let addr = unsafe { (*info).si_addr() } as u64;
        // Read as the host copies: a fetch's fault leaves `pc` unmapped.
        let word = read_host::<u32>(mc.ss.pc).map_or(String::from("?"), |w| format!("{w:#010x}"));
        report(&format!(
            "[fwe] guest fault: signal {sig} at pc {:#x} (insn {word}), address {addr:#x}, esr {:#x}\n",
            mc.ss.pc, mc.es.esr
        ));
        let mut regs = String::from("[fwe] registers:");
        for (i, x) in mc.ss.x.iter().enumerate() {
            if i % 4 == 0 {
                regs.push_str("\n[fwe]  ");
            }
            regs.push_str(&format!(" x{i:<2}={x:#018x}"));
        }
        regs.push_str(&format!(
            "\n[fwe]   fp={:#018x} lr={:#018x} sp={:#018x}\n",
            mc.ss.fp, mc.ss.lr, mc.ss.sp
        ));
        report(&regs);
        // What the delivery went by: the handler, the mask, the stack.
        let action = kernel().as_ref().map(|k| k.action_of(lsig)).unwrap_or_default();
        let alt = thread::altstack();
        report(&format!(
            "[fwe] not delivered: signal {lsig}, handler {:#x} flags {:#x}, blocked {}, \
             alternate stack {:#x}+{:#x} flags {:#x}\n",
            action.handler,
            action.flags,
            thread::mask() & 1 << (lsig - 1) != 0,
            alt.ss_sp,
            alt.ss_size,
            alt.ss_flags
        ));
        report(&format!("[fwe] {places}\n"));
        let mut code = String::from("[fwe] code near pc (pc marked *):");
        for off in (-24i64..=8).map(|k| k * 4) {
            let at = mc.ss.pc.wrapping_add(off as u64);
            // Read as the kernel reads guest memory: where fwe sees it,
            // and none where nothing readable is.
            if let Ok(w) = fwe_kernel::uaccess::read::<u32>(at) {
                let mark = if off == 0 { "*" } else { "" };
                code.push_str(&format!(" {mark}{w:08x}"));
            }
        }
        code.push('\n');
        report(&code);
    }
    // Its end's work, as a process a signal ends does it, then it dies of
    // the signal Linux would send.
    crate::end_of_signal(lsig as i32 | fwe_kernel::coredump::status_bit());
    die_of_fault(if lsig != fault_signal(sig) { libc::SIGSEGV } else { sig })
}

/// End the process of fault signal `sig` now, its end's work done
/// ([`crate::end_of_signal`]): its default action, unblocked, taken
/// before the handler returns. A return would make for the program's code,
/// which the end holds every thread out of, this one too
/// ([`crate::quiesce::hold_for_end`]): the thread would wait there for good,
/// its signal pending (verify/tla/ProcessEnd.tla, `DieAtOnce`).
fn die_of_fault(sig: libc::c_int) -> ! {
    restore_default(sig);
    let mut set = host::empty_sigset();
    // SAFETY: [ffi] an initialized signal set.
    unsafe { libc::sigaddset(&mut set, sig) };
    host::unblock_signals(&set);
    // SAFETY: [ffi] plain host call; the default action ends the process.
    unsafe { libc::raise(sig) };
    host::sys::_exit(128 + sig)
}

/// Where a guest thread is, for a fault's report: the mappings `pc` and
/// `lr` are in, and the return addresses of the frame-record chain from
/// `fp`, each named by its mapping ([`fwe_kernel::maps::place_of`]).
fn guest_places(pc: u64, lr: u64, fp: u64) -> String {
    let mut places = format!(
        "pc in {}, lr in {}",
        fwe_kernel::maps::place_of(pc).as_deref().unwrap_or("?"),
        fwe_kernel::maps::place_of(lr).as_deref().unwrap_or("?")
    );
    let mut fp = fp;
    for _ in 0..16 {
        // A frame record: the caller's fp, then its return address.
        let (Some(next), Some(ret)) = (read_host::<u64>(fp), read_host::<u64>(fp + 8)) else {
            break;
        };
        if ret == 0 {
            break;
        }
        let ret = ret & 0x0000_ffff_ffff_ffff;
        let at = fwe_kernel::maps::place_of(ret);
        places.push_str(&format!(", {ret:#x} in {}", at.as_deref().unwrap_or("?")));
        if next <= fp {
            break;
        }
        fp = next;
    }
    places
}

extern "C" fn on_probe_signal(
    sig: libc::c_int,
    info: *mut libc::siginfo_t,
    ctx: *mut libc::c_void,
) {
    let mode_was_on = X18Abi::get().is_some_and(|abi| abi.enabled());
    let _host = HostCode::enter();
    // SAFETY: [shared] the kernel passes valid siginfo and ucontext for
    // SA_SIGINFO handlers.
    let (code, addr, mc) = unsafe {
        ((*info).si_code, (*info).si_addr() as u64, &*(*(ctx as *mut Ucontext)).uc_mcontext)
    };
    // Read as the host copies: a fetch's fault leaves `pc` unmapped.
    let word = read_host::<u32>(mc.ss.pc).map_or(String::from("?"), |w| format!("{w:#010x}"));
    report(&format!(
        "probe: signal {sig} code {code} at pc {:#x} (insn {word}), address {addr:#x}, \
         esr {:#x}, far {:#x}, x18 {:#x}, lr {:#x}, custom x18 ABI on: {mode_was_on}\n",
        mc.ss.pc, mc.es.esr, mc.es.far, mc.ss.x[18], mc.ss.lr
    ));
    fwe_kernel::host::sys::_exit(99)
}

/// Report synchronous signals during host probes instead of dying silently.
pub fn install_probe_reporter() {
    install_thread_altstack();
    for sig in [libc::SIGTRAP, libc::SIGILL, libc::SIGSEGV, libc::SIGBUS, libc::SIGSYS] {
        install(sig, on_probe_signal);
    }
}

fn restore_default(sig: libc::c_int) {
    // SAFETY: [ffi] resetting a signal disposition.
    unsafe { libc::signal(sig, libc::SIG_DFL) };
}

/// The frames of a fault in fwe's own code, a line each: the faulting
/// `pc`, the link register `lr` (the caller, where the function has not
/// yet saved it), then the return addresses of the frame-pointer chain
/// from `fp`, read through [`read_host`] (a record that is not memory ends
/// it, never faults) while each record is above the last, on whatever
/// stack the thread is. Each is named by its image and the nearest symbol
/// `dladdr` finds (a return address by its call). No allocation: the
/// allocator might be held. (macOS writes no crash report of a fault fwe
/// ends the process of.)
fn report_frames(pc: u64, lr: u64, fp: u64) {
    let mut frame = fp;
    for k in 0..48u32 {
        let at = match k {
            0 => pc,
            1 => lr,
            _ => {
                if frame == 0 || !frame.is_multiple_of(8) {
                    return;
                }
                let Some([next, ret]) = read_host::<[u64; 2]>(frame) else { return };
                // The chain goes up the stack, or ends.
                frame = if next > frame { next } else { 0 };
                ret
            }
        };
        // Without the authentication bits an arm64e image's return
        // addresses carry (Apple's frameworks').
        let at = at & ((1 << 47) - 1);
        if at == 0 {
            if k >= 2 {
                return;
            }
            continue;
        }
        // A return address is named by its call, the instruction before it.
        let named = if k == 0 { at } else { at - 4 };
        let mut info: libc::Dl_info = fwe_kernel::host::sys::zeroed();
        // SAFETY: [ffi] dladdr reads only `info`, which it fills.
        let found = unsafe { libc::dladdr(named as *const libc::c_void, &mut info) } != 0;
        let cstr = |p: *const libc::c_char| {
            if p.is_null() {
                ""
            } else {
                // SAFETY: [ffi] dladdr's names are C strings that live as long
                // as their images.
                unsafe { std::ffi::CStr::from_ptr(p) }.to_str().unwrap_or("?")
            }
        };
        let (image, symbol, base, start) = if found {
            let path = cstr(info.dli_fname);
            (
                path.rsplit('/').next().unwrap_or(path),
                cstr(info.dli_sname),
                info.dli_fbase as u64,
                info.dli_saddr as u64,
            )
        } else {
            ("?", "", 0, 0)
        };
        let mut line = Line::new();
        let _ = std::fmt::Write::write_fmt(
            &mut line,
            format_args!("fwe:   #{k} {at:#x} {image}+{:#x} ", at.wrapping_sub(base)),
        );
        // The symbol cut to what the line holds, its offset kept.
        let room = Line::CAP.saturating_sub(line.len + 24);
        let mut cut = symbol.len().min(room);
        while !symbol.is_char_boundary(cut) {
            cut -= 1;
        }
        let _ = std::fmt::Write::write_fmt(
            &mut line,
            format_args!("{}+{:#x}\n", &symbol[..cut], at.wrapping_sub(start)),
        );
        report(line.as_str());
    }
}

/// End the process of fault signal `sig`, from its handler: with its
/// default action, taken as the handler returns, before the faulting
/// instruction runs again. Not left to that instruction faulting again:
/// one whose cause went meanwhile (memory mapped again) would run on, the
/// process left without its fault handler, and die of its next fault, one
/// fwe would have handled.
fn end_by_fault(sig: libc::c_int) {
    restore_default(sig);
    // SAFETY: [ffi] plain host call; the signal is blocked in its own handler,
    // and taken as it returns.
    unsafe { libc::raise(sig) };
}

fn install(
    sig: libc::c_int,
    handler: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void),
) {
    // SAFETY: [ffi] installing a handler with a fully initialized sigaction.
    // All signals are blocked while it starts (see the module comment).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler as usize;
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        libc::sigfillset(&mut sa.sa_mask);
        if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
            panic!("sigaction({sig}) failed: {}", std::io::Error::last_os_error());
        }
    }
}

thread_local! {
    /// The calling thread's signal stack ([`use_altstack`]), 0 for none:
    /// in a fork child, the one its parent's thread had, which the host
    /// does not register for the child's.
    static ALTSTACK: Cell<u64> = const { Cell::new(0) };
}

/// Give a fork child's thread a signal stack, which the host does not
/// carry over from the parent's (without one, its handlers would run on
/// the guest stack, which `execve` unmaps): its copy of the one the
/// parent's thread had, at the same address, which costs no mapping; or,
/// when the child runs on that copy (it forked inside a handler, as a
/// traced parent does), a fresh one, so a signal it takes does not write
/// over the frames it runs in.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn forked_thread_altstack() {
    let kept = ALTSTACK.with(Cell::get);
    let sp: u64;
    // SAFETY: [asm] reads the stack pointer, nothing else.
    unsafe { std::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags)) };
    if kept != 0 && !(kept..kept + SIGNAL_STACK_SIZE as u64).contains(&sp) {
        use_altstack(kept);
    } else {
        install_thread_altstack();
    }
}

/// Make the mapping at `stack` (a fresh one, an ended thread's
/// ([`crate::stacks`]), or a fork child's copy of its parent's) this
/// thread's signal stack.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn use_altstack(stack: u64) {
    let ss = libc::stack_t {
        ss_sp: stack as *mut libc::c_void,
        ss_size: SIGNAL_STACK_SIZE,
        ss_flags: 0,
    };
    // SAFETY: [ffi] a mapping of the signal stack's size, this thread's alone.
    assert_eq!(unsafe { libc::sigaltstack(&ss, std::ptr::null_mut()) }, 0, "sigaltstack failed");
    ALTSTACK.with(|a| a.set(stack));
}

/// This thread's signal stack, if it has one.
pub fn altstack_mapping() -> Option<u64> {
    // SAFETY: [ffi] querying this thread's signal stack into a zeroed stack_t.
    unsafe {
        let mut old: libc::stack_t = std::mem::zeroed();
        (libc::sigaltstack(std::ptr::null(), &mut old) == 0 && old.ss_flags & libc::SS_DISABLE == 0)
            .then_some(old.ss_sp as u64)
    }
}

/// Give the calling thread a fresh signal stack, with a guard below it
/// ([`host::GUARD`]): a handler nested past its room faults there, and the
/// process ends, instead of writing over the mapping below. Kept for the
/// life of the thread, then given to a later one ([`crate::stacks`]).
pub fn install_thread_altstack() {
    let stack = host::map_stack(SIGNAL_STACK_SIZE).expect("allocating the signal stack failed");
    use_altstack(stack as u64);
}

/// Install the per-thread signal stack and the process-wide handlers for
/// running guest code (called once on the main thread).
pub fn install_handlers() {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    crate::jit::configure();
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fwe_kernel::signal::set_guest_hold(fwe_kernel::signal::GuestHold {
        hold: crate::quiesce::hold,
        wait_out: crate::quiesce::wait_out,
        let_in: crate::quiesce::let_in,
    });
    install_thread_altstack();
    note_host_code();
    install(libc::SIGTRAP, on_sigtrap);
    for sig in [libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE] {
        install(sig, on_fault);
    }
    install(host::WAKE_SIGNAL, on_async);
    install(host::KILL_RELAY, on_kill_relay);
    // Held since fwe's start or its exec ([`host::hold_wake`]): one sent
    // meanwhile is taken now.
    host::hold_wake(false);
}

/// Enter the guest with a full register state (used for a cloned thread).
/// Restores `x0`–`x15` and `x17`–`x30`, the stack pointer, and jumps to `pc`;
/// `x16` is used as the branch scratch and its guest value is not restored
/// (it is a caller-saved temporary a thread entry does not rely on).
///
/// # Safety
/// `regs` MUST point to a valid [`Regs`] describing a runnable guest context.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_guest_full(regs: *const Regs) -> ! {
    core::arch::naked_asm!(
        "ldr x1, [x0, #248]", // sp
        "mov sp, x1",
        "ldr x2,  [x0, #16]",
        "ldr x3,  [x0, #24]",
        "ldr x4,  [x0, #32]",
        "ldr x5,  [x0, #40]",
        "ldr x6,  [x0, #48]",
        "ldr x7,  [x0, #56]",
        "ldr x8,  [x0, #64]",
        "ldr x9,  [x0, #72]",
        "ldr x10, [x0, #80]",
        "ldr x11, [x0, #88]",
        "ldr x12, [x0, #96]",
        "ldr x13, [x0, #104]",
        "ldr x14, [x0, #112]",
        "ldr x15, [x0, #120]",
        "ldr x17, [x0, #136]",
        "ldr x18, [x0, #144]",
        "ldr x19, [x0, #152]",
        "ldr x20, [x0, #160]",
        "ldr x21, [x0, #168]",
        "ldr x22, [x0, #176]",
        "ldr x23, [x0, #184]",
        "ldr x24, [x0, #192]",
        "ldr x25, [x0, #200]",
        "ldr x26, [x0, #208]",
        "ldr x27, [x0, #216]",
        "ldr x28, [x0, #224]",
        "ldr x29, [x0, #232]",
        "ldr x30, [x0, #240]",
        "ldr x16, [x0, #256]", // pc -> branch scratch
        "str xzr, [x0, #256]", // the entry made ([`finish_entry`])
        "ldr x1,  [x0, #8]",
        "ldr x0,  [x0, #0]",
        "br x16",
    )
}

/// [`enter_guest_full`], but at `at` in place of `regs.pc`: a
/// translation's saved entry (the program's `x16` and `x17` in their
/// slots, which its words take back), so every register is the
/// program's. A signal that lands before the jump is delivered at
/// `regs.pc` ([`finish_entry`]), which the entry marks made as
/// [`enter_guest_full`]'s does.
///
/// # Safety
/// `regs` MUST point to a valid [`Regs`] describing a runnable guest
/// context, and `at` MUST be the saved entry of the translation of its
/// `pc`, with the program's `x16` and `x17` in their slots.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_guest_at(regs: *const Regs, at: u64) -> ! {
    core::arch::naked_asm!(
        "mov x16, x1",        // the entry -> branch scratch
        "ldr x1, [x0, #248]", // sp
        "mov sp, x1",
        "ldr x2,  [x0, #16]",
        "ldr x3,  [x0, #24]",
        "ldr x4,  [x0, #32]",
        "ldr x5,  [x0, #40]",
        "ldr x6,  [x0, #48]",
        "ldr x7,  [x0, #56]",
        "ldr x8,  [x0, #64]",
        "ldr x9,  [x0, #72]",
        "ldr x10, [x0, #80]",
        "ldr x11, [x0, #88]",
        "ldr x12, [x0, #96]",
        "ldr x13, [x0, #104]",
        "ldr x14, [x0, #112]",
        "ldr x15, [x0, #120]",
        "ldr x17, [x0, #136]",
        "ldr x18, [x0, #144]",
        "ldr x19, [x0, #152]",
        "ldr x20, [x0, #160]",
        "ldr x21, [x0, #168]",
        "ldr x22, [x0, #176]",
        "ldr x23, [x0, #184]",
        "ldr x24, [x0, #192]",
        "ldr x25, [x0, #200]",
        "ldr x26, [x0, #208]",
        "ldr x27, [x0, #216]",
        "ldr x28, [x0, #224]",
        "ldr x29, [x0, #232]",
        "ldr x30, [x0, #240]",
        "str xzr, [x0, #256]", // the entry made ([`finish_entry`])
        "ldr x1,  [x0, #8]",
        "ldr x0,  [x0, #0]",
        "br x16",
    )
}

/// Switch this thread to the guest: set `sp`, clear the general-purpose
/// registers as Linux does at `execve`, and jump to `entry`.
#[unsafe(naked)]
pub extern "C" fn enter_guest(sp: u64, entry: u64) -> ! {
    core::arch::naked_asm!(
        "mov sp, x0",
        "mov x17, x1",
        "mov x0, xzr",
        "mov x1, xzr",
        "mov x2, xzr",
        "mov x3, xzr",
        "mov x4, xzr",
        "mov x5, xzr",
        "mov x6, xzr",
        "mov x7, xzr",
        "mov x8, xzr",
        "mov x9, xzr",
        "mov x10, xzr",
        "mov x11, xzr",
        "mov x12, xzr",
        "mov x13, xzr",
        "mov x14, xzr",
        "mov x15, xzr",
        "mov x16, xzr",
        "mov x19, xzr",
        "mov x20, xzr",
        "mov x21, xzr",
        "mov x22, xzr",
        "mov x23, xzr",
        "mov x24, xzr",
        "mov x25, xzr",
        "mov x26, xzr",
        "mov x27, xzr",
        "mov x28, xzr",
        "mov x29, xzr",
        "mov x30, xzr",
        "br x17",
    )
}
