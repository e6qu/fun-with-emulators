//! Thread creation (`clone`) for the native backend.
//!
//! A guest thread is a host thread that runs guest code directly. The child
//! shares the whole address space and the single global kernel; the kernel's
//! per-thread state (tid, `set_tid_address` word, signal mask and pending
//! signals) lives in host thread-locals.

use crate::{LIVE_THREADS, thread_pointer_slot, trap};
use fwe_abi::{clone as cl, err, errno};
use fwe_kernel::{Regs, thread};
use std::sync::atomic::Ordering;

/// What a freshly spawned host thread needs to become a guest thread.
struct Spawn {
    regs: Regs,
    tid: thread::NewThread,
    /// Guest thread pointer: `CLONE_SETTLS`'s, else the creator's.
    tls: u64,
    /// `set_tid_address` word (`CLONE_CHILD_CLEARTID`), or 0.
    clear_child_tid: u64,
    /// The creating thread's blocked mask, which the new thread inherits.
    sigmask: u64,
    /// The creating thread's floating-point control and status registers,
    /// as Linux copies them.
    fp: (u64, u64),
    /// The thread's pending signals, registered before it starts.
    pending: std::sync::Arc<thread::Pending>,
}

/// Handle a guest `clone` or `clone3` asking for `a`, from the thread whose
/// registers are `parent`. Returns the child tid to the parent, or a
/// negative errno.
pub fn do_clone(parent: &Regs, a: fwe_kernel::CloneArgs) -> i64 {
    let fwe_kernel::CloneArgs { flags, stack: child_stack, parent_tid, tls, child_tid, .. } = a;

    // A clone without CLONE_THREAD is a new process (fork); with CLONE_VM it
    // shares the guest's memory with it, and with CLONE_VFORK the parent
    // waits for the child to exec or exit.
    if flags & cl::CLONE_THREAD == 0 {
        let (share, wait) = (flags & cl::CLONE_VM != 0, flags & cl::CLONE_VFORK != 0);
        return crate::process::do_fork(parent, a, share, wait);
    }
    // A thread shares the memory: `CloneArgs::check` refused `CLONE_THREAD`
    // without `CLONE_SIGHAND` and `CLONE_VM` (`EINVAL`), as Linux does;
    // the flags a thread can have, its stack and the task limits are the
    // VM's checks too.
    if let Err(e) = a.thread_check() {
        return err(e);
    }

    // A fork child's code cache its own before another thread runs from
    // it.
    crate::jit::own_views();
    let new = thread::alloc_tid();
    let tid = new.tid;
    // Traced from its start if the tracer follows new threads.
    fwe_kernel::ptrace::new_thread(tid);
    if flags & cl::CLONE_PARENT_SETTID != 0 && parent_tid != 0 {
        let _ = fwe_kernel::uaccess::write(parent_tid, tid);
    }
    if flags & cl::CLONE_CHILD_SETTID != 0 && child_tid != 0 {
        let _ = fwe_kernel::uaccess::write(child_tid, tid);
    }

    // The child resumes just after the clone, with x0 = 0 and its own stack.
    let mut regs = *parent;
    regs.x[0] = 0;
    regs.sp = child_stack;
    regs.pc = parent.pc.wrapping_add(4);

    let spawn = Box::new(Spawn {
        regs,
        tid: new,
        tls: if flags & cl::CLONE_SETTLS != 0 { tls } else { thread_pointer() },
        clear_child_tid: if flags & cl::CLONE_CHILD_CLEARTID != 0 { child_tid } else { 0 },
        sigmask: thread::mask(),
        fp: fp_controls(),
        pending: thread::register(new),
    });
    let pending = spawn.pending.clone();

    LIVE_THREADS.fetch_add(1, Ordering::SeqCst);
    match spawn_host_thread(spawn) {
        Some(handle) => {
            thread::set_host_thread(&pending, handle);
            tid as i64
        }
        None => {
            LIVE_THREADS.fetch_sub(1, Ordering::SeqCst);
            thread::unregister(&pending);
            err(errno::EAGAIN)
        }
    }
}

/// A host thread that becomes the guest thread: one an ended thread left
/// waiting ([`crate::pool`]), or a new detached one. Either starts with
/// every signal blocked, whatever the caller's mask (a system call runs
/// with the guest's unblocked; see `host::with_signals_blocked`), and takes
/// the guest's mask once it is set up ([`run`]).
fn spawn_host_thread(spawn: Box<Spawn>) -> Option<libc::pthread_t> {
    let spawn = match crate::pool::give(spawn) {
        Ok(host) => return Some(host),
        Err(spawn) => spawn,
    };
    let arg = Box::into_raw(spawn).cast::<libc::c_void>();
    // SAFETY: [ffi] a detached pthread with the default stack; `child_main`
    // takes ownership of the boxed `Spawn` passed as its argument.
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        libc::pthread_attr_init(&mut attr);
        libc::pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_DETACHED);
        let mut handle: libc::pthread_t = 0;
        let r = fwe_kernel::host::with_signals_blocked(|| {
            libc::pthread_create(&mut handle, &attr, child_main, arg)
        });
        libc::pthread_attr_destroy(&mut attr);
        if r != 0 {
            // Reclaim the box the thread never received.
            drop(Box::from_raw(arg.cast::<Spawn>()));
            return None;
        }
        Some(handle)
    }
}

extern "C" fn child_main(arg: *mut libc::c_void) -> *mut libc::c_void {
    // SAFETY: [ptr] `arg` is the `Spawn` box handed to `pthread_create`.
    let spawn = unsafe { Box::from_raw(arg.cast::<Spawn>()) };

    // Stacks an ended thread gave back, or fresh ones.
    match crate::stacks::take() {
        Some((gate, alt)) => {
            crate::gate::adopt_block(gate);
            trap::use_altstack(alt);
        }
        None => trap::install_thread_altstack(),
    }
    crate::interactive();
    run(spawn)
}

/// The calling thread's guest thread ended (not the process's last), from
/// the system-call gate, with every host signal blocked and no lock held:
/// its host thread waits for the next thread a `clone` makes and runs it.
/// Returns if the pool has no room, for the caller to end the host thread.
pub(crate) fn wait_for_next() {
    let Some(spawn) = crate::pool::wait::<Spawn>() else { return };
    // A new thread's state: the kernel's, the trap's and the gate's, and
    // the floating-point controls a new host thread starts with.
    fwe_kernel::thread_reused();
    trap::thread_reused();
    crate::gate::reset_block();
    run(spawn)
}

/// Become the guest thread `spawn` describes.
fn run(spawn: Box<Spawn>) -> ! {
    thread::set_tid(spawn.tid);
    let (fpcr, fpsr) = spawn.fp;
    // SAFETY: [asm] the guest's floating-point controls, which fwe's own code
    // runs under too (the system-call gate leaves them as they are).
    unsafe { core::arch::asm!("msr fpcr, {}", "msr fpsr, {}", in(reg) fpcr, in(reg) fpsr) };
    thread::adopt(&spawn.pending);
    // Its host thread named at once, by itself: a signal for the process
    // posted from here wakes it too, not only once its maker names it.
    thread::set_host_thread(&spawn.pending, fwe_kernel::host::sys::pthread_self());
    thread::set_mask(spawn.sigmask);
    thread::set_clear_child_tid(spawn.clear_child_tid);
    set_thread_pointer(spawn.tls);
    // The guest's x18 lives in a per-thread slot; the child inherits the
    // parent's value as it would any other register.
    trap::set_guest_x18(spawn.regs.x[18]);

    let mut regs = spawn.regs;
    drop(spawn);
    // What is pending acted on before its first instruction, as Linux acts
    // on it as the clone returns to the program: the SIGSTOP a tracer that
    // follows it starts it with, among others.
    crate::KERNEL.deliver_pending(&mut regs);
    // The thread started with every signal blocked (`spawn_host_thread`):
    // switch to the guest mask (and the x18 ABI) for guest code.
    trap::prepare_guest_entry(&regs);
    // SAFETY: [guest] `regs` describes a runnable guest context on the child
    // stack.
    unsafe { trap::enter_guest_full(&regs) }
}

/// The calling thread's floating-point control and status registers: the
/// guest's, in a system call.
fn fp_controls() -> (u64, u64) {
    let (fpcr, fpsr): (u64, u64);
    // SAFETY: [asm] reads two registers.
    unsafe { core::arch::asm!("mrs {}, fpcr", "mrs {}, fpsr", out(reg) fpcr, out(reg) fpsr) };
    (fpcr, fpsr)
}

/// The calling thread's guest thread pointer.
pub(crate) fn thread_pointer() -> u64 {
    let key = (thread_pointer_slot() / 8) as libc::pthread_key_t;
    // SAFETY: [ffi] `key` is the process-wide key fwe allocated for the slot.
    unsafe { libc::pthread_getspecific(key) as u64 }
}

/// Set this thread's guest thread pointer into its TSD slot, where the
/// rewritten `TPIDR_EL0` accesses read and write it.
fn set_thread_pointer(tls: u64) {
    let key = (thread_pointer_slot() / 8) as libc::pthread_key_t;
    // SAFETY: [ffi] `key` is the process-wide key fwe allocated for the slot.
    unsafe { libc::pthread_setspecific(key, tls as *const libc::c_void) };
}

/// Start a thread of a process that moved into this fwe
/// ([`crate::moving`]), from its record: its registers, thread pointer and
/// own state. Whether a host thread runs it.
pub(crate) fn start_moved(record: Vec<u8>) -> bool {
    let arg = Box::into_raw(Box::new(record)).cast::<libc::c_void>();
    // SAFETY: [ffi] a detached pthread with the default stack; `moved_main`
    // takes ownership of the boxed record passed as its argument.
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        libc::pthread_attr_init(&mut attr);
        libc::pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_DETACHED);
        let mut handle: libc::pthread_t = 0;
        let r = fwe_kernel::host::with_signals_blocked(|| {
            libc::pthread_create(&mut handle, &attr, moved_main, arg)
        });
        libc::pthread_attr_destroy(&mut attr);
        if r != 0 {
            drop(Box::from_raw(arg.cast::<Vec<u8>>()));
            return false;
        }
    }
    true
}

extern "C" fn moved_main(arg: *mut libc::c_void) -> *mut libc::c_void {
    // SAFETY: [ptr] `arg` is the record box handed to `pthread_create`.
    let record = unsafe { Box::from_raw(arg.cast::<Vec<u8>>()) };
    trap::install_thread_altstack();
    crate::interactive();
    become_moved(&record)
}

/// The calling host thread becomes the thread of a moved process `record`
/// describes, and runs it from its registers.
pub(crate) fn become_moved(record: &[u8]) -> ! {
    let mut d = fwe_kernel::snapshot::Dec::new(record);
    let mut regs = fwe_kernel::moving::read_regs(&mut d);
    let tls = d.u64();
    fwe_kernel::moving::load_thread(&mut d);
    let (fpcr, fpsr) = (u64::from(regs.fp.fpcr), u64::from(regs.fp.fpsr));
    // SAFETY: [asm] the guest's floating-point controls, which fwe's own code
    // runs under too.
    unsafe { core::arch::asm!("msr fpcr, {}", "msr fpsr, {}", in(reg) fpcr, in(reg) fpsr) };
    set_thread_pointer(tls);
    trap::set_guest_x18(regs.x[18]);
    // What is pending acted on before it goes on; the call it parked on
    // runs again.
    crate::KERNEL.deliver_pending(&mut regs);
    trap::prepare_guest_entry(&regs);
    // SAFETY: [guest] `regs` are the thread's as it parked, in the same memory.
    unsafe { trap::enter_guest_full(&regs) }
}
