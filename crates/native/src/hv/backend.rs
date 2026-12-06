//! The VMM: loading, the vCPU run loop and the system call path.

use super::ffi::*;
use super::pagetables::PAGE;
use super::{fork, mem, record, vm, window};
use crate::{Error, Options, STACK_SIZE, cmdline, hostname, hwcap, ncpu, stack};
use fwe_abi::{auxv, err, errno, mman, nr};
use fwe_elf::{Elf, LoadPlan, PF_R, PF_W, PF_X};
use fwe_kernel::{Brk, FpRegs, HostSignal, Kernel, Platform, Regs, host, thread, uaccess};
use std::cell::Cell;
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Mutex;

/// The kernel of the guest running in this VM.
static KERNEL: fwe_kernel::KernelLock<HvPlatform> = fwe_kernel::KernelLock::new(None);

pub(super) fn kernel() -> fwe_kernel::klock::Exclusive<'static, Option<Kernel<HvPlatform>>> {
    KERNEL.lock()
}

thread_local! {
    /// This thread's vCPU, for the signal handler to stop it.
    static VCPU: Cell<Option<hv_vcpu_t>> = const { Cell::new(None) };
}

/// [`Platform`] for guests running in the VM.
pub struct HvPlatform;

impl Platform for HvPlatform {
    fn task_size(&self) -> u64 {
        super::pagetables::VA_LIMIT
    }

    fn thread_pointer(&self) -> u64 {
        let mut v = 0;
        if let Some(id) = VCPU.with(Cell::get) {
            // SAFETY: reading a system register of this thread's vCPU.
            hvf(|| unsafe { hv_vcpu_get_sys_reg(id, HV_SYS_REG_TPIDR_EL0, &mut v) });
        }
        v
    }

    fn set_thread_pointer(&mut self, tp: u64) {
        if let Some(id) = VCPU.with(Cell::get) {
            // SAFETY: writing a system register of this thread's vCPU.
            hvf(|| unsafe { hv_vcpu_set_sys_reg(id, HV_SYS_REG_TPIDR_EL0, tp) });
        }
    }

    fn cpu_prot(&self) -> u64 {
        if vm::features().bti { fwe_abi::mman::PROT_BTI } else { 0 }
    }

    fn prepare_exec(
        &mut self,
        _addr: u64,
        _len: u64,
        _known: Option<&[(u64, u64)]>,
        _cache: Option<&[u8]>,
    ) -> Result<(), fwe_kernel::PrepareFailed> {
        // The guest's code runs as it is.
        Ok(())
    }

    fn exit(&mut self, code: i32) -> ! {
        // Out of a descriptor table it shares, what only it holds handed on,
        // and out of an address space others share.
        fwe_kernel::fdgroup::leave();
        super::group::leave(&stop_guest());
        fwe_kernel::procreg::exiting((code & 0xff) << 8);
        mark_exits();
        mem::finish_lazy();
        teardown();
        record::exit(code);
        // SAFETY: terminating the process, its VM gone.
        unsafe { libc::_exit(code) }
    }

    fn exit_thread(&mut self, code: i32) -> ! {
        exit_thread(code)
    }

    fn kill_self(&mut self, sig: libc::c_int) -> ! {
        fwe_kernel::fdgroup::leave();
        super::group::leave(&stop_guest());
        fwe_kernel::procreg::exiting(
            fwe_kernel::host::signal_to_linux(sig) as i32 | fwe_kernel::coredump::status_bit(),
        );
        mem::finish_lazy();
        teardown();
        record::Line::new().s("dies of host signal ").dec(sig as u64).emit();
        // SAFETY: resetting the disposition, unblocking and raising `sig`
        // terminates the process with that signal.
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            let mut set = host::empty_sigset();
            libc::sigaddset(&mut set, sig);
            host::unblock_signals(&set);
            libc::raise(sig);
            libc::_exit(128 + sig)
        }
    }

    fn stop_self(&mut self, sig: libc::c_int) {
        host::stop_with(sig);
    }

    fn set_host_signal(&mut self, sig: u64, how: HostSignal) {
        set_host_signal(sig, how);
    }

    fn memory(&mut self, call: fwe_kernel::MemCall, brk: &mut Brk) -> Option<i64> {
        Some(mem::call(call, brk))
    }

    fn share(&mut self, changes: &[fwe_kernel::mmgroup::Change]) -> Result<(), i32> {
        super::group::share(changes)
    }
}

// --- Ending a VM process cleanly -----------------------------------------
//
// A process MUST NOT end, or exec, with its VM alive: misusing the
// framework can bring the machine down (see the safety rules in
// docs/hypervisor.md). So every way out — exit_group, the
// last thread's exit, a fatal signal's default action, fwe's own fatal errors
// and panics, execve — first stops and destroys every vCPU and then the VM,
// and a host fork, which would copy a VM the child cannot own, is refused.

/// Live vCPUs, readable from signal handlers. A slot holds `vcpu + 1`,
/// [`CREATING`] while its thread makes its vCPU, or 0: a thread takes its
/// slot before it makes the vCPU, so teardown waits for every vCPU the
/// framework holds, one being made included.
static VCPU_SLOTS: [std::sync::atomic::AtomicU64; 256] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 256];
/// The VM exists.
static VM_LIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// The process is ending: every vCPU thread destroys its vCPU and stops.
static EXITING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Calls on the whole VM (`hv_vm_map`, `hv_vm_unmap`) under way, from any
/// thread ([`vm_call`]): teardown destroys the VM only once none is, and
/// none begins once the process is ending.
static VM_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The thread tearing the VM down ([`teardown`]), by `pthread_self`; 0
/// before one does.
static TEARING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Leave to make a call on the whole VM: it exists, and stays until the
/// call returns ([`vm_call`]).
pub(super) struct VmAlive(());

/// Make call `f` on the whole VM (one not on a vCPU), from any thread:
/// `None` once the process is ending, when nothing more goes into or out
/// of the VM. `f` MUST NOT block on anything but the framework: teardown
/// waits for it.
pub(super) fn vm_call<T>(f: impl FnOnce(&VmAlive) -> T) -> Option<T> {
    use std::sync::atomic::Ordering::SeqCst;
    // Counted before the look: teardown, which marks the end before it
    // waits for the count, sees this call or this call sees the end.
    VM_CALLS.fetch_add(1, SeqCst);
    if EXITING.load(SeqCst) {
        VM_CALLS.fetch_sub(1, SeqCst);
        return None;
    }
    let outer = IN_VM_CALL.with(|c| c.replace(true));
    let r = f(&VmAlive(()));
    IN_VM_CALL.with(|c| c.set(outer));
    VM_CALLS.fetch_sub(1, SeqCst);
    Some(r)
}

/// Proof that no vCPU of the process runs guest code, nor will again: the
/// process is ending ([`stop_guest`]).
pub(super) struct GuestStopped(());

/// Whether the process is ending ([`stop_guest`]).
pub(super) fn ending() -> bool {
    EXITING.load(std::sync::atomic::Ordering::SeqCst)
}

/// End the guest's running for good, as the process ends: no vCPU runs
/// guest code once this returns, and none does again (each thread gives
/// up its vCPU as it sees the end). From any thread, more than once;
/// async-signal-safe.
pub(super) fn stop_guest() -> GuestStopped {
    use std::sync::atomic::Ordering::SeqCst;
    EXITING.store(true, SeqCst);
    let own = VCPU.with(Cell::get);
    // A thread counted as running ([`enter_run`]) that looks after the
    // mark parks; one that looked before is stopped here and parks as its
    // run returns. Either leaves the count as it parks ([`park`]). This
    // thread's own count, if it was interrupted between the count and the
    // run, is its own.
    let mine = usize::from(COUNTED.with(Cell::get));
    loop {
        stop_others(own);
        if RUNNING.load(SeqCst) <= mine {
            return GuestStopped(());
        }
        // SAFETY: plain host call.
        unsafe { libc::usleep(20) };
    }
}

/// End the process as Linux's `SIGKILL` ends it, from any thread, because
/// its records of the address space it shares can no longer be kept alike
/// the group's (a change could not be made here, errno `e`): its vCPUs
/// stop first, so none runs on through what it could not take away. Its
/// vCPUs might be stopped for good already (the change's own failure stops
/// them); a process another thread is ending meanwhile ends once, as
/// [`teardown`] lets one thread tear down and parks the other.
pub(super) fn killed_by_group(e: i32) -> ! {
    stop_guest();
    fwe_kernel::trace::note_to_file(&format!(
        "killed: a change of the address space shared with other processes failed here, errno {e}"
    ));
    record::Line::new()
        .s("killed: a change of the shared address space failed here, errno ")
        .dec(e as u64)
        .emit();
    let msg = b"fwe: a change of an address space shared with other processes could not be made in this one: killed\n";
    // SAFETY: writing a diagnostic to standard error.
    unsafe { libc::write(2, msg.as_ptr().cast(), msg.len()) };
    fwe_kernel::fdgroup::leave();
    fwe_kernel::procreg::exiting(fwe_kernel::host::signal_to_linux(libc::SIGKILL) as i32);
    mem::finish_lazy();
    teardown();
    // SAFETY: the VM is gone; the default action of SIGKILL ends the
    // process.
    unsafe {
        libc::raise(libc::SIGKILL);
        libc::_exit(128 + libc::SIGKILL)
    }
}

/// VM exits for the guest's exceptions, by kind ([`Exit`]), counted with
/// `FWE_TIMING` ([`fwe_kernel::timing`]).
static EXITS: [std::sync::atomic::AtomicU64; 5] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 5];

/// A guest exception's kind, as [`EXITS`] counts it.
#[derive(Clone, Copy)]
enum Exit {
    Call,
    Fetched,
    ViewCopied,
    Stale,
    Other,
}

/// The first system call is marked ([`fwe_kernel::timing`]).
static FIRST_CALL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn count_exit(kind: Exit) {
    if fwe_kernel::timing::on() {
        EXITS[kind as usize].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// With `FWE_TIMING`, the VM exits the guest's exceptions took, by kind.
fn mark_exits() {
    if fwe_kernel::timing::on() {
        let n = |k: Exit| EXITS[k as usize].load(std::sync::atomic::Ordering::Relaxed);
        fwe_kernel::timing::mark(&format!(
            "vm exits: {} system calls, {} pages fetched, {} view pages copied, \
             {} stale permissions, {} others",
            n(Exit::Call),
            n(Exit::Fetched),
            n(Exit::ViewCopied),
            n(Exit::Stale),
            n(Exit::Other)
        ));
    }
}

thread_local! {
    /// This thread is inside a [`vm_call`].
    static IN_VM_CALL: Cell<bool> = const { Cell::new(false) };
    /// This thread is counted in [`RUNNING`].
    static COUNTED: Cell<bool> = const { Cell::new(false) };
    /// This thread is inside `hv_vcpu_run`.
    static IN_RUN: Cell<bool> = const { Cell::new(false) };
    /// This thread is inside another framework call on its vCPU ([`hvf`]).
    static IN_HVF: Cell<bool> = const { Cell::new(false) };
    /// The process began ending while this thread was in such a call: it
    /// gives up its vCPU as the call returns.
    static RETIRE_AFTER: Cell<bool> = const { Cell::new(false) };
    /// The slot this thread took for the vCPU it is making ([`CREATING`]).
    static TAKEN: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Make framework call `f` on this thread's vCPU. The wake signal that
/// ends the process destroys a thread's vCPU from its handler, which MUST
/// NOT happen in the middle of a call on it, nor be followed by one: if it
/// arrives during `f`, the thread destroys its vCPU after `f` and stops;
/// if it came before, the thread stops instead of making the call.
///
/// The thread is marked as in a call before it looks whether the process
/// is ending: a wake that comes after the mark leaves the vCPU for the
/// thread to destroy (which the look then sees), and one that came before
/// it destroyed the vCPU already (which the look sees too). Looking first
/// would leave a moment in which the handler destroys the vCPU unmarked
/// and the call is then made on it.
fn hvf<T>(f: impl FnOnce() -> T) -> T {
    use std::sync::atomic::{Ordering::SeqCst, compiler_fence};
    let outer = IN_HVF.with(|c| c.replace(true));
    // The handler runs on this thread: keep the mark before the look.
    compiler_fence(SeqCst);
    if EXITING.load(SeqCst) && (VCPU.with(Cell::get).is_none() || RETIRE_AFTER.with(Cell::get)) {
        park();
    }
    let r = f();
    compiler_fence(SeqCst);
    IN_HVF.with(|c| c.set(outer));
    if !outer && RETIRE_AFTER.with(Cell::get) {
        park();
    }
    r
}

// --- Stopping the other vCPUs for a fork ----------------------------------

/// How many pauses are under way ([`pause_others`]): a fork taking its
/// snapshot, a copy of memory, an address space shared with other
/// processes settling its TLBs. vCPU threads wait before running guest code
/// again while there is one.
static PAUSED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Threads inside, or about to enter, `hv_vcpu_run`.
static RUNNING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static PAUSE: (Mutex<()>, std::sync::Condvar) = (Mutex::new(()), std::sync::Condvar::new());

/// Count this thread as running guest code, first waiting out a fork's
/// snapshot.
fn enter_run() {
    use std::sync::atomic::Ordering::SeqCst;
    loop {
        RUNNING.fetch_add(1, SeqCst);
        // The end looked at after the count: [`stop_guest`], which marks
        // the end before it reads the count, sees this thread or this
        // thread sees the end.
        if PAUSED.load(SeqCst) == 0 && !EXITING.load(SeqCst) {
            COUNTED.with(|c| c.set(true));
            return;
        }
        RUNNING.fetch_sub(1, SeqCst);
        if EXITING.load(SeqCst) {
            park();
        }
        let mut g = PAUSE.0.lock().unwrap_or_else(|e| e.into_inner());
        while PAUSED.load(SeqCst) != 0 && !EXITING.load(SeqCst) {
            g = PAUSE.1.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        drop(g);
        if EXITING.load(SeqCst) {
            park();
        }
    }
}

/// Stop every vCPU but the calling thread's (every one, from a thread
/// with none) and keep them stopped until [`resume_others`]: no guest code
/// runs meanwhile. Pauses can overlap; the vCPUs run again once each has
/// been ended.
pub(super) fn pause_others() {
    use std::sync::atomic::Ordering::SeqCst;
    PAUSED.fetch_add(1, SeqCst);
    let own = VCPU.with(Cell::get);
    loop {
        stop_others(own);
        if RUNNING.load(SeqCst) == 0 {
            return;
        }
        // SAFETY: plain host call.
        unsafe { libc::usleep(20) };
    }
}

/// Whether a vCPU other than the calling thread's exists.
pub(super) fn others_exist() -> bool {
    let own = VCPU.with(Cell::get);
    live_vcpus().iter().any(|&v| Some(v) != own)
}

/// End a pause [`pause_others`] began: the vCPUs run again once no other
/// is under way.
pub(super) fn resume_others() {
    let _g = PAUSE.0.lock().unwrap_or_else(|e| e.into_inner());
    PAUSED.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    PAUSE.1.notify_all();
}

/// Take a slot for the vCPU this thread is about to make ([`TAKEN`]):
/// false if every slot is taken.
fn take_slot() -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    let Some(at) =
        VCPU_SLOTS.iter().position(|s| s.compare_exchange(0, CREATING, SeqCst, SeqCst).is_ok())
    else {
        return false;
    };
    TAKEN.with(|c| c.set(Some(at)));
    true
}

/// Give back the slot this thread took and holds no vCPU in, if any.
/// Async-signal-safe.
fn give_back_slot() {
    if let Some(at) = TAKEN.with(Cell::take) {
        VCPU_SLOTS[at].store(0, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A vCPU slot's mark while its vCPU is being destroyed: no longer
/// stopped by others, still waited for by teardown.
const RETIRING: u64 = 1 << 63;
/// A vCPU slot's value while its thread makes the vCPU: not stopped by
/// others (there is nothing yet to stop), still waited for by teardown.
const CREATING: u64 = 1 << 62;

/// Threads inside [`stop_others`]' call on other threads' vCPUs.
static STOPPING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

thread_local! {
    /// This thread is inside [`stop_others`].
    static IN_STOP: Cell<bool> = const { Cell::new(false) };
}

/// Make every vCPU but `own` stop running guest code (`hv_vcpus_exit`). A
/// vCPU its thread is destroying meanwhile is not passed: the destroying
/// thread marks it first, then waits for every stop under way (see
/// [`retire_vcpu`]). Async-signal-safe.
fn stop_others(own: Option<hv_vcpu_t>) {
    use std::sync::atomic::Ordering::SeqCst;
    IN_STOP.with(|c| c.set(true));
    STOPPING.fetch_add(1, SeqCst);
    let mut ids = [0 as hv_vcpu_t; 256];
    let mut n = 0;
    for s in &VCPU_SLOTS {
        let v = s.load(SeqCst);
        if v != 0 && v & (RETIRING | CREATING) == 0 && Some(v - 1) != own {
            ids[n] = v - 1;
            n += 1;
        }
    }
    if n > 0 {
        // SAFETY: stopping other threads' vCPUs, which might be running and
        // are not destroyed before this returns.
        unsafe { hv_vcpus_exit(ids.as_mut_ptr(), n as u32) };
    }
    STOPPING.fetch_sub(1, SeqCst);
    IN_STOP.with(|c| c.set(false));
}

/// Destroy the calling thread's vCPU, if it has one; give back a slot it
/// took for one it has not made. Async-signal-safe.
fn retire_vcpu() {
    use std::sync::atomic::Ordering::SeqCst;
    give_back_slot();
    if let Some(id) = VCPU.with(|c| c.take()) {
        let slot = VCPU_SLOTS
            .iter()
            .find(|s| s.compare_exchange(id + 1, (id + 1) | RETIRING, SeqCst, SeqCst).is_ok());
        // No other thread's stop can still be passing it (one that read the
        // slot before the mark is counted in STOPPING); this thread's own
        // is not under way (see `on_signal`).
        while STOPPING.load(SeqCst) != 0 {
            std::hint::spin_loop();
        }
        // SAFETY: destroying this thread's own vCPU, which is not running.
        unsafe { hv_vcpu_destroy(id) };
        if let Some(s) = slot {
            s.store(0, SeqCst);
        }
    }
}

/// Every vCPU of the process, ones being made (as `hv_vcpu_t::MAX`, which
/// no thread's own is) and destroyed included.
fn live_vcpus() -> Vec<hv_vcpu_t> {
    use std::sync::atomic::Ordering::SeqCst;
    VCPU_SLOTS
        .iter()
        .map(|s| s.load(SeqCst))
        .filter(|&v| v != 0)
        .map(|v| if v & CREATING != 0 { hv_vcpu_t::MAX } else { (v & !RETIRING) - 1 })
        .collect()
}

/// Stop and destroy every vCPU, then the VM. Idempotent; safe to call from a
/// signal handler on a thread not inside `hv_vcpu_run`.
pub(super) fn teardown() {
    use std::sync::atomic::Ordering::SeqCst;
    if !VM_LIVE.load(SeqCst) {
        return;
    }
    // One thread tears down: another that ends the process meanwhile
    // gives up its vCPU and waits for the end.
    // SAFETY: plain host call.
    let me = unsafe { libc::pthread_self() } as u64;
    match TEARING.compare_exchange(0, me, SeqCst, SeqCst) {
        Ok(_) => {}
        // This thread faulted (or panicked) tearing down: the teardown
        // goes on from here once more, before the process can end; a fault
        // in that too gives up.
        Err(t) if t == me => {
            thread_local!(static AGAIN: Cell<bool> = const { Cell::new(false) });
            if AGAIN.replace(true) {
                return;
            }
        }
        Err(_) => park(),
    }
    stop_guest();
    // No call on the whole VM is under way as it goes (one this thread
    // was interrupted in aside).
    let mine = usize::from(IN_VM_CALL.with(Cell::get));
    while VM_CALLS.load(SeqCst) > mine {
        // SAFETY: plain host call.
        unsafe { libc::usleep(50) };
    }
    let own = VCPU.with(Cell::get);
    // Every other vCPU gone before the VM goes, however long that takes:
    // threads running guest code are stopped, ones blocked in a system
    // call are interrupted and destroy their vCPU from the wake signal's
    // handler, and one making its vCPU destroys it as it sees the end.
    // Both are sent again until none is left, for a thread that took
    // neither (one that had not yet registered for the wake).
    let mut rounds = 0u32;
    while live_vcpus().iter().any(|&v| Some(v) != own) {
        stop_others(own);
        thread::wake_others(host::WAKE_SIGNAL);
        for _ in 0..100 {
            if live_vcpus().iter().all(|&v| Some(v) == own) {
                break;
            }
            // SAFETY: plain host call.
            unsafe { libc::usleep(500) };
        }
        rounds += 1;
        if rounds == 20 {
            // A second on: said once, so a teardown that never ends is
            // seen for what it waits on.
            let left = live_vcpus().iter().filter(|&&v| Some(v) != own).count() as u64;
            record::Line::new()
                .s("the VM's teardown waits on ")
                .dec(left)
                .s(" vCPUs of other threads")
                .emit();
            let msg = b"fwe: the VM's teardown waits a second on vCPUs of other threads\n";
            // SAFETY: writing a diagnostic to standard error.
            unsafe { libc::write(2, msg.as_ptr().cast(), msg.len()) };
        }
    }
    retire_vcpu();
    destroy_vm();
}

/// Destroy the VM, its vCPUs gone ([`teardown`]).
fn destroy_vm() {
    // SAFETY: destroying this process's VM, every vCPU gone.
    let rc = unsafe { hv_vm_destroy() };
    if rc == 0 {
        VM_LIVE.store(false, std::sync::atomic::Ordering::SeqCst);
    } else {
        let msg = b"fwe: the VM could not be destroyed before exit\n";
        // SAFETY: writing a diagnostic to standard error.
        unsafe { libc::write(2, msg.as_ptr().cast(), msg.len()) };
    }
}

/// A guest thread ends: the last one ends the process.
fn exit_thread(code: i32) -> ! {
    use std::sync::atomic::Ordering::SeqCst;
    if crate::LIVE_THREADS.fetch_sub(1, SeqCst) == 1 {
        fwe_kernel::fdgroup::leave();
        super::group::leave(&stop_guest());
        fwe_kernel::procreg::exiting((code & 0xff) << 8);
        mark_exits();
        mem::finish_lazy();
        teardown();
        record::exit(code);
        // SAFETY: terminating the process, its VM gone.
        unsafe { libc::_exit(code) }
    }
    retire_vcpu();
    // SAFETY: ends the calling host thread; the process keeps running.
    unsafe { libc::pthread_exit(std::ptr::null_mut()) }
}

/// Park a vCPU thread for good once the process is ending: its vCPU is
/// destroyed, and a thread counted as running guest code ([`enter_run`])
/// is counted no more, which [`stop_guest`] waits for. (A thread parks
/// counted from inside [`hvf`] around `hv_vcpu_run`; kept in the count,
/// it would leave `stop_guest` waiting for good, under the kernel lock.)
fn park() -> ! {
    retire_vcpu();
    if COUNTED.with(|c| c.replace(false)) {
        RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
    loop {
        // SAFETY: plain host call.
        unsafe { libc::pause() };
    }
}

/// The handler for every signal the guest catches, and the wake signal:
/// record it and stop this thread's vCPU, so the run loop delivers it.
extern "C" fn on_signal(sig: libc::c_int, info: *mut libc::siginfo_t, _ctx: *mut libc::c_void) {
    // SAFETY: `info` is valid for SA_SIGINFO handlers.
    landed(sig, || unsafe { host::signal_info(sig, info) });
}

/// Host signal `sig` came for the guest, `info` what the guest is told of
/// it, made once it is known to be one ([`on_signal`], and [`on_fault`]
/// for a fault signal another process sent): recorded, and this thread's
/// vCPU stopped, so the run loop delivers it. In a signal handler.
fn landed(sig: libc::c_int, info: impl FnOnce() -> thread::SigInfo) {
    if EXITING.load(std::sync::atomic::Ordering::SeqCst) {
        // The process is ending: a thread not running guest code gives up
        // its vCPU now (one inside hv_vcpu_run does as the run returns).
        // Not in the middle of a call on the vCPU, nor of this thread's
        // own stop of the others (which a retirement waits for).
        if IN_HVF.with(Cell::get) || IN_STOP.with(Cell::get) {
            RETIRE_AFTER.with(|c| c.set(true));
        } else if !IN_RUN.with(Cell::get) {
            retire_vcpu();
        }
        return;
    }
    if sig == libc::SIGXCPU && !fwe_kernel::rlimits::cpu_signal() {
        // Past the hard CPU limit: the process ends.
        return;
    }
    // A wait this thread is about to begin, or is in, ends for it.
    thread::poke_wait();
    if sig == host::WAKE_SIGNAL {
        // Signals the host lacks, queued by another process.
        fwe_kernel::signal::take_notes();
    } else {
        // The host's own SIGINFO (Ctrl-T), no relay: nothing on Linux.
        // Before the note is looked at for the siginfo.
        if sig == host::KILL_RELAY && !host::kill_relayed() {
            return;
        }
        let info = info();
        // The relayed form of a guest's SIGKILL (see host::KILL_RELAY).
        let lsig = if sig == host::KILL_RELAY {
            fwe_abi::signal::SIGKILL
        } else {
            host::signal_to_linux(sig)
        };
        // A stop signal from the host (its terminal's), or one fwe sends
        // as the host's, is pending as of now.
        if fwe_kernel::signal::stops(lsig) {
            fwe_kernel::signal::stop_sent_now();
        }
        // The host's SIGCONT is the guest's only from outside fwe.
        if lsig != fwe_abi::signal::SIGCONT || fwe_kernel::signal::host_continued(info.pid) {
            thread::post_landed(lsig, info);
        }
    }
    if let Some(mut vcpu) = VCPU.with(Cell::get) {
        // SAFETY: stopping this thread's own vCPU, if it is running.
        unsafe { hv_vcpus_exit(&mut vcpu, 1) };
    }
}

fn install(sig: libc::c_int, flags: libc::c_int) {
    // SAFETY: installing a fully initialized sigaction.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO | flags;
        libc::sigfillset(&mut sa.sa_mask);
        libc::sigaction(sig, &sa, std::ptr::null_mut());
    }
}

fn set_host_signal(sig: u64, how: HostSignal) {
    let Some(h) = host::signal_to_host(sig) else { return };
    // A signal whose default action ends the process is caught all the same,
    // so the process ends through the kernel's default action, which tears
    // the VM down first, never by the host's with the VM alive. The kernel
    // already asks for that (`Kernel::sync_host_signal`); this keeps it the
    // VM's own guarantee.
    let how = match how {
        HostSignal::Default
            if fwe_abi::signal::default_action(sig) == fwe_abi::signal::Default::Terminate =>
        {
            HostSignal::Catch { flags: 0 }
        }
        other => other,
    };
    match how {
        HostSignal::Catch { flags } => {
            let mut f = 0;
            if sig == fwe_abi::signal::SIGCHLD && flags & fwe_abi::signal::SA_NOCLDSTOP != 0 {
                f |= libc::SA_NOCLDSTOP;
            }
            install(h, f);
        }
        // SAFETY: resetting a disposition.
        HostSignal::Default => unsafe {
            libc::signal(h, libc::SIG_DFL);
        },
        // SAFETY: ignoring a signal.
        HostSignal::Ignore => unsafe {
            libc::signal(h, libc::SIG_IGN);
        },
    }
}

/// Linux protections for ELF segment flags.
fn prot_of(flags: u32) -> u64 {
    let mut p = 0;
    if flags & PF_R != 0 {
        p |= mman::PROT_READ;
    }
    if flags & PF_W != 0 {
        p |= mman::PROT_WRITE;
    }
    if flags & PF_X != 0 {
        p |= mman::PROT_EXEC;
    }
    p
}

/// The fault signals: a fault in fwe's own code raises them on the host,
/// and another process can send them. (The guest's own faults are VM
/// exits.)
const FAULT_SIGNALS: [libc::c_int; 5] =
    [libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE, libc::SIGTRAP];

/// A fault signal ([`FAULT_SIGNALS`]). macOS's siginfo does not tell a
/// fault from one of these another process sent: a sent one comes with a
/// fault's code and no sender. Another fwe process leaves a note before it
/// sends one ([`fwe_kernel::signote`]), which makes it the guest's, as any
/// other signal ([`landed`]); a genuine fault that coincides with a note
/// faults again, without one. Anything else is a fault in fwe's own code,
/// which the kernel's checked copies recover from (`EFAULT`), or a signal
/// from outside fwe: either way the VM goes, and the process ends of the
/// signal's default action. It never runs on without its VM.
extern "C" fn on_fault(sig: libc::c_int, info: *mut libc::siginfo_t, ctx: *mut libc::c_void) {
    if let Some(note) = fwe_kernel::signote::take(sig) {
        let lsig = host::signal_to_linux(sig);
        landed(sig, || host::sent_info(lsig, note));
        return;
    }
    // A fault signal whose syndrome is no abort of the instruction it
    // interrupts is no fault of fwe's here (the guest's faults are the
    // VM's exits, never the host's signals): one a process that is not
    // fwe's sent, a signal for the guest, or one the host left pending
    // from a fault already handled, whose instruction faults again if it
    // still does ([`crate::trap`]'s handler tells them apart so too).
    if matches!(sig, libc::SIGSEGV | libc::SIGBUS) {
        // SAFETY: the kernel passes a valid ucontext for SA_SIGINFO handlers.
        let esr = unsafe { (*(*(ctx as *mut crate::trap::Ucontext)).uc_mcontext).es.esr };
        if !matches!((esr >> 26) & 0x3f, 0x20 | 0x21 | 0x22 | 0x24 | 0x25 | 0x26) {
            // SAFETY: `info` is valid for SA_SIGINFO handlers.
            let code = unsafe { (*info).si_code };
            if code > 0 && code < 0x10000 {
                return;
            }
            // SAFETY: `info` is valid for SA_SIGINFO handlers.
            landed(sig, || unsafe { host::signal_info(sig, info) });
            return;
        }
    }
    // SAFETY: the kernel passes a valid ucontext for SA_SIGINFO handlers.
    let ss = unsafe { &mut (*(*(ctx as *mut crate::trap::Ucontext)).uc_mcontext).ss };
    if let Some(resume) = uaccess::fixup(ss.pc) {
        ss.pc = resume;
        return;
    }
    // A bug in fwe itself, or a signal from outside: take the VM down
    // before dying of it.
    teardown();
    // SAFETY: the default action, and the signal raised again on this
    // thread, which blocks it until the handler returns: the process ends
    // of it then, whether or not an instruction faults again (a signal
    // another process sent has none).
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Block every signal a guest can receive, the wake signal and the kill
/// relay, on the calling thread.
fn block_guest_signals() {
    let mut all = host::host_sigset(u64::MAX);
    // SAFETY: an initialized signal set.
    unsafe {
        libc::sigaddset(&mut all, host::WAKE_SIGNAL);
        libc::sigaddset(&mut all, host::KILL_RELAY);
    }
    host::block_signals(&all);
}

fn mem_error(what: &str, e: i32) -> Error {
    Error::Unsupported(format!("{what} failed: errno {e}"))
}

/// Where an image ended up.
struct Placed {
    /// Added to the image's link addresses.
    bias: u64,
    entry: u64,
    phdr: Option<u64>,
    phnum: u16,
    phent: u16,
    end: u64,
}

/// Load `elf` into the guest's memory: a non-PIE image at its link address
/// (backed by slab memory elsewhere when that address is outside the slab,
/// and translated), a PIE one wherever there is room. Its pages get the
/// segments' protections, its code `PROT_BTI` with `bti`; the gaps between
/// segments are left inaccessible.
fn place(elf: &Elf<'_>, bti: bool) -> Result<Placed, Error> {
    let plan = LoadPlan::new(elf, PAGE);
    let rw = mman::PROT_READ | mman::PROT_WRITE;
    let guest = if elf.is_pie() {
        mem::map_anywhere(plan.len, rw).map_err(|e| mem_error("placing the image", e))?
    } else {
        let end = plan.start.saturating_add(plan.len);
        if end > vm::CODE_VA {
            return Err(Error::Unsupported(format!(
                "linked at {:#x}..{end:#x}, past the VM's address space (it ends at {:#x})",
                plan.start,
                vm::CODE_VA
            )));
        }
        mem::map_fixed(plan.start, plan.len, rw).map_err(|e| mem_error("placing the image", e))?;
        plan.start
    };
    let bias = guest - plan.start;
    for ph in elf.loads() {
        let src = &elf.data[ph.offset as usize..(ph.offset + ph.filesz) as usize];
        uaccess::write_from(ph.vaddr + bias, src).map_err(|e| mem_error("loading the image", e))?;
        mem::code_written(uaccess::g2h(ph.vaddr + bias), src.len() as u64);
    }
    mem::protect(guest, plan.len, mman::PROT_NONE)
        .map_err(|e| mem_error("protecting the image", e))?;
    for run in &plan.runs {
        let off = run.start - plan.start;
        let mut prot = prot_of(run.prot);
        if bti && prot & mman::PROT_EXEC != 0 {
            prot |= mman::PROT_BTI;
        }
        mem::protect(guest + off, run.len, prot)
            .map_err(|e| mem_error("protecting the image", e))?;
    }
    let (_, hi) = elf.bounds();
    Ok(Placed {
        bias,
        entry: elf.entry + bias,
        phdr: elf.phdr_vaddr().map(|a| a + bias),
        phnum: elf.phnum,
        phent: elf.phentsize,
        end: hi + bias,
    })
}

/// `movz x8, #139; svc #0`: the `rt_sigreturn` trampoline.
const SIGRETURN: [u32; 2] = [0xd280_1168, 0xd400_0001];

/// Create this process's VM, and from then on make every way out of the
/// process tear it down first: no host fork, fwe's own fault handlers (and
/// the panic hook every fwe has, [`crate::end_on_panic`]).
/// Hypervisor.framework runs threads of its own, which inherit the mask of
/// the thread that creates the VM: with every guest signal blocked there,
/// the host delivers signals only to the vCPU threads, whose masks follow
/// the guest's.
pub(super) fn become_vm_process() -> Result<(), String> {
    block_guest_signals();
    // Code fwe writes (a tracer's breakpoint) is fetched afresh by the VM,
    // and by the stand-in's translations.
    fwe_kernel::procmem::on_code_written(mem::code_written);
    // From before the VM exists, no host signal ends the process by the
    // host's default action: every one whose default ends it is caught (for
    // the guest, whose default action tears the VM down first) until the
    // kernel sets the guest's dispositions, which keep that. A fork child,
    // started afresh, would otherwise have the host's defaults while a
    // signal sent to it at once arrives. One ignored as the process
    // started stays ignored.
    for lsig in 1..=fwe_abi::signal::SIGSYS {
        if fwe_abi::signal::default_action(lsig) != fwe_abi::signal::Default::Terminate
            || lsig == fwe_abi::signal::SIGKILL
        {
            continue;
        }
        let Some(h) = host::signal_to_host(lsig) else { continue };
        // SAFETY: querying the disposition into a zeroed sigaction.
        let ignored = unsafe {
            let mut old: libc::sigaction = std::mem::zeroed();
            libc::sigaction(h, std::ptr::null(), &mut old);
            old.sa_sigaction == libc::SIG_IGN
        };
        if !ignored && !matches!(h, libc::SIGSEGV | libc::SIGBUS) {
            install(h, 0);
        }
    }
    vm::create()?;
    VM_LIVE.store(true, std::sync::atomic::Ordering::SeqCst);
    fwe_kernel::forbid_fork();
    // The guest's memory is the VM's, not the process's the Mac's Vulkan
    // driver works in.
    fwe_kernel::vulkan::device::absent();
    install(host::WAKE_SIGNAL, 0);
    install(host::KILL_RELAY, 0);
    for sig in FAULT_SIGNALS {
        // SAFETY: installing a fully initialized sigaction.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_fault as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO;
            // As for the guest's signals ([`install`]): one that is the
            // guest's is recorded with every other blocked.
            libc::sigfillset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
    Ok(())
}

/// Run `path` (already read into `data`) in the VM. Returns only on failure.
pub fn run(
    path: &Path,
    data: &[u8],
    args: &[OsString],
    env: &[OsString],
    options: &Options,
) -> Error {
    let mode = if super::standin::active() { "start (stand-in)" } else { "start" };
    record::event(mode, path.as_os_str().as_bytes());
    match start(path, data, args, env, options) {
        Ok(never) => match never {},
        Err(e) => {
            // A start that failed once the VM exists (an image that cannot
            // be placed, say): the VM goes before fwe exits with the error.
            teardown();
            e
        }
    }
}

fn start(
    path: &Path,
    data: &[u8],
    args: &[OsString],
    env: &[OsString],
    options: &Options,
) -> Result<std::convert::Infallible, Error> {
    // The guest's pages are Linux's 4 KiB ones: its own page tables say so.
    let page = PAGE;
    let tracer = options.strace;
    // Hypervisor.framework runs threads of its own, which inherit the mask
    // of the thread that creates them. With every guest signal blocked
    // there, the host delivers signals only to the vCPU threads, whose masks
    // follow the guest's. The mask fwe started with is the guest's own.
    let inherited_mask = host::blocked_signals();
    let why = crate::vm_reason(data).unwrap_or_default();
    let unsupported = |e: String| {
        Error::Unsupported(format!(
            "this program needs the hypervisor backend ({why}), and creating the VM failed \
             ({e}); fwe must be signed with the com.apple.security.hypervisor entitlement \
             (see docs/hypervisor.md) on a Mac with hypervisor support"
        ))
    };
    // Asking the framework anything needs the entitlement too.
    let layout = vm::layout().map_err(unsupported)?;
    window::reserve(layout.slab).map_err(Error::Unsupported)?;
    become_vm_process().map_err(unsupported)?;
    let mut fs = crate::open_fs(options)?;

    let elf = Elf::parse(data).map_err(Error::Elf)?;
    mem::init();
    // The first vCPU now: it tells what the VM offers (BTI decides how the
    // images are mapped).
    let vcpu = Vcpu::create().map_err(Error::Unsupported)?;
    let features = vm::features();
    fwe_kernel::signal::set_bti(features.bti);
    // BTI as Linux applies it at load: to the interpreter where there is
    // one (it applies BTI to the program and its libraries itself), else to
    // a static program; each only if built for BTI.
    let has_interp = elf.interpreter().map_err(Error::Elf)?.is_some();
    let built_bti = |e: &Elf<'_>| e.aarch64_features() & fwe_elf::AARCH64_FEATURE_BTI != 0;
    let exe = place(&elf, features.bti && !has_interp && built_bti(&elf))?;
    // The program's file is told by `/proc/self/exe` when listed.
    fwe_kernel::maps::record().loaded(&elf, exe.bias, page, fwe_kernel::maps::Name::Exe, (0, 0));
    let interp = match elf.interpreter().map_err(Error::Elf)? {
        Some(ip) => {
            let idata = fs.read(ip).map_err(|e| {
                Error::Unsupported(format!(
                    "loading the dynamic linker {}: errno {e}",
                    String::from_utf8_lossy(ip)
                ))
            })?;
            let ielf = Elf::parse(&idata).map_err(Error::Elf)?;
            if !ielf.is_pie() {
                return Err(Error::Unsupported(
                    "the dynamic linker is not position-independent".into(),
                ));
            }
            let placed = place(&ielf, features.bti && built_bti(&ielf))?;
            let name = fwe_kernel::maps::Name::Path(ip.into());
            fwe_kernel::maps::record().loaded(
                &ielf,
                placed.bias,
                page,
                name,
                fs.file_id(ip).unwrap_or((0, 0)),
            );
            Some(placed)
        }
        None => None,
    };

    // The break: a reserved range the guest's `brk` maps page by page.
    let brk_start =
        mem::reserve_brk(Brk::RESERVATION).map_err(|e| mem_error("reserving the break", e))?;
    let brk = Brk { start: brk_start, current: brk_start, limit: brk_start + Brk::RESERVATION };
    let _ = exe.end;

    // The stack, with an inaccessible guard page below it.
    let rw = mman::PROT_READ | mman::PROT_WRITE;
    let stack_base =
        mem::map_anywhere(STACK_SIZE + page, rw).map_err(|e| mem_error("making the stack", e))?;
    mem::protect(stack_base, page, mman::PROT_NONE).map_err(|e| mem_error("the stack guard", e))?;
    let stack_top = stack_base + page + STACK_SIZE;
    fwe_kernel::maps::record().set_stack(stack_base + page, stack_top);
    fwe_kernel::maps::record().set_heap(brk.start, brk.start, brk.limit);

    let (mut hwcap, mut hwcap2) = hwcap::detect();
    // The VM's own pointer authentication and BTI, not the host's.
    hwcap2 &= !fwe_abi::hwcap2::BTI;
    if features.bti {
        hwcap2 |= fwe_abi::hwcap2::BTI;
    }
    if features.pac {
        hwcap |= fwe_abi::hwcap::PACA;
    }
    if features.pacg {
        hwcap |= fwe_abi::hwcap::PACG;
    }
    // The credentials the program starts with, as its kernel will have
    // them.
    let ids = crate::start_aux_ids(options)?;
    let mut aux = vec![
        (auxv::AT_HWCAP, hwcap),
        (auxv::AT_PAGESZ, page),
        (auxv::AT_CLKTCK, 100),
        (auxv::AT_PHENT, exe.phent as u64),
        (auxv::AT_PHNUM, exe.phnum as u64),
        (auxv::AT_BASE, interp.as_ref().map_or(0, |i| i.bias)),
        (auxv::AT_FLAGS, 0),
        (auxv::AT_ENTRY, exe.entry),
        (auxv::AT_UID, u64::from(ids.uid)),
        (auxv::AT_EUID, u64::from(ids.euid)),
        (auxv::AT_GID, u64::from(ids.gid)),
        (auxv::AT_EGID, u64::from(ids.egid)),
        (auxv::AT_SECURE, u64::from(ids.secure)),
        (auxv::AT_HWCAP2, hwcap2),
        (auxv::AT_MINSIGSTKSZ, fwe_abi::signal::MINSIGSTKSZ),
    ];
    if let Some(phdr) = exe.phdr {
        aux.push((auxv::AT_PHDR, phdr));
    }
    let arg_bytes: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
    let env_bytes: Vec<&[u8]> = env.iter().map(|e| e.as_bytes()).collect();
    let execfn = &crate::guest_execfn(path, options);
    let mut random = [0u8; 16];
    host::fill_random(&mut random);
    let image =
        stack::InitialStack { args: &arg_bytes, env: &env_bytes, execfn, auxv: &aux, random }
            .build(stack_top);
    uaccess::write_from(image.sp, &image.bytes).map_err(|e| mem_error("writing the stack", e))?;

    // The rt_sigreturn trampoline.
    let tramp = mem::map_anywhere(page, rw).map_err(|e| mem_error("the trampoline", e))?;
    let words: Vec<u8> = SIGRETURN.iter().flat_map(|w| w.to_le_bytes()).collect();
    uaccess::write_from(tramp, &words).map_err(|e| mem_error("the trampoline", e))?;
    mem::code_written(uaccess::g2h(tramp), words.len() as u64);
    mem::protect(tramp, page, mman::PROT_READ | mman::PROT_EXEC)
        .map_err(|e| mem_error("the trampoline", e))?;
    // No vCPU has run: nothing can hold an old translation.
    vm::flushed_without_vcpus();

    let entry = interp.as_ref().map_or(exe.entry, |i| i.entry);
    if tracer.enabled {
        tracer.note(&format!(
            "hypervisor backend: exe entry {:#x}, image translated to host {:#x}, \
             interp base {:#x}, brk {brk_start:#x}, stack top {stack_top:#x}",
            exe.entry,
            uaccess::g2h(exe.entry),
            interp.as_ref().map_or(0, |i| i.bias),
        ));
    }

    let exe = fs.exe_fd_target().unwrap_or_else(|| crate::guest_exe_path(path, options, &fs));
    let named = options
        .comm
        .clone()
        .unwrap_or_else(|| fwe_kernel::fs::exec_name(&crate::guest_execfn(path, options), &exe));
    fs.set_proc_info(exe, &named, cmdline(&arg_bytes), ncpu(), hostname());
    if let Some(fd) = crate::open_program(path, options, &fs) {
        fs.set_exe_fd(Some(fd));
    }
    fs.set_auxv(image.auxv.clone());
    fs.publish();
    thread::init_main(fwe_kernel::pidns::adopt(&fs.ns, 0));
    fwe_kernel::procreg::own_namespaces(fs.ns_dirs());
    if options.exec_state.is_none() {
        fwe_kernel::signote::job_reset();
    }
    // A subreaper stays one across execve; a namespace's init is one.
    fwe_kernel::reaper::start_if_reaper();
    let mut k = Kernel::new(HvPlatform, page, brk, Some(fs), tracer);
    crate::apply_exec_state(&mut k, options, path)?;
    k.set_sigreturn_trampoline(tramp);
    k.adopt_host_signals();
    thread::set_mask(inherited_mask);
    *kernel() = Some(k);

    let mut regs = Regs { sp: image.sp, pc: entry, ..Regs::default() };
    // A traced program stops for its tracer before its first instruction,
    // as after any `execve`.
    KERNEL.exec_stops(&mut regs);
    vcpu.run(regs)
}

/// The virtual counter offset all vCPUs share, `u64::MAX` before the first.
static VTIMER_OFFSET: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);

/// Make `offset` the process's virtual counter offset (a fork child takes
/// its parent's), before any vCPU exists.
pub(super) fn use_vtimer_offset(offset: u64) {
    VTIMER_OFFSET.store(offset, std::sync::atomic::Ordering::SeqCst);
}

/// One vCPU, created on and run by the calling host thread.
pub(super) struct Vcpu {
    id: hv_vcpu_t,
    exit: *mut hv_vcpu_exit_t,
}

// Exception classes (ESR bits 31:26).
const EC_UNKNOWN: u64 = 0x00;
const EC_WFX: u64 = 0x01;
const EC_SYSREG: u64 = 0x18;
const EC_SVC64: u64 = 0x15;
const EC_HVC64: u64 = 0x16;
const EC_IABT_LOWER: u64 = 0x20;
const EC_PC_ALIGN: u64 = 0x22;
const EC_DABT_LOWER: u64 = 0x24;
const EC_SP_ALIGN: u64 = 0x26;
const EC_BRK64: u64 = 0x3c;

impl Vcpu {
    pub(super) fn create() -> Result<Vcpu, String> {
        let mut id = 0;
        let mut exit = std::ptr::null_mut();
        // Its slot taken first, so a teardown from here on waits for it
        // (and one under way already is seen by the look in `hvf`, which
        // gives the slot back and stops instead of making the vCPU).
        if !take_slot() {
            return Err("too many vCPUs".into());
        }
        // Known as this thread's at once, so an end of the process during
        // the call destroys it.
        let rc = hvf(|| {
            // SAFETY: out-parameters for a vCPU owned by this thread.
            let rc = unsafe { hv_vcpu_create(&mut id, &mut exit, std::ptr::null_mut()) };
            if rc == 0 {
                let at = TAKEN.with(Cell::take).expect("the slot taken for the vCPU");
                VCPU_SLOTS[at].store(id + 1, std::sync::atomic::Ordering::SeqCst);
                VCPU.with(|c| c.set(Some(id)));
            }
            rc
        });
        if rc != 0 {
            give_back_slot();
        }
        check(rc, "hv_vcpu_create")?;
        let v = Vcpu { id, exit };
        // What the VM offers, asked of its first vCPU.
        let isar1 = v.get_sys(HV_SYS_REG_ID_AA64ISAR1_EL1);
        let pfr1 = v.get_sys(HV_SYS_REG_ID_AA64PFR1_EL1);
        let features = vm::set_features(vm::Features::from_id_registers(isar1, pfr1));
        for (reg, value) in vm::system_registers() {
            v.set_sys(reg, value);
        }
        if features.pac {
            for (&reg, value) in HV_SYS_REG_PAC_KEYS.iter().zip(thread_keys()) {
                v.set_sys(reg, value);
            }
        }
        // Every vCPU of the process reads the same virtual counter: the
        // first one's offset (or a fork parent's) is everyone's.
        use std::sync::atomic::Ordering::SeqCst;
        match VTIMER_OFFSET.load(SeqCst) {
            u64::MAX => VTIMER_OFFSET.store(v.vtimer_offset(), SeqCst),
            offset => v.set_vtimer_offset(offset),
        }
        Ok(v)
    }

    fn get(&self, reg: hv_reg_t) -> u64 {
        let mut v = 0;
        // SAFETY: reading a register of this thread's vCPU.
        hvf(|| unsafe { hv_vcpu_get_reg(self.id, reg, &mut v) });
        v
    }

    fn set(&self, reg: hv_reg_t, v: u64) {
        // SAFETY: writing a register of this thread's vCPU.
        hvf(|| unsafe { hv_vcpu_set_reg(self.id, reg, v) });
    }

    fn get_sys(&self, reg: hv_sys_reg_t) -> u64 {
        let mut v = 0;
        // SAFETY: reading a system register of this thread's vCPU.
        hvf(|| unsafe { hv_vcpu_get_sys_reg(self.id, reg, &mut v) });
        v
    }

    fn set_sys(&self, reg: hv_sys_reg_t, v: u64) {
        // SAFETY: writing a system register of this thread's vCPU.
        hvf(|| unsafe { hv_vcpu_set_sys_reg(self.id, reg, v) });
    }

    /// The guest's registers, with `pc` and `pstate` as given.
    fn regs(&self, pc: u64, pstate: u64) -> Regs {
        let mut r = Regs { pc, pstate, sp: self.get_sys(HV_SYS_REG_SP_EL0), ..Regs::default() };
        for (i, x) in r.x.iter_mut().enumerate() {
            *x = self.get(HV_REG_X0 + i as u32);
        }
        let mut fp = FpRegs {
            fpsr: self.get(HV_REG_FPSR) as u32,
            fpcr: self.get(HV_REG_FPCR) as u32,
            ..FpRegs::default()
        };
        for (i, v) in fp.v.iter_mut().enumerate() {
            // SAFETY: reading a SIMD register of this thread's vCPU.
            hvf(|| unsafe { hv_vcpu_get_simd_fp_reg(self.id, i as u32, v) });
        }
        r.fp = fp;
        r
    }

    /// Resume the guest at EL0 with `r`.
    fn set_regs(&self, r: &Regs) {
        for (i, &x) in r.x.iter().enumerate() {
            self.set(HV_REG_X0 + i as u32, x);
        }
        self.set_sys(HV_SYS_REG_SP_EL0, r.sp);
        self.set(HV_REG_PC, r.pc);
        // EL0t with only the flags EL0 can hold (NZCV, SSBS, DIT, TCO,
        // BTYPE): a signal frame can hold anything, as on Linux, which
        // sanitises it the same way.
        const USER_PSTATE: u64 = 0xf000_0000 | (1 << 12) | (1 << 24) | (1 << 25) | 0xc00;
        self.set(HV_REG_CPSR, r.pstate & USER_PSTATE);
        self.set(HV_REG_FPSR, r.fp.fpsr as u64);
        self.set(HV_REG_FPCR, r.fp.fpcr as u64);
        for (i, v) in r.fp.v.iter().enumerate() {
            // SAFETY: writing a SIMD register of this thread's vCPU from 16
            // readable bytes.
            hvf(|| unsafe { set_simd_fp_reg(self.id, i as u32, v) });
        }
    }

    pub(super) fn set_thread_pointer(&self, tpidr: u64) {
        self.set_sys(HV_SYS_REG_TPIDR_EL0, tpidr);
    }

    pub(super) fn vtimer_offset(&self) -> u64 {
        let mut offset = 0;
        // SAFETY: reading this thread's vCPU's timer offset.
        hvf(|| unsafe { hv_vcpu_get_vtimer_offset(self.id, &mut offset) });
        offset
    }

    fn set_vtimer_offset(&self, offset: u64) {
        // SAFETY: setting this thread's vCPU's timer offset.
        hvf(|| unsafe { hv_vcpu_set_vtimer_offset(self.id, offset) });
    }

    /// Run the guest from `regs` until the process ends.
    pub(super) fn run(&self, mut regs: Regs) -> ! {
        // The process's waits from here on are the program's.
        fwe_kernel::procstore::entered();
        // What is pending acted on before the first instruction of a new
        // process or thread, as Linux acts on it as the call returns to the
        // program: the SIGSTOP a tracer that follows it starts it with.
        KERNEL.deliver_pending(&mut regs);
        self.set_regs(&regs);
        loop {
            if EXITING.load(std::sync::atomic::Ordering::SeqCst) {
                park();
            }
            // The host mask the guest's mask calls for is in force while it
            // runs, as in the native backend.
            let mask = host::host_mask_for(thread::mask());
            enter_run();
            // After the page tables lost a translation, resume through the
            // TLB stub: it invalidates every vCPU's TLBs, then returns to
            // the guest where it was.
            let flush = vm::Flush::needed();
            if flush.is_some() {
                self.set_sys(HV_SYS_REG_ELR_EL1, self.get(HV_REG_PC));
                self.set_sys(HV_SYS_REG_SPSR_EL1, self.get(HV_REG_CPSR));
                self.set(HV_REG_PC, vm::TLB_STUB);
                // EL1h, interrupts masked.
                self.set(HV_REG_CPSR, 0x3c5);
            }
            host::set_signal_mask(&mask);
            // SAFETY: plain host calls; `exit` is HVF's record for this vCPU.
            let (rc, exit) = unsafe {
                IN_RUN.with(|r| r.set(true));
                let rc = hvf(|| hv_vcpu_run(self.id));
                IN_RUN.with(|r| r.set(false));
                (rc, &*self.exit)
            };
            RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            COUNTED.with(|c| c.set(false));
            if EXITING.load(std::sync::atomic::Ordering::SeqCst) {
                park();
            }
            if rc != 0 {
                fatal(&format!("hv_vcpu_run failed: {rc:#x}"));
            }
            if let Some(f) = flush {
                let pc = self.get(HV_REG_PC);
                if (vm::TLB_STUB..vm::TLB_STUB + 16).contains(&pc) {
                    // Stopped inside the stub: back to the guest's state;
                    // the flush is taken again next time.
                    self.set(HV_REG_PC, self.get_sys(HV_SYS_REG_ELR_EL1));
                    self.set(HV_REG_CPSR, self.get_sys(HV_SYS_REG_SPSR_EL1));
                } else {
                    f.done();
                }
            }
            match exit.reason {
                HV_EXIT_REASON_EXCEPTION => {
                    let syndrome = exit.exception.syndrome;
                    match syndrome >> 26 {
                        EC_HVC64 => regs = self.handle_el0_exception(),
                        // A stage-2 abort: the guest touched memory it has
                        // not mapped (or not for this access).
                        EC_DABT_LOWER | EC_IABT_LOWER => {
                            regs = self.regs(self.get(HV_REG_PC), self.get(HV_REG_CPSR));
                            // (A lower level's abort, as EL1 would see it.)
                            fault(
                                &mut regs,
                                fwe_abi::signal::SIGSEGV,
                                exit.exception.virtual_address,
                                Some(syndrome),
                            );
                        }
                        // `wfi`/`wfe`, which Linux lets EL0 execute: the
                        // wait is over.
                        EC_WFX => {
                            regs = self.regs(self.get(HV_REG_PC) + 4, self.get(HV_REG_CPSR));
                        }
                        // A system register access the hypervisor traps.
                        EC_SYSREG => regs = self.sysreg(syndrome),
                        ec => fatal(&format!(
                            "unexpected VM exit: EC {ec:#x}, syndrome {syndrome:#x}, pc {:#x}",
                            self.get(HV_REG_PC)
                        )),
                    }
                }
                HV_EXIT_REASON_CANCELED => {
                    // A signal for the guest (or the wake signal).
                    regs = self.regs(self.get(HV_REG_PC), self.get(HV_REG_CPSR));
                    KERNEL.deliver_pending(&mut regs);
                }
                HV_EXIT_REASON_VTIMER_ACTIVATED => continue,
                other => fatal(&format!("unexpected VM exit reason {other}")),
            }
            // Whatever the exit, a signal that became deliverable meanwhile
            // (one a sigreturn just unblocked, or one the kernel queued
            // itself) is delivered now, not at the next system call.
            if thread::deliverable() != 0 {
                KERNEL.deliver_pending(&mut regs);
            }
            self.set_regs(&regs);
        }
    }

    /// A trapped system register access (ESR ISS for EC 0x18): a read of
    /// `CNTPCT_EL0`, the physical counter Linux lets EL0 read, is emulated
    /// with the virtual one the guest sees, and a read of an ID register
    /// as Linux emulates it ([`Self::emulate_mrs`]); anything else is
    /// `SIGILL`.
    fn sysreg(&self, syndrome: u64) -> Regs {
        let pc = self.get(HV_REG_PC);
        let mut regs = self.regs(pc, self.get(HV_REG_CPSR));
        let iss = syndrome & 0x1ff_ffff;
        if self.emulate_mrs(&mut regs, mrs_of(iss)) {
            return regs;
        }
        let read = iss & 1 == 1;
        let rt = ((iss >> 5) & 0x1f) as usize;
        let key =
            (iss >> 10 & 0xf, iss >> 14 & 0x7, iss >> 17 & 0x7, iss >> 20 & 0x3, iss >> 1 & 0xf);
        // (CRn, Op1, Op2, Op0, CRm) of CNTPCT_EL0 and CNTPCTSS_EL0.
        if read && (key == (14, 3, 1, 3, 0) || key == (14, 3, 5, 3, 0)) {
            let mut offset = 0;
            // SAFETY: reading this thread's vCPU's timer offset.
            hvf(|| unsafe { hv_vcpu_get_vtimer_offset(self.id, &mut offset) });
            // SAFETY: plain host call.
            let now = unsafe { mach_absolute_time() };
            if rt != 31 {
                regs.x[rt] = now.wrapping_sub(offset);
            }
            regs.pc = pc + 4;
            return regs;
        }
        fault(&mut regs, fwe_abi::signal::SIGILL, pc, None);
        regs
    }

    /// An `mrs` (instruction `word`, at `regs.pc`) of a register Linux lets
    /// user space read and the CPU refuses at EL0 (the ID registers): its
    /// value, as Linux shows the vCPU's ([`fwe_kernel::cpuid::sanitized`]),
    /// in its target register, and the guest goes on past it. Whether it
    /// was one.
    fn emulate_mrs(&self, regs: &mut Regs, word: u32) -> bool {
        let Some((rt, crm, op2)) = fwe_kernel::cpuid::emulated(word) else { return false };
        // The register's encoding for Hypervisor.framework: op0 3, op1 0,
        // CRn 0.
        let id = 0xc000 | u16::from(crm) << 3 | u16::from(op2);
        let value = match (crm, op2) {
            (0, 0) => self.get_sys(id),
            (0, 5) => fwe_kernel::cpuid::MPIDR,
            (0, _) => 0,
            _ => fwe_kernel::cpuid::sanitized(crm, op2, self.get_sys(id)),
        };
        if rt != 31 {
            regs.x[rt] = value;
        }
        regs.pc += 4;
        true
    }

    /// The guest took an exception at EL0, which our vector turned into
    /// `hvc`: handle it and return the registers to resume with.
    fn handle_el0_exception(&self) -> Regs {
        let esr = self.get_sys(HV_SYS_REG_ESR_EL1);
        let elr = self.get_sys(HV_SYS_REG_ELR_EL1);
        let spsr = self.get_sys(HV_SYS_REG_SPSR_EL1);
        let far = self.get_sys(HV_SYS_REG_FAR_EL1);
        let mut regs = self.regs(elr, spsr);
        use fwe_abi::signal as s;
        match esr >> 26 {
            EC_SVC64 => {
                count_exit(Exit::Call);
                // ELR is past the `svc`; the kernel advances pc past the
                // trapping instruction itself.
                regs.pc = elr - 4;
                syscall(self, &mut regs);
            }
            EC_BRK64 => fault(&mut regs, s::SIGTRAP, elr, Some(esr)),
            // At the misaligned pc (FAR holds it), or at sp (FAR is
            // unknown for sp), as Linux reports them.
            EC_PC_ALIGN => fault(&mut regs, s::SIGBUS, far, Some(esr)),
            EC_SP_ALIGN => {
                let sp = regs.sp;
                fault(&mut regs, s::SIGBUS, sp, Some(esr));
            }
            EC_DABT_LOWER | EC_IABT_LOWER => {
                // A translation fault (DFSC/IFSC 0b0001xx) a vfork child
                // takes on memory it has not fetched yet: fetched now, the
                // access is tried again.
                if esr & 0x3c == 0x04 && mem::demand(far) {
                    count_exit(Exit::Fetched);
                    regs.pc = elr;
                } else if esr & 0x3c == 0x0c && esr & (1 << 6) != 0 && mem::view_fault(far) {
                    count_exit(Exit::ViewCopied);
                    // A write to a page of a private view of a file: it is
                    // a copy now, and the write is tried again.
                    regs.pc = elr;
                } else if esr & 0x3c == 0x0c && stale_permissions(esr, far) {
                    count_exit(Exit::Stale);
                    // A permission fault (0b0011xx) the tables no longer
                    // give: the TLBs are invalidated, the access tried
                    // again.
                    regs.pc = elr;
                } else {
                    count_exit(Exit::Other);
                    let k = kernel();
                    if let Some(k) = k.as_ref().filter(|k| k.tracer.enabled) {
                        k.tracer.note(&format!("guest abort: esr {esr:#x}, far {far:#x}"));
                    }
                    drop(k);
                    // A misaligned access (DFSC 0b100001) is a bus error,
                    // as Linux's `do_alignment_fault` makes it.
                    let sig = if esr & 0x3f == 0x21 { s::SIGBUS } else { s::SIGSEGV };
                    fault(&mut regs, sig, far, Some(esr))
                }
            }
            // A read of an ID register, which EL0 is refused: reported as a
            // trapped access (EC 0x18), or as an undefined instruction.
            EC_SYSREG if self.emulate_mrs(&mut regs, mrs_of(esr & 0x1ff_ffff)) => {}
            EC_UNKNOWN
                if uaccess::read::<u32>(elr)
                    .is_ok_and(|word| self.emulate_mrs(&mut regs, word)) => {}
            EC_UNKNOWN => fault(&mut regs, s::SIGILL, elr, Some(esr)),
            _ => fault(&mut regs, s::SIGILL, elr, Some(esr)),
        }
        regs
    }
}

thread_local! {
    /// The last permission fault taken as a stale TLB entry's, and the
    /// flush asked for it: the same fault after that flush is real.
    static STALE: Cell<(u64, u64)> = const { Cell::new((u64::MAX, 0)) };
}

/// Whether permission fault `esr` at `far` came from a TLB entry older
/// than the tables, which allow the access now: Arm lets a TLB keep a
/// translation's old permissions after they were widened, until it is
/// invalidated. If so, a flush is asked for, which the vCPU takes before
/// it resumes.
fn stale_permissions(esr: u64, far: u64) -> bool {
    let Some(p) = vm::page_perms(far) else { return false };
    let ec = esr >> 26;
    let allowed = if ec == EC_IABT_LOWER {
        p.exec
    } else if esr & (1 << 6) != 0 {
        // WnR: a write.
        p.write
    } else {
        p.read
    };
    if !allowed {
        return false;
    }
    let page = far & !(PAGE - 1);
    let (last, asked) = STALE.with(Cell::get);
    if last == page && vm::flushed_generation() >= asked {
        // Flushed since, and it faults still.
        STALE.with(|c| c.set((u64::MAX, 0)));
        return false;
    }
    STALE.with(|c| c.set((page, vm::request_flush())));
    true
}

/// Deliver synchronous fault `sig` at `addr` (an abort's syndrome `esr`,
/// which its handler's frame holds), or die of it.
/// The `mrs` instruction a trapped system register access stands for, by
/// its syndrome's ISS (EC 0x18: Op0, Op2, Op1, CRn, Rt, CRm, and the
/// direction, 1 a read); 0, no `mrs`, for a write.
fn mrs_of(iss: u64) -> u32 {
    if iss & 1 == 0 {
        return 0;
    }
    let (op0, op2, op1) = (iss >> 20 & 3, iss >> 17 & 7, iss >> 14 & 7);
    let (crn, rt, crm) = (iss >> 10 & 0xf, iss >> 5 & 0x1f, iss >> 1 & 0xf);
    (0xd520_0000 | op0 << 19 | op1 << 16 | crn << 12 | crm << 8 | op2 << 5 | rt) as u32
}

fn fault(regs: &mut Regs, sig: u64, addr: u64, esr: Option<u64>) {
    if kernel().is_none() {
        fatal("fault before the kernel exists");
    }
    if !KERNEL.deliver_fault(regs, sig, addr, esr) {
        let mut guard = kernel();
        let Some(k) = guard.as_mut() else { fatal("fault before the kernel exists") };
        if k.tracer.enabled {
            k.tracer.note(&format!(
                "guest fault: signal {sig} at pc {:#x}, address {addr:#x}",
                regs.pc
            ));
        }
        // Its core first, as Linux dumps it; the VM goes as it ends.
        k.terminate_with(sig, Some(regs));
    }
}

/// A panic is ending the process ([`crate::end_on_panic`]): recorded, and
/// the VM, if there is one, torn down before the process ends.
pub(super) fn on_panic() {
    if VM_LIVE.load(std::sync::atomic::Ordering::SeqCst) {
        record::Line::new().s("fatal: fwe panicked").emit_unsynced();
        teardown();
    }
}

pub(super) fn fatal(msg: &str) -> ! {
    let line = format!("fwe: {msg}\n");
    // SAFETY: writing a diagnostic to standard error.
    unsafe { libc::write(2, line.as_ptr().cast(), line.len()) };
    // Not synced: the VM is still alive.
    record::Line::new().s("fatal: ").bytes(msg.as_bytes()).emit_unsynced();
    teardown();
    // SAFETY: exiting, the VM gone.
    unsafe { libc::_exit(127) }
}

/// `execve(path, argv, envp)`: re-execute fwe on the new program, which
/// can run here in a VM or natively (see [`crate::reexec`]).
fn execve(args: &[u64; 6]) -> i64 {
    match uaccess::read_cstr(args[0], uaccess::PATH_MAX) {
        Ok(path) => exec_program(path, args[1], args[2]),
        Err(e) => err(e),
    }
}

/// `execveat(dirfd, path, argv, envp, flags)`: `execve` of the program
/// `dirfd`, `path` and `flags` name.
fn execveat(args: &[u64; 6]) -> i64 {
    let rel = match uaccess::read_cstr(args[1], uaccess::PATH_MAX) {
        Ok(p) => p,
        Err(e) => return err(e),
    };
    let path = match kernel().as_ref().unwrap().execveat_path(args[0] as i32, &rel, args[4]) {
        Ok(p) => p,
        Err(e) => return err(e),
    };
    exec_program(path, args[2], args[3])
}

/// Re-execute fwe on the guest program at `path` with the argument and
/// environment arrays at `argv` and `envp`.
fn exec_program(path: Vec<u8>, argv: u64, envp: u64) -> i64 {
    // Linux's limit on one argument or environment string.
    const ARG_MAX: usize = 128 * 1024;
    let (argv, envp) =
        match (uaccess::read_cstr_array(argv, ARG_MAX), uaccess::read_cstr_array(envp, ARG_MAX)) {
            (Ok(a), Ok(e)) => (a, e),
            (Err(e), _) | (_, Err(e)) => return err(e),
        };
    // No arguments at all: one empty one, as Linux gives the program.
    let argv = if argv.is_empty() { vec![Vec::new()] } else { argv };
    let mut guard = kernel();
    // A descriptor table shared with other processes: the new program's is
    // a copy of it, every descriptor in it held here first.
    guard.as_mut().unwrap().fds_fetch_all(false);
    let k = guard.as_ref().unwrap();
    // A script runs its interpreter; the path run by names the program.
    let run_by = path.clone();
    let (path, argv) = match k.exec_target(path, argv) {
        Ok(t) => t,
        Err(e) => return err(e),
    };
    let fs = k.fs();
    // An ELF program, checked by its first bytes: the fresh fwe reads it.
    let program = match k.take_exec_file(&path) {
        Some(file) => Ok(file),
        None => fs.program_file(&fs.exec_target(&path)),
    };
    match program.and_then(|p| p.head()) {
        Ok((head, len)) if fwe_elf::Head::parse(&head, len).is_ok() => {}
        Ok(_) => return err(fwe_abi::errno::ENOEXEC),
        Err(e) => return err(e),
    }
    // The VM goes before the host exec; once the program is known to be
    // runnable, there is no way back.
    let state = k.exec_state();
    let before_exec = || {
        // The robust futexes its threads hold, while its memory is there.
        fwe_kernel::release_robust_lists();
        // A vfork child's changes reach its parent before it goes on.
        mem::finish_lazy();
        // Out of the descriptor table and address space others share: the
        // new program's are its own.
        fwe_kernel::fdgroup::leave();
        super::group::leave(&stop_guest());
        teardown();
        record::event("execve", &path);
    };
    // Named as the new fwe will name it (a descriptor's file, by its name).
    let exe = fs.exec_fd(&path).map_or_else(|| path.clone(), |fd| fs.fd_target(fd));
    let named = fwe_kernel::fs::exec_name(&run_by, &exe);
    let r = crate::reexec(
        crate::Program { path: &path, named: &named, args: &argv, env: &envp },
        fs,
        k.tracer,
        &state,
        before_exec,
    );
    if !VM_LIVE.load(std::sync::atomic::Ordering::SeqCst) {
        fatal(&format!(
            "execve {} failed after the VM was destroyed: {r}",
            String::from_utf8_lossy(&path)
        ));
    }
    r
}

// --- Pointer authentication -------------------------------------------------

thread_local! {
    /// This thread's pointer-authentication keys (APIA, APIB, APDA, APDB,
    /// APGA; low, high), once made.
    static KEYS: Cell<Option<[u64; 10]>> = const { Cell::new(None) };
}

fn random_keys() -> [u64; 10] {
    let mut b = [0u8; 80];
    host::fill_random(&mut b);
    let mut k = [0u64; 10];
    for (i, w) in k.iter_mut().enumerate() {
        *w = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    }
    k
}

/// This thread's keys: a program's first thread gets fresh random ones, as
/// Linux gives a program at `execve`.
pub(super) fn thread_keys() -> [u64; 10] {
    KEYS.with(|c| {
        let k = c.get().unwrap_or_else(random_keys);
        c.set(Some(k));
        k
    })
}

/// Give this thread `keys` (a new thread's creator's, a fork parent's), for
/// its vCPU to take when it is made.
pub(super) fn set_thread_keys(keys: [u64; 10]) {
    KEYS.with(|c| c.set(Some(keys)));
}

/// `prctl(PR_PAC_RESET_KEYS, which, 0, 0, 0)`: new random keys for the
/// calling thread, all of them for `which` = 0.
fn pac_reset_keys(vcpu: &Vcpu, a: &[u64; 6]) -> i64 {
    use fwe_abi::prctl::*;
    let all = PR_PAC_APIAKEY | PR_PAC_APIBKEY | PR_PAC_APDAKEY | PR_PAC_APDBKEY | PR_PAC_APGAKEY;
    let f = vm::features();
    if !f.pac || a[1] & !all != 0 || a[2] != 0 || a[3] != 0 || a[4] != 0 {
        return err(errno::EINVAL);
    }
    let which = if a[1] == 0 { all } else { a[1] };
    let fresh = random_keys();
    let mut keys = thread_keys();
    for bit in 0..5 {
        if which & (1 << bit) != 0 {
            keys[bit * 2] = fresh[bit * 2];
            keys[bit * 2 + 1] = fresh[bit * 2 + 1];
        }
    }
    set_thread_keys(keys);
    for (&reg, value) in HV_SYS_REG_PAC_KEYS.iter().zip(keys) {
        vcpu.set_sys(reg, value);
    }
    0
}

/// What a new thread needs to become a guest thread on its own vCPU.
struct Spawn {
    regs: Regs,
    /// The creating thread's pointer-authentication keys, which a new
    /// thread starts with as on Linux.
    keys: [u64; 10],
    tid: thread::NewThread,
    tpidr: u64,
    clear_child_tid: u64,
    sigmask: u64,
    pending: std::sync::Arc<thread::Pending>,
}

/// `clone(flags, stack, parent_tid, tls, child_tid)`: for a thread (the
/// pthread flags), a new host thread with a vCPU of its own; for a new
/// process (`fork`, `vfork`), a fresh fwe process given this one's memory
/// and state (see [`fork`]).
fn clone(vcpu: &Vcpu, parent: &Regs, a: fwe_kernel::CloneArgs) -> i64 {
    if a.check().is_err() {
        return clone_checked(vcpu, parent, a);
    }
    // A traced parent whose tracer follows its children: its event is
    // raised once the result is in the registers ([`syscall`]).
    let event = fwe_kernel::ptrace::fork_event(a.flags);
    let r = clone_checked(vcpu, parent, a);
    fwe_kernel::ptrace::fork_done();
    if let Some(e) = event
        && r > 0
    {
        fwe_kernel::ptrace::note_fork(e, a.flags, r as u64);
    }
    r
}

fn clone_checked(vcpu: &Vcpu, parent: &Regs, a: fwe_kernel::CloneArgs) -> i64 {
    use fwe_abi::clone as cl;
    let fwe_kernel::CloneArgs { flags, stack, parent_tid: ptid, tls, child_tid: ctid, .. } = a;
    if let Err(e) = a.check() {
        return err(e);
    }
    let tpidr =
        if flags & cl::CLONE_SETTLS != 0 { tls } else { vcpu.get_sys(HV_SYS_REG_TPIDR_EL0) };
    if flags & cl::CLONE_THREAD == 0 {
        // A child of CLONE_VM shares the address space: a vfork child
        // while its parent waits (as a member of the parent's group, if
        // the parent is in one), any other from now on, as a member of
        // its group ([`super::group`]).
        let grouped = fwe_kernel::mmgroup::group() != 0;
        let memory = match (flags & cl::CLONE_VM != 0, flags & cl::CLONE_VFORK != 0) {
            (true, true) if grouped => fork::Memory::SharedWaited,
            (_, true) => fork::Memory::Borrowed,
            (true, false) => fork::Memory::Shared,
            (false, false) => fork::Memory::Copy,
        };
        return fork::fork(parent, a, tpidr, vcpu.vtimer_offset(), memory);
    }
    // The flags a thread can have, its stack and the task limits, as a
    // native thread's.
    if let Err(e) = a.thread_check() {
        return err(e);
    }
    let new = thread::alloc_tid();
    let tid = new.tid;
    // Traced from its start if the tracer follows new threads.
    fwe_kernel::ptrace::new_thread(tid);
    if flags & cl::CLONE_PARENT_SETTID != 0 && ptid != 0 {
        let _ = uaccess::write(ptid, tid);
    }
    if flags & cl::CLONE_CHILD_SETTID != 0 && ctid != 0 {
        let _ = uaccess::write(ctid, tid);
    }
    let mut regs = *parent;
    regs.x[0] = 0;
    regs.sp = stack;
    regs.pc = parent.pc + 4;
    let pending = thread::register(new);
    let spawn = Box::new(Spawn {
        keys: thread_keys(),
        regs,
        tid: new,
        tpidr,
        clear_child_tid: if flags & cl::CLONE_CHILD_CLEARTID != 0 { ctid } else { 0 },
        sigmask: thread::mask(),
        pending: pending.clone(),
    });
    crate::LIVE_THREADS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let arg = Box::into_raw(spawn).cast::<libc::c_void>();
    let mut handle: libc::pthread_t = 0;
    // SAFETY: a detached pthread with the default stack; `thread_main` takes
    // ownership of the boxed `Spawn`.
    let r = unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        libc::pthread_attr_init(&mut attr);
        libc::pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_DETACHED);
        // Every signal blocked until the vCPU loop sets the guest's mask
        // (see `host::with_signals_blocked`).
        let r = fwe_kernel::host::with_signals_blocked(|| {
            libc::pthread_create(&mut handle, &attr, thread_main, arg)
        });
        libc::pthread_attr_destroy(&mut attr);
        r
    };
    if r != 0 {
        // SAFETY: reclaiming the box the thread never received.
        drop(unsafe { Box::from_raw(arg.cast::<Spawn>()) });
        crate::LIVE_THREADS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        thread::unregister(&pending);
        return err(errno::EAGAIN);
    }
    thread::set_host_thread(&pending, handle);
    tid as i64
}

extern "C" fn thread_main(arg: *mut libc::c_void) -> *mut libc::c_void {
    // SAFETY: `arg` is the `Spawn` box handed to `pthread_create`.
    let spawn = unsafe { Box::from_raw(arg.cast::<Spawn>()) };
    thread::set_tid(spawn.tid);
    thread::adopt(&spawn.pending);
    thread::set_mask(spawn.sigmask);
    thread::set_clear_child_tid(spawn.clear_child_tid);
    set_thread_keys(spawn.keys);
    let vcpu = match Vcpu::create() {
        Ok(v) => v,
        Err(e) => fatal(&e),
    };
    vcpu.set_sys(HV_SYS_REG_TPIDR_EL0, spawn.tpidr);
    let regs = spawn.regs;
    drop(spawn);
    vcpu.run(regs)
}

/// Whether pointer argument `i` of system call `n` points at guest memory
/// the call can use: a path, readable up to its terminator; a buffer with
/// a length argument, all of it (writable if the host writes it); anything
/// else, its first byte (`ioctl`'s argument is not checked: it is a
/// pointer only for some requests). The memory up to a page past it is
/// fetched first in a vfork child.
fn pointer_ok(n: u64, i: usize, a: &[u64; 6]) -> bool {
    let p = a[i];
    let path = matches!(
        (n, i),
        (nr::OPENAT | nr::MKDIRAT | nr::MKNODAT | nr::UNLINKAT | nr::FCHMODAT, 1)
            | (nr::FCHOWNAT | nr::FACCESSAT | nr::FACCESSAT2 | nr::NEWFSTATAT, 1)
            | (nr::READLINKAT | nr::STATX | nr::UTIMENSAT, 1)
            | (nr::CHDIR | nr::CHROOT | nr::TRUNCATE | nr::STATFS, 0)
            | (nr::SYMLINKAT, 0 | 2)
            | (nr::LINKAT | nr::RENAMEAT | nr::RENAMEAT2, 1 | 3)
    );
    if path {
        return uaccess::read_cstr(p, uaccess::PATH_MAX).is_ok();
    }
    let (len, write) = host_buffer(n, i, a).unwrap_or((1, false));
    mem::prepare_access(p, len.max(PAGE));
    // `ioctl`'s argument is a pointer only for some requests: translated,
    // and fetched for a vfork child, but not refused.
    n == nr::IOCTL || len == 0 || mem::valid(p, len, write)
}

/// Whether the buffer pointer argument `i` of system call `n` is, with its
/// length, in one translated range or none: the host is given one address
/// for it. (Paths and structures the kernel copies are split where they
/// cross; see `uaccess`.)
fn one_host_range(n: u64, i: usize, a: &[u64; 6]) -> bool {
    host_buffer(n, i, a).is_none_or(|(len, _)| !uaccess::crosses(a[i], len))
}

/// Whether descriptor `fd` is a socket whose messages a shorter read
/// would cut (a datagram or sequenced-packet one).
fn datagram(fd: i32) -> bool {
    let mut kind: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: a valid out-parameter of the length given; a descriptor that
    // is no socket fails.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut kind as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    r == 0 && kind != libc::SOCK_STREAM
}

/// Pointer argument `i` of system call `n` as a buffer of known length the
/// host is given whole: its length, and whether the host writes it.
fn host_buffer(n: u64, i: usize, a: &[u64; 6]) -> Option<(u64, bool)> {
    Some(match (n, i) {
        (nr::READ | nr::PREAD64 | nr::GETDENTS64 | nr::RECVFROM, 1) => (a[2], true),
        (nr::WRITE | nr::PWRITE64 | nr::SENDTO, 1) => (a[2], false),
        (nr::READLINKAT, 2) => (a[3], true),
        (nr::GETCWD | nr::GETRANDOM, 0) => (a[1], true),
        (nr::SETSOCKOPT, 3) => (a[4], false),
        // The length is what the word at `optlen` says.
        (nr::GETSOCKOPT, 3) => (uaccess::read::<u32>(a[4]).map_or(0, u64::from), true),
        (nr::GETSOCKOPT, 4) => (4, true),
        // A struct itimerval.
        (nr::SETITIMER, 1) => (32, false),
        (nr::SETITIMER, 2) | (nr::GETITIMER, 1) => (32, true),
        _ => return None,
    })
}

/// Run the system call in `regs` (number in `x8`), leaving its result and
/// any signal delivery in `regs`.
fn syscall(vcpu: &Vcpu, regs: &mut Regs) {
    if fwe_kernel::timing::on() && !FIRST_CALL.swap(true, std::sync::atomic::Ordering::Relaxed) {
        fwe_kernel::timing::mark("vm: first system call");
    }
    // A traced process stopping at system calls: the entry's stop.
    let syscall_stops = fwe_kernel::ptrace::stops_at_syscalls();
    if syscall_stops {
        KERNEL.syscall_stop(regs, true);
    }
    let mut n = regs.x[8];
    let mut args = [regs.x[0], regs.x[1], regs.x[2], regs.x[3], regs.x[4], regs.x[5]];
    // The process's seccomp filters decide first, for every call.
    if fwe_kernel::seccomp::mode() != 0 {
        let mut action = fwe_kernel::seccomp::check(n, &args, fwe_kernel::SvcSite(regs.pc));
        // A tracer's turn (`SECCOMP_RET_TRACE`): the call as it leaves it.
        if let fwe_kernel::seccomp::Action::Trace(data) = action {
            action = KERNEL.seccomp_trace(regs, data);
            n = regs.x[8];
            args = [regs.x[0], regs.x[1], regs.x[2], regs.x[3], regs.x[4], regs.x[5]];
        }
        if action == fwe_kernel::seccomp::Action::KillThread && thread::live_threads() > 1 {
            // The thread ends without the kernel lock, as `exit` does.
            let _ = vcpu;
            fwe_kernel::thread_exit_cleanup();
            exit_thread(128 + fwe_abi::signal::SIGSYS as i32)
        }
        if action != fwe_kernel::seccomp::Action::Allow {
            kernel().as_mut().unwrap().seccomp_refuse(regs, n, &args, action);
            KERNEL.deliver_pending(regs);
            return;
        }
    }
    // In a descriptor table shared with other processes, what the call
    // names that this process does not hold, fetched.
    KERNEL.before_call(n, &args);
    // The kernel and the host see host addresses for guest pointers.
    let mask = match n {
        nr::FUTEX => uaccess::futex_pointer_args(args[1]),
        nr::FCNTL => uaccess::fcntl_pointer_args(args[1]),
        nr::PRCTL => uaccess::prctl_pointer_args(args[0]),
        _ => uaccess::pointer_args(n),
    };
    // Guest pointers the host is given are guest memory, or the call fails
    // with `EFAULT`: the host's
    // memory behind them is accessible either way (see `mem`). A vfork
    // child fetches what they reach first.
    uaccess::clear_host_args();
    for (i, &a) in args.iter().enumerate() {
        if mask & (1 << i) != 0 && a != 0 && !pointer_ok(n, i, &args) {
            kernel().as_mut().unwrap().complete_syscall(regs, n, &args, err(errno::EFAULT));
            KERNEL.deliver_pending(regs);
            return;
        }
    }
    // A read or write whose buffer spans two translated ranges is cut
    // where the first ends: a shorter read or write, which Linux can
    // make too and a program goes on from (not for a datagram, whose
    // rest would be lost).
    if matches!(n, nr::READ | nr::WRITE | nr::PREAD64 | nr::PWRITE64)
        && args[1] != 0
        && uaccess::crosses(args[1], args[2])
        && !datagram(args[0] as i32)
    {
        args[2] = args[2].min(uaccess::span(args[1]));
    }
    // Buffers the host is given whole have one host address, or the call
    // fails with `EINVAL`.
    for (i, &a) in args.iter().enumerate() {
        if mask & (1 << i) != 0 && a != 0 && !one_host_range(n, i, &args) {
            kernel().as_mut().unwrap().complete_syscall(regs, n, &args, err(errno::EINVAL));
            KERNEL.deliver_pending(regs);
            return;
        }
    }
    let mut host_args = args;
    for (i, a) in host_args.iter_mut().enumerate() {
        if mask & (1 << i) != 0 {
            *a = uaccess::host_arg(*a);
        }
    }
    let result = match n {
        nr::RT_SIGRETURN => {
            kernel().as_mut().unwrap().run_syscall(regs);
            KERNEL.deliver_pending(regs);
            return;
        }
        nr::EXIT => {
            let _ = vcpu;
            fwe_kernel::thread_exit_cleanup();
            exit_thread(args[0] as i32)
        }
        nr::CLONE => clone(vcpu, regs, fwe_kernel::CloneArgs::from_clone(&regs.x)),
        nr::CLONE3 => match fwe_kernel::CloneArgs::from_clone3(host_args[0], host_args[1]) {
            Ok(a) => clone(vcpu, regs, a),
            Err(e) => err(e),
        },
        nr::PRCTL if args[0] == fwe_abi::prctl::PR_PAC_RESET_KEYS => pac_reset_keys(vcpu, &args),
        nr::EXECVE => execve(&host_args),
        nr::EXECVEAT => execveat(&host_args),
        nr::WAIT4 => {
            let mut r = *regs;
            r.x[..6].copy_from_slice(&host_args);
            crate::process::do_wait4(&r)
        }
        nr::WAITID => {
            let mut r = *regs;
            r.x[..6].copy_from_slice(&host_args);
            crate::process::do_waitid(&r)
        }
        n if fwe_kernel::ipcops::waits(n) => {
            // As in the native backend: the context under the lock, the
            // wait without it.
            let ctx = kernel().as_ref().unwrap().ipc_context();
            fwe_kernel::ipcops::blocking(ctx, n, host_args)
        }
        nr::PIDFD_GETFD => {
            let req =
                kernel().as_ref().unwrap().getfd_request(host_args[0], host_args[1], host_args[2]);
            fwe_kernel::pidfd::getfd(req)
        }
        nr::RT_SIGTIMEDWAIT => {
            let want: u64 = uaccess::read(host_args[0]).unwrap_or(0);
            kernel().as_mut().unwrap().catch_for_wait(want);
            // SAFETY: guest pointers, translated, reference guest memory.
            let r = unsafe {
                fwe_kernel::signal::sigtimedwait(
                    host_args[0],
                    host_args[1],
                    host_args[2],
                    host_args[3],
                )
            };
            kernel().as_mut().unwrap().end_wait(want);
            r
        }
        _ => {
            // SAFETY: guest pointers, translated, reference guest memory.
            match unsafe { fwe_kernel::blocking_syscall(n, host_args) } {
                Some(r) => r,
                None => KERNEL.run_call(n, host_args),
            }
        }
    };
    // Guest addresses only from here on (a signal frame, say).
    uaccess::clear_host_args();
    KERNEL.finish(regs, n, &args, result);
    // A fork's event stops, the child's pid in `x0`.
    if matches!(n, nr::CLONE | nr::CLONE3) {
        KERNEL.fork_stops(regs);
    }
    // The exit's stop, its result in `x0`.
    if syscall_stops {
        KERNEL.syscall_stop(regs, false);
    }
}

#[cfg(test)]
mod tests {
    use super::mrs_of;

    /// A trapped read's syndrome gives back its `mrs`; a write none.
    #[test]
    fn trapped_reads_are_their_mrs() {
        // mrs x0, id_aa64mmfr0_el1: Op0 3, CRm 7, a read.
        assert_eq!(mrs_of(3 << 20 | 7 << 1 | 1), 0xd538_0700);
        // mrs x5, cntpct_el0: Op0 3, Op2 1, Op1 3, CRn 14, Rt 5.
        assert_eq!(mrs_of(3 << 20 | 1 << 17 | 3 << 14 | 14 << 10 | 5 << 5 | 1), 0xd53b_e025);
        assert_eq!(mrs_of(3 << 20 | 7 << 1), 0);
    }
}
