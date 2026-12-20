//! Stopping the guest's other threads: for the instant a host `fork` copies
//! memory, so the child sees one instant of the process as on Linux, and
//! while fwe's code cache is emptied ([`stop_others`]).
//!
//! A host `fork` on macOS copies the address space while the parent's other
//! threads keep running, so a thread writing two words in turn can leave
//! the child with the second write and not the first. Linux never shows
//! that: a thread touching memory the fork has already copied waits until
//! the fork is done.
//!
//! Every guest thread has a [`Slot`]: its Mach thread port and whether it is
//! running guest code. [`fork_stopped`] suspends each other thread with
//! `thread_suspend`, waits until it is off the CPU, and keeps it suspended
//! across the fork only if it was in guest code, which holds none of fwe's
//! or the host libraries' locks (a thread suspended inside `malloc`, say,
//! would deadlock the fork). A thread in fwe's own code is resumed at once;
//! it cannot get back into guest code during the fork, because the way back
//! ([`enter`]) waits while a fork is under way. The flag and the fork's
//! marker are each written before the other is read, so either the fork sees
//! the thread in guest code (and keeps it stopped) or the thread sees the
//! fork (and waits).

use std::cell::Cell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};

/// One guest thread, or a free entry (`port` 0) for the next to start.
struct Slot {
    port: AtomicU32,
    in_guest: AtomicBool,
}

/// Every slot handed out. Slots are never freed, only reused.
static SLOTS: Mutex<Vec<&'static Slot>> = Mutex::new(Vec::new());

/// Why threads wait before entering guest code: a fork is copying memory,
/// or the code cache is being emptied ([`FORK`]: briefly, so they yield
/// until it is over); the process is in a job-control stop ([`JOB`]: they
/// sleep on this word until it ends, [`hold_out`]).
static HELD_OUT: AtomicU64 = AtomicU64::new(0);
const FORK: u64 = 1;
const JOB: u64 = 2;

/// Wait until what `held` ([`HELD_OUT`] as read) holds threads out of guest
/// code for is over.
fn wait_let_in(held: u64) {
    if held & FORK != 0 {
        while HELD_OUT.load(SeqCst) & FORK != 0 {
            std::thread::yield_now();
        }
    } else {
        fwe_kernel::shared::guest_wait_word(&HELD_OUT, held, std::time::Duration::from_secs(60));
    }
}

thread_local! {
    static MINE: Cell<Option<&'static Slot>> = const { Cell::new(None) };
}

/// `ARM_THREAD_STATE64` and its size in words.
const ARM_THREAD_STATE64: i32 = 6;
const ARM_THREAD_STATE64_COUNT: u32 = 68;

unsafe extern "C" {
    fn thread_suspend(thread: u32) -> i32;
    fn thread_resume(thread: u32) -> i32;
    fn thread_get_state(thread: u32, flavor: i32, state: *mut u32, count: *mut u32) -> i32;
    fn mach_port_deallocate(task: u32, name: u32) -> i32;
    fn mach_thread_self() -> u32;
    /// This task's port (`mach_task_self()` is a macro over it).
    static mach_task_self_: u32;
}

fn slots() -> std::sync::MutexGuard<'static, Vec<&'static Slot>> {
    SLOTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// This thread's slot, registered on first use.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn mine() -> &'static Slot {
    if let Some(slot) = MINE.get() {
        return slot;
    }
    // SAFETY: [ffi] plain Mach call; the send right it returns is kept in the
    // slot until the thread ends.
    let port = unsafe { mach_thread_self() };
    let slot = {
        let mut slots = slots();
        let free = slots.iter().copied().find(|s| s.port.load(SeqCst) == 0);
        let slot = free.unwrap_or_else(|| {
            let s: &'static Slot = Box::leak(Box::new(Slot {
                port: AtomicU32::new(0),
                in_guest: AtomicBool::new(false),
            }));
            slots.push(s);
            s
        });
        slot.in_guest.store(false, SeqCst);
        slot.port.store(port, SeqCst);
        slot
    };
    MINE.set(Some(slot));
    slot
}

/// Register this thread if it is not yet, before it first runs guest code.
pub fn register() {
    mine();
}

/// This thread is about to run guest code. Waits while a fork is copying
/// memory.
pub fn enter() {
    let Some(slot) = MINE.get() else { return };
    loop {
        slot.in_guest.store(true, SeqCst);
        let held = HELD_OUT.load(SeqCst);
        if held == 0 {
            return;
        }
        slot.in_guest.store(false, SeqCst);
        wait_let_in(held);
    }
}

/// This thread's slot's address, for [`enter_at`] and [`leave_at`] (the
/// gate keeps it in its block).
pub fn mine_addr() -> u64 {
    std::ptr::from_ref(mine()) as u64
}

/// [`enter`], for this thread's slot at `slot` ([`mine_addr`]).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn enter_at(slot: u64) {
    // SAFETY: [ptr] a slot is never freed (a thread that ends frees it for
    // reuse).
    let slot = unsafe { &*(slot as *const Slot) };
    loop {
        slot.in_guest.store(true, SeqCst);
        let held = HELD_OUT.load(SeqCst);
        if held == 0 {
            return;
        }
        slot.in_guest.store(false, SeqCst);
        wait_let_in(held);
    }
}

/// [`leave`], for this thread's slot at `slot` ([`mine_addr`]).
pub fn leave_at(slot: u64) {
    // SAFETY: [ptr] as in `enter_at`.
    unsafe { &*(slot as *const Slot) }.in_guest.store(false, SeqCst);
}

/// This thread has left guest code for fwe's.
pub fn leave() {
    if let Some(slot) = MINE.get() {
        slot.in_guest.store(false, SeqCst);
    }
}

/// Wait until no other guest thread runs guest code: each was sent
/// `wake` (a thread in guest code leaves it for its handler, and waits
/// there for the kernel lock this one holds), and is sent it again while
/// it is still there (one that started since had none).
pub fn wait_others_out(wake: impl Fn()) {
    let me = MINE.get().map(std::ptr::from_ref);
    // fwe's work, which `/proc` shows running, once it waits.
    let mut busy = None;
    for round in 0u32.. {
        let running = slots().iter().any(|s| {
            Some(std::ptr::from_ref(*s)) != me
                && s.port.load(SeqCst) != 0
                && s.in_guest.load(SeqCst)
        });
        if !running {
            return;
        }
        if round % 64 == 63 {
            wake();
        }
        busy.get_or_insert_with(fwe_kernel::procstore::Busy::new)
            .sleep(std::time::Duration::from_micros(20));
    }
}

/// This process's job-control stop: no other thread enters guest code
/// until [`let_in`], and those in it leave it ([`wait_others_out`]). The
/// mark is set before the look at the threads, as each thread marks itself
/// in guest code before it reads the mark ([`enter`]): either the look sees
/// a thread in guest code (and wakes it again), or the thread sees the stop
/// (and sleeps until it ends). A thread out of guest code with no lock of
/// the stopper's to wait for (one in a call that takes none, a cache flush
/// say) would otherwise go back into guest code through the stop.
pub fn hold_out(wake: impl Fn()) {
    HELD_OUT.fetch_or(JOB, SeqCst);
    wait_others_out(wake);
}

/// The job-control stop is over: the threads [`hold_out`] held enter guest
/// code again.
pub fn let_in() {
    if HELD_OUT.fetch_and(!JOB, SeqCst) & JOB != 0 {
        fwe_kernel::shared::wake_word(&HELD_OUT);
    }
}

/// This thread is ending: free its slot.
pub fn forget_current() {
    let Some(slot) = MINE.take() else { return };
    let _slots = slots();
    slot.in_guest.store(false, SeqCst);
    let port = slot.port.swap(0, SeqCst);
    // SAFETY: [ffi] dropping the send right `mine` took for this thread.
    unsafe { mach_port_deallocate(mach_task_self_, port) };
}

/// Wait until suspended thread `port` is off the CPU: Mach reads a thread's
/// state only once it has stopped.
fn wait_stopped(port: u32) -> [u64; 34] {
    let mut state = [0u64; 34];
    let mut count = ARM_THREAD_STATE64_COUNT;
    // SAFETY: [ffi] `state` has room for `count` 32-bit words.
    unsafe { thread_get_state(port, ARM_THREAD_STATE64, state.as_mut_ptr().cast(), &mut count) };
    state
}

/// Every other guest thread, stopped by [`stop_others`]: those that were in
/// guest code stay stopped until this is dropped; none enters guest code
/// before then.
pub struct Stopped {
    ports: Vec<u32>,
    _slots: std::sync::MutexGuard<'static, Vec<&'static Slot>>,
}

impl Drop for Stopped {
    fn drop(&mut self) {
        HELD_OUT.fetch_and(!FORK, SeqCst);
        for &port in &self.ports {
            // SAFETY: [ffi] resuming a thread `stop_others` suspended.
            unsafe { thread_resume(port) };
        }
    }
}

/// Stop every other guest thread, and pass each one's registers
/// (`ARM_THREAD_STATE64`: `x0`-`x28`, `fp`, `lr`, `sp`, `pc`, `cpsr`) to
/// `visit` while it is stopped. A thread in fwe's code goes on once
/// visited (it might hold a lock `visit`'s caller needs later, `malloc`'s
/// say) but waits before it enters guest code again; one in guest code
/// stays stopped. `visit` runs with threads stopped that might hold any of
/// fwe's or the host libraries' locks: it MUST take none, nor allocate.
pub fn stop_others(visit: &mut dyn FnMut(&[u64; 34])) -> Stopped {
    let me = mine();
    let slots = slots();
    let mut ports = Vec::with_capacity(slots.len());
    HELD_OUT.fetch_or(FORK, SeqCst);
    for slot in slots.iter().filter(|s| !std::ptr::eq(**s, me)) {
        let port = slot.port.load(SeqCst);
        // SAFETY: [ffi] a thread of this task, registered in its slot (the slot
        // lock keeps it from being freed meanwhile).
        if port == 0 || unsafe { thread_suspend(port) } != 0 {
            continue;
        }
        visit(&wait_stopped(port));
        if slot.in_guest.load(SeqCst) {
            ports.push(port);
        } else {
            // SAFETY: [ffi] resuming the thread suspended above.
            unsafe { thread_resume(port) };
        }
    }
    Stopped { ports, _slots: slots }
}

/// Run `fork` (a host `fork`) with every other thread that is running guest
/// code stopped. In the child, which has only this thread, the other slots
/// are freed.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn fork_stopped(fork: impl FnOnce() -> libc::pid_t) -> libc::pid_t {
    let me = mine();
    let slots = slots();
    HELD_OUT.fetch_or(FORK, SeqCst);
    let mut stopped = Vec::new();
    for slot in slots.iter().filter(|s| !std::ptr::eq(**s, me)) {
        let port = slot.port.load(SeqCst);
        // SAFETY: [ffi] a thread of this task, registered in its slot (the slot
        // lock keeps it from being freed meanwhile).
        if port == 0 || unsafe { thread_suspend(port) } != 0 {
            continue;
        }
        wait_stopped(port);
        if slot.in_guest.load(SeqCst) {
            stopped.push(port);
        } else {
            // SAFETY: [ffi] resuming the thread suspended above.
            unsafe { thread_resume(port) };
        }
    }
    let pid = fork();
    HELD_OUT.fetch_and(!FORK, SeqCst);
    if pid == 0 {
        // (Only what is set is written: a written page is a copy.)
        for slot in slots.iter() {
            if slot.in_guest.load(SeqCst) {
                slot.in_guest.store(false, SeqCst);
            }
            if slot.port.load(SeqCst) != 0 {
                slot.port.store(0, SeqCst);
            }
        }
        // SAFETY: [ffi] plain Mach call; this thread's port in the new task.
        me.port.store(unsafe { mach_thread_self() }, SeqCst);
    } else {
        for port in stopped {
            // SAFETY: [ffi] resuming a thread suspended above.
            unsafe { thread_resume(port) };
        }
    }
    pid
}
