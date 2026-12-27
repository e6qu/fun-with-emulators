//! The kernel lock's writers' mutex ([`crate::klock`]): taken by a thread
//! that finds it free, and reserved for a thread that has waited past
//! [`BOUND`] (`verify/tla/WritersMutex.tla`).
//!
//! A mutex handed to its waiters in turn is unheld from the moment its
//! holder lets it go until the waiter it woke runs: on a busy machine, up
//! to a scheduling slice each time, in which no thread makes an exclusive
//! call (a convoy). One that goes to whichever thread asks first lets a
//! thread making one exclusive call after another take it back each time,
//! ahead of a waiter the host has yet to run. This one is taken by any
//! running thread that finds it free. A thread that has waited [`BOUND`]
//! for it queues in the turnstile, which goes to its waiters in turn; the
//! one at its head is starving, and the holder lets the mutex go reserved
//! for it, which no other thread takes.
//!
//! Threads sleep while they wait, on the host's wait on an address
//! (`__ulock_wait2` on macOS, a private futex on Linux, where the kernel
//! crate's tests run): the mutex's word while it holds what the thread
//! saw, until the bound has passed, and then the turnstile's, with no
//! time limit.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed, Ordering::SeqCst};
use std::time::{Duration, Instant};

/// How long a thread waits for the mutex before it queues for it in turn.
pub const BOUND: Duration = Duration::from_millis(1);

/// How many times a thread looks again before it sleeps.
const SPINS: u32 = 64;

/// The mutex's word: free for any thread.
const FREE: u32 = 0;
/// Held.
const HELD: u32 = 1;
/// Let go for the turnstile's head alone.
const RESERVED: u32 = 2;

/// Waits for a mutex that went past [`BOUND`], each then taken in turn
/// (`FWE_TIMING`'s report of the kernel lock).
pub static PAST_BOUND: AtomicU64 = AtomicU64::new(0);

/// A mutex that goes to a running thread that finds it free, and in turn
/// to the threads that have waited [`BOUND`] for it.
pub struct FairMutex {
    word: AtomicU32,
    /// Threads in [`FairMutex::lock_slow`].
    waiting: AtomicU32,
    /// 1 while the turnstile's head waits for the mutex.
    starving: AtomicU32,
    /// The turnstile: the next ticket given, and the ticket whose turn it is.
    tickets: AtomicU32,
    serving: AtomicU32,
}

/// A [`FairMutex`] held.
pub struct FairGuard<'a> {
    mutex: &'a FairMutex,
}

impl Default for FairMutex {
    fn default() -> FairMutex {
        FairMutex::new()
    }
}

impl FairMutex {
    pub const fn new() -> FairMutex {
        FairMutex {
            word: AtomicU32::new(FREE),
            waiting: AtomicU32::new(0),
            starving: AtomicU32::new(0),
            tickets: AtomicU32::new(0),
            serving: AtomicU32::new(0),
        }
    }

    /// The mutex: at once if it is free, else when it is next free, or in
    /// turn once this thread has waited [`BOUND`].
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub fn lock(&self) -> FairGuard<'_> {
        if self.word.compare_exchange(FREE, HELD, SeqCst, SeqCst).is_err() {
            self.lock_slow();
        }
        FairGuard { mutex: self }
    }

    /// The mutex, which another thread held or had reserved: counted
    /// waiting, so that its holder wakes the sleepers as it lets it go.
    #[cold]
    #[inline(never)]
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn lock_slow(&self) {
        self.waiting.fetch_add(1, SeqCst);
        let began = Instant::now();
        let mut spins = 0;
        // Within the bound: free, as any thread takes it.
        let took = loop {
            let seen = self.word.load(SeqCst);
            if seen == FREE {
                if self.word.compare_exchange(FREE, HELD, SeqCst, SeqCst).is_ok() {
                    break true;
                }
                continue;
            }
            let waited = began.elapsed();
            if waited >= BOUND {
                break false;
            }
            if spins < SPINS {
                spins += 1;
                std::hint::spin_loop();
                continue;
            }
            wait(&self.word, seen, Some(BOUND - waited));
        };
        if !took {
            PAST_BOUND.fetch_add(1, Relaxed);
            // In turn: the turnstile's head, starving, takes it free or
            // reserved for it.
            let ticket = self.tickets.fetch_add(1, SeqCst);
            loop {
                let serving = self.serving.load(SeqCst);
                if serving == ticket {
                    break;
                }
                wait(&self.serving, serving, None);
            }
            self.starving.store(1, SeqCst);
            loop {
                let seen = self.word.load(SeqCst);
                if seen != HELD {
                    if self.word.compare_exchange(seen, HELD, SeqCst, SeqCst).is_ok() {
                        break;
                    }
                    continue;
                }
                wait(&self.word, HELD, None);
            }
            // Read by the holder alone, which this thread now is.
            self.starving.store(0, SeqCst);
            let next = ticket.wrapping_add(1);
            self.serving.store(next, SeqCst);
            if self.tickets.load(SeqCst) != next {
                wake(&self.serving, true);
            }
        }
        self.waiting.fetch_sub(1, SeqCst);
    }

    /// Let it go: reserved for the turnstile's head if a thread is
    /// starving, free if not; the sleepers woken if a thread waits (every
    /// one if the mutex is reserved or a thread is starving, as the
    /// starving thread might be any of them).
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn unlock(&self) {
        let next = if self.starving.load(SeqCst) != 0 { RESERVED } else { FREE };
        self.word.store(next, SeqCst);
        if self.waiting.load(SeqCst) != 0 {
            let all = next == RESERVED || self.starving.load(SeqCst) != 0;
            wake(&self.word, all);
        }
    }

    /// In the child of a host `fork` made by a thread holding the mutex,
    /// which is the child's only thread: the mutex held by it, with none
    /// waiting. The parent's threads that waited, or held the turnstile,
    /// are none of the child's.
    ///
    /// # Safety
    /// Only in such a child, holding `_held`, before any other thread of it
    /// starts.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub unsafe fn forked_child(&self, _held: &FairGuard<'_>) {
        self.word.store(HELD, SeqCst);
        self.waiting.store(0, SeqCst);
        self.starving.store(0, SeqCst);
        self.tickets.store(0, SeqCst);
        self.serving.store(0, SeqCst);
    }
}

impl Drop for FairGuard<'_> {
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn drop(&mut self) {
        self.mutex.unlock();
    }
}

/// Sleep while `word` holds `value`: `most` at most, or until woken (or a
/// host signal; the caller looks again either way).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn wait(word: &AtomicU32, value: u32, most: Option<Duration>) {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn __ulock_wait2(op: u32, a: *mut libc::c_void, v: u64, t: u64, v2: u64) -> i32;
        }
        // 0 waits with no limit.
        let ns = most.map_or(0, |d| d.as_nanos().clamp(1, u64::MAX as u128) as u64);
        // `UL_COMPARE_AND_WAIT | ULF_NO_ERRNO`: this process's own word.
        // SAFETY: [ffi] waits on a word of the caller's, alive for the call,
        // while it holds `value`.
        unsafe { __ulock_wait2(1 | 0x0100_0000, word.as_ptr().cast(), value.into(), ns, 0) };
    }
    #[cfg(not(target_os = "macos"))]
    {
        let t = most.map(|d| libc::timespec {
            tv_sec: d.as_secs() as libc::time_t,
            tv_nsec: d.subsec_nanos() as libc::c_long,
        });
        let tp = t.as_ref().map_or(std::ptr::null(), |t| t as *const libc::timespec);
        // SAFETY: [ffi] a private futex wait on a word of the caller's, while
        // it holds `value`; `tp` null or a timespec alive for the call.
        unsafe {
            libc::syscall(
                libc::SYS_futex,
                word.as_ptr(),
                libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
                value,
                tp,
            );
        }
    }
}

/// Wake a thread sleeping on `word`, or every one.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn wake(word: &AtomicU32, all: bool) {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn __ulock_wake(op: u32, a: *mut libc::c_void, v: u64) -> i32;
        }
        // `UL_COMPARE_AND_WAIT | ULF_NO_ERRNO`, and `ULF_WAKE_ALL`.
        let op = 1 | 0x0100_0000 | if all { 0x100 } else { 0 };
        // SAFETY: [ffi] wakes threads waiting on a word of the caller's.
        unsafe { __ulock_wake(op, word.as_ptr().cast(), 0) };
    }
    #[cfg(not(target_os = "macos"))]
    // SAFETY: [ffi] a private futex wake on a word of the caller's.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.as_ptr(),
            libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG,
            if all { i32::MAX } else { 1 },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

    /// The mutex keeps out every other thread while it is held.
    #[test]
    fn one_holder_at_a_time() {
        let m = FairMutex::new();
        let inside = AtomicBool::new(false);
        let count = AtomicU64::new(0);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..2_000 {
                        let _g = m.lock();
                        assert!(!inside.swap(true, Relaxed));
                        count.fetch_add(1, Relaxed);
                        inside.store(false, Relaxed);
                    }
                });
            }
        });
        assert_eq!(count.load(Relaxed), 8_000);
    }

    /// A thread taking the mutex over and over does not keep a waiter out.
    #[test]
    fn a_waiter_gets_it_between_one_threads_holds() {
        let m = FairMutex::new();
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Relaxed) {
                    drop(m.lock());
                }
            });
            for _ in 0..2_000 {
                drop(m.lock());
            }
            done.store(true, Relaxed);
        });
    }

    /// Threads that each wait past the bound, behind a holder that keeps
    /// it longer, all get it, each in turn; none waits for good.
    #[test]
    fn waiters_past_the_bound_get_it_in_turn() {
        let m = FairMutex::new();
        let before = PAST_BOUND.load(Relaxed);
        let got = AtomicU64::new(0);
        std::thread::scope(|s| {
            let held = m.lock();
            for _ in 0..3 {
                s.spawn(|| {
                    let _g = m.lock();
                    got.fetch_add(1, Relaxed);
                });
            }
            let began = Instant::now();
            while began.elapsed() < BOUND * 20 {
                std::thread::park_timeout(BOUND * 20 - began.elapsed());
            }
            drop(held);
        });
        assert_eq!(got.load(Relaxed), 3);
        assert!(PAST_BOUND.load(Relaxed) >= before + 3);
    }

    /// Made anew in a fork's child that holds it, the mutex is held, and
    /// is let go and taken as any other.
    #[test]
    fn a_fork_child_holds_it_anew() {
        let m = FairMutex::new();
        let held = m.lock();
        // SAFETY: [ptr] standing in for the child: nothing else uses the mutex.
        unsafe { m.forked_child(&held) };
        drop(held);
        drop(m.lock());
    }
}
