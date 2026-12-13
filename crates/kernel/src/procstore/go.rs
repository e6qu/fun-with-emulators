//! A fork child's go word apart from where it is ([`super::let_child_go`],
//! [`super::wait_to_go`]): the child marks it waiting and sleeps while it
//! is so, and its parent sets it to the fork's token and what it did,
//! waking the child only if it found it waiting. Written against [`Word`]
//! and the host's sleep and wake passed in, so that the model checks
//! (`cfg(loom)`, the `models` below) check this code.

/// The word's low bits: the child waits.
pub(crate) const WAITING: u64 = 1;
/// The child goes on, its parent having written nothing for it.
pub(crate) const GO: u64 = 2;
/// The child goes on, its parent having written its record.
pub(crate) const WROTE: u64 = 3;

/// A go word. Every access is sequentially consistent.
pub(crate) trait Word: Sync {
    fn get(&self) -> u64;
    /// Set it to `v`: what it held.
    fn exchange(&self, v: u64) -> u64;
    /// Set it to `new` if it holds `cur`: whether it did.
    fn swap_if(&self, cur: u64, new: u64) -> bool;
}

impl Word for std::sync::atomic::AtomicU64 {
    #[inline(always)]
    fn get(&self) -> u64 {
        self.load(std::sync::atomic::Ordering::SeqCst)
    }
    #[inline(always)]
    fn exchange(&self, v: u64) -> u64 {
        self.swap(v, std::sync::atomic::Ordering::SeqCst)
    }
    #[inline(always)]
    fn swap_if(&self, cur: u64, new: u64) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        self.compare_exchange(cur, new, SeqCst, SeqCst).is_ok()
    }
}

/// In the parent: let the child waiting on `w` for fork `token` go on,
/// saying whether the parent wrote its record; `wake` wakes whoever
/// sleeps on the word, called only if the child waits already.
#[inline(always)]
pub(crate) fn let_go<W: Word + ?Sized>(w: &W, token: u64, wrote: bool, wake: impl FnOnce()) {
    let state = if wrote { WROTE } else { GO };
    if w.exchange(token << 2 | state) == token << 2 | WAITING {
        wake();
    }
}

/// In the child: wait until `w` says fork `token` lets it go on, or
/// `gone` says its parent ended (then nothing was written for it);
/// `sleep(v)` sleeps while the word holds `v`, as the host's wait does,
/// and can end early. Whether the parent wrote its record. A word an
/// earlier process of its pid left is another fork's: its token is
/// another.
#[inline(always)]
pub(crate) fn wait<W: Word + ?Sized>(
    w: &W,
    token: u64,
    mut gone: impl FnMut() -> bool,
    mut sleep: impl FnMut(u64),
) -> bool {
    let waiting = token << 2 | WAITING;
    loop {
        let v = w.get();
        if v >> 2 == token && v & 3 != WAITING {
            return v & 3 == WROTE;
        }
        if v != waiting && !w.swap_if(v, waiting) {
            continue;
        }
        if gone() {
            return false;
        }
        sleep(waiting);
    }
}

/// The go word checked by `loom` against every order of its threads'
/// steps, the host's sleep and wake as a condition variable whose sleeper
/// looks at the word under its lock, as the host's wait compares it: a
/// wake lost leaves the child asleep for good, which the checker reports
/// (as the control without a wake shows).
#[cfg(all(test, loom))]
mod models {
    use super::*;
    use loom::sync::atomic::AtomicU64;
    use loom::sync::atomic::Ordering::SeqCst;
    use loom::sync::{Arc, Condvar, Mutex};

    impl Word for AtomicU64 {
        fn get(&self) -> u64 {
            self.load(SeqCst)
        }
        fn exchange(&self, v: u64) -> u64 {
            self.swap(v, SeqCst)
        }
        fn swap_if(&self, cur: u64, new: u64) -> bool {
            self.compare_exchange(cur, new, SeqCst, SeqCst).is_ok()
        }
    }

    /// The word and the host's sleep on it: a wake count under a lock.
    struct Go {
        word: AtomicU64,
        wakes: Mutex<u32>,
        woken: Condvar,
    }

    impl Go {
        fn new(v: u64) -> Go {
            Go { word: AtomicU64::new(v), wakes: Mutex::new(0), woken: Condvar::new() }
        }

        /// Sleep while the word holds `v`, until a wake.
        fn sleep(&self, v: u64) {
            let mut wakes = self.wakes.lock().unwrap();
            let seen = *wakes;
            while self.word.get() == v && *wakes == seen {
                wakes = self.woken.wait(wakes).unwrap();
            }
        }

        fn wake(&self) {
            *self.wakes.lock().unwrap() += 1;
            self.woken.notify_all();
        }
    }

    fn checked(f: impl Fn() + Sync + Send + 'static) {
        let mut b = loom::model::Builder::new();
        b.preemption_bound = Some(3);
        b.check(f);
    }

    #[test]
    fn a_fork_child_goes_on_once_let_go_and_hears_what_was_written() {
        for wrote in [false, true] {
            checked(move || {
                // An earlier fork's word, its child long gone on.
                let go = Arc::new(Go::new(7 << 2 | GO));
                let child = {
                    let go = go.clone();
                    loom::thread::spawn(move || wait(&go.word, 8, || false, |v| go.sleep(v)))
                };
                let_go(&go.word, 8, wrote, || go.wake());
                assert_eq!(child.join().unwrap(), wrote);
            });
        }
    }

    #[test]
    #[should_panic]
    fn a_wake_lost_leaves_the_child_asleep() {
        checked(|| {
            // Left for good, not counted: the checker's deadlock unwinds
            // this thread, and a count dropped then would ask the checker
            // again, a second panic that ends the test's process.
            let go: &'static Go = Box::leak(Box::new(Go::new(7 << 2 | GO)));
            let child = loom::thread::spawn(move || wait(&go.word, 8, || false, |v| go.sleep(v)));
            // The parent lets it go but wakes nobody: a child already
            // asleep stays so, which the checker finds.
            let_go(&go.word, 8, true, || {});
            child.join().unwrap();
        });
    }

    #[test]
    fn a_fork_child_waits_on_a_word_another_fork_left() {
        checked(|| {
            // The word as another fork of a process with this pid left it,
            // its child waiting: this fork's child does not take it for
            // its own.
            let go = Arc::new(Go::new(7 << 2 | WAITING));
            let child = {
                let go = go.clone();
                loom::thread::spawn(move || wait(&go.word, 8, || false, |v| go.sleep(v)))
            };
            let_go(&go.word, 8, true, || go.wake());
            assert!(child.join().unwrap());
        });
    }
}
