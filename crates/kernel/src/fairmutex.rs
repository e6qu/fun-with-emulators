//! A mutex that goes to the threads waiting for it in turn: the kernel
//! lock's writers' mutex ([`crate::klock`]).
//!
//! The host's default mutex goes to whichever thread asks for it first,
//! most often the one that just let it go: a thread making one exclusive
//! call after another would keep the others out. On macOS this is a host
//! mutex with the fair-share policy (`PTHREAD_MUTEX_POLICY_FAIRSHARE_NP`),
//! which hands the mutex to a waiter as its holder lets it go, while the
//! waiters sleep. Elsewhere (the kernel crate's tests on Linux) a thread
//! that would take it while others wait yields to them first.

#[cfg(target_os = "macos")]
pub use host::{FairGuard, FairMutex};
#[cfg(not(target_os = "macos"))]
pub use yielding::{FairGuard, FairMutex};

#[cfg(target_os = "macos")]
mod host {
    use std::sync::atomic::{AtomicPtr, Ordering::SeqCst};

    /// `<pthread.h>`'s policy that hands the mutex to its waiters in turn.
    const PTHREAD_MUTEX_POLICY_FAIRSHARE_NP: libc::c_int = 1;

    unsafe extern "C" {
        fn pthread_mutexattr_setpolicy_np(
            attr: *mut libc::pthread_mutexattr_t,
            policy: libc::c_int,
        ) -> libc::c_int;
    }

    /// A host mutex with the fair-share policy, made as it is first taken
    /// (a host mutex with a policy of its own has no static initializer)
    /// and never moved after.
    pub struct FairMutex {
        host: AtomicPtr<libc::pthread_mutex_t>,
    }

    /// A [`FairMutex`] held.
    pub struct FairGuard<'a> {
        host: *mut libc::pthread_mutex_t,
        _mutex: std::marker::PhantomData<&'a FairMutex>,
    }

    /// Make the host mutex at `m` fair-share.
    ///
    /// # Safety
    /// `m` MUST be valid for a `pthread_mutex_t` and used by no thread.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    unsafe fn init(m: *mut libc::pthread_mutex_t) {
        let mut attr = std::mem::MaybeUninit::<libc::pthread_mutexattr_t>::uninit();
        // SAFETY: [ffi] an attribute object initialized before use, destroyed
        // after; `m` as the caller promises.
        unsafe {
            let rc = libc::pthread_mutexattr_init(attr.as_mut_ptr());
            assert_eq!(rc, 0, "pthread_mutexattr_init");
            let rc = pthread_mutexattr_setpolicy_np(
                attr.as_mut_ptr(),
                PTHREAD_MUTEX_POLICY_FAIRSHARE_NP,
            );
            assert_eq!(rc, 0, "pthread_mutexattr_setpolicy_np");
            let rc = libc::pthread_mutex_init(m, attr.as_ptr());
            assert_eq!(rc, 0, "pthread_mutex_init");
            libc::pthread_mutexattr_destroy(attr.as_mut_ptr());
        }
    }

    impl FairMutex {
        pub const fn new() -> FairMutex {
            FairMutex { host: AtomicPtr::new(std::ptr::null_mut()) }
        }

        /// The host mutex, made by the first thread to want it.
        #[cfg_attr(
            target_os = "macos",
            unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
        )]
        fn host(&self) -> *mut libc::pthread_mutex_t {
            let p = self.host.load(SeqCst);
            if !p.is_null() {
                return p;
            }
            let mine =
                Box::into_raw(Box::new(std::mem::MaybeUninit::<libc::pthread_mutex_t>::uninit()))
                    .cast::<libc::pthread_mutex_t>();
            // SAFETY: [ffi] memory of its own, which no other thread has seen.
            unsafe { init(mine) };
            match self.host.compare_exchange(std::ptr::null_mut(), mine, SeqCst, SeqCst) {
                Ok(_) => mine,
                Err(theirs) => {
                    // SAFETY: [ffi] made above, never published: destroyed and
                    // freed as it was made.
                    unsafe {
                        libc::pthread_mutex_destroy(mine);
                        drop(Box::from_raw(
                            mine.cast::<std::mem::MaybeUninit<libc::pthread_mutex_t>>(),
                        ));
                    }
                    theirs
                }
            }
        }

        /// The mutex, once the threads waiting before this one have had it.
        #[cfg_attr(
            target_os = "macos",
            unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
        )]
        pub fn lock(&self) -> FairGuard<'_> {
            let host = self.host();
            // SAFETY: [ffi] a host mutex made by `host`, alive as long as
            // `self`.
            let rc = unsafe { libc::pthread_mutex_lock(host) };
            assert_eq!(rc, 0, "pthread_mutex_lock");
            FairGuard { host, _mutex: std::marker::PhantomData }
        }

        /// In the child of a host `fork` made by a thread holding the
        /// mutex, which is the child's only thread: the mutex made anew,
        /// held by it. The parent's threads that waited for it are none of
        /// the child's, yet the host mutex's own record of them would make
        /// its release in the child a handoff to a thread that is not
        /// there.
        ///
        /// # Safety
        /// Only in such a child, holding `_held`, before any other thread
        /// of it starts.
        #[cfg_attr(
            target_os = "macos",
            unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
        )]
        pub unsafe fn forked_child(&self, _held: &FairGuard<'_>) {
            let host = self.host.load(SeqCst);
            // SAFETY: [ffi] the child's own copy of the mutex, which no other
            // thread uses: made again in place, and taken again for the
            // guard the caller holds.
            unsafe {
                init(host);
                let rc = libc::pthread_mutex_lock(host);
                assert_eq!(rc, 0, "pthread_mutex_lock");
            }
        }
    }

    impl Default for FairMutex {
        fn default() -> FairMutex {
            FairMutex::new()
        }
    }

    impl Drop for FairMutex {
        fn drop(&mut self) {
            let p = *self.host.get_mut();
            if !p.is_null() {
                // SAFETY: [ffi] made by `host`, unheld (no guard outlives
                // `self`).
                unsafe {
                    libc::pthread_mutex_destroy(p);
                    drop(Box::from_raw(p.cast::<std::mem::MaybeUninit<libc::pthread_mutex_t>>()));
                }
            }
        }
    }

    impl Drop for FairGuard<'_> {
        #[cfg_attr(
            target_os = "macos",
            unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
        )]
        fn drop(&mut self) {
            // SAFETY: [ffi] held by this thread, through this guard.
            let rc = unsafe { libc::pthread_mutex_unlock(self.host) };
            debug_assert_eq!(rc, 0, "pthread_mutex_unlock");
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod yielding {
    use std::sync::atomic::{AtomicUsize, Ordering::*};
    use std::sync::{Mutex, MutexGuard, TryLockError};

    /// A host mutex that a thread takes only once the threads waiting for
    /// it have had it, yielding to them until then.
    pub struct FairMutex {
        inner: Mutex<()>,
        /// Threads waiting for the mutex.
        waiting: AtomicUsize,
    }

    /// A [`FairMutex`] held.
    pub struct FairGuard<'a> {
        _inner: MutexGuard<'a, ()>,
    }

    impl Default for FairMutex {
        fn default() -> FairMutex {
            FairMutex::new()
        }
    }

    impl FairMutex {
        pub const fn new() -> FairMutex {
            FairMutex { inner: Mutex::new(()), waiting: AtomicUsize::new(0) }
        }

        /// The mutex, once the threads waiting before this one have had it.
        pub fn lock(&self) -> FairGuard<'_> {
            let mut turns = 0;
            while self.waiting.load(Acquire) != 0 && turns < 10_000 {
                std::thread::yield_now();
                turns += 1;
            }
            let inner = match self.inner.try_lock() {
                Ok(g) => g,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    self.waiting.fetch_add(1, SeqCst);
                    let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    self.waiting.fetch_sub(1, Release);
                    g
                }
            };
            FairGuard { _inner: inner }
        }

        /// In the child of a host `fork` made by a thread holding the
        /// mutex: the parent's other threads that waited are not its own.
        ///
        /// # Safety
        /// Only in such a child, holding `_held`.
        pub unsafe fn forked_child(&self, _held: &FairGuard<'_>) {
            self.waiting.store(0, SeqCst);
        }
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
