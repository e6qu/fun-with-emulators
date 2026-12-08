//! A mutex that tells whether it was ever taken.
//!
//! The host mutex behind a `std::sync::Mutex` on macOS is allocated the
//! first time the lock is taken. A fork child that forgets what its parent
//! held (contexts, spare stacks, open devices, namespaces) would take, for
//! every lock its parent never took, an allocation: writes to `malloc`'s
//! pages, each written page a copy. A [`Mutex`] here says whether it was
//! ever taken ([`Mutex::taken`]): one never taken holds the value it was
//! made with, which a reset or a read can take as it is without the lock.

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{LockResult, MutexGuard, TryLockResult};

/// A `std::sync::Mutex` that tells whether it was ever taken.
pub struct Mutex<T> {
    taken: AtomicBool,
    inner: std::sync::Mutex<T>,
}

impl<T> Mutex<T> {
    /// A mutex holding `value`, never taken.
    pub const fn new(value: T) -> Mutex<T> {
        Mutex { taken: AtomicBool::new(false), inner: std::sync::Mutex::new(value) }
    }

    /// The lock, as `std::sync::Mutex::lock` takes it.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub fn lock(&self) -> LockResult<MutexGuard<'_, T>> {
        if !self.taken.load(SeqCst) {
            self.taken.store(true, SeqCst);
        }
        self.inner.lock()
    }

    /// The lock if no other thread holds it, as
    /// `std::sync::Mutex::try_lock` takes it.
    pub fn try_lock(&self) -> TryLockResult<MutexGuard<'_, T>> {
        if !self.taken.load(SeqCst) {
            self.taken.store(true, SeqCst);
        }
        self.inner.try_lock()
    }

    /// Whether the lock was ever taken: if not, the value is the one
    /// [`Mutex::new`] was given. (Another thread can take it at any time:
    /// a `false` answer holds for a process's one thread, a fork child's
    /// as it starts.)
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub fn taken(&self) -> bool {
        self.taken.load(SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lock taken once says so; its value is what it was left with.
    #[test]
    fn tells_whether_it_was_taken() {
        let m = Mutex::new(1);
        assert!(!m.taken());
        *m.lock().unwrap() = 2;
        assert!(m.taken());
        assert_eq!(*m.lock().unwrap(), 2);
    }
}
