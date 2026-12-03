//! The order fwe's address-space locks are taken in: a thread holding a
//! lock of one [`Rank`] MUST NOT take one of the same rank or a lower one,
//! or two threads taking them in opposite orders deadlock.
//!
//! Each lock's guard holds a [`Ranked`], taken before the lock is waited
//! for. A debug build (the tests) checks the order as each lock is taken
//! and fails at once on a breach, before any deadlock. A release build
//! checks nothing, and [`Ranked`] is empty.

/// A lock's place in the order, lowest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Rank {
    /// The lock of the process's address-space group
    /// ([`crate::mmgroup::lock`]).
    Group = 1,
    /// The VM backend's records of the guest's memory (`fwe_native`'s
    /// `hv::mem::mem`).
    Mem = 2,
}

#[cfg(debug_assertions)]
thread_local! {
    /// The highest rank this thread holds (0: none).
    static HELD: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// A lock of some rank held by this thread, as far as the order goes:
/// let go with the lock's guard.
#[derive(Debug)]
#[must_use]
pub struct Ranked {
    /// The highest rank held before this one, put back as it goes.
    #[cfg(debug_assertions)]
    before: u8,
}

/// Take a lock of rank `rank`: in a debug build, checked against the ranks
/// this thread holds. Called before the lock is waited for.
#[inline(always)]
pub fn take(rank: Rank) -> Ranked {
    #[cfg(debug_assertions)]
    {
        let before = HELD.get();
        assert!(
            before < rank as u8,
            "lock order: {rank:?} taken while holding rank {before} (`crate::lockrank`)"
        );
        HELD.set(rank as u8);
        Ranked { before }
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = rank;
        Ranked {}
    }
}

impl Drop for Ranked {
    #[inline(always)]
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        HELD.set(self.before);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Locks are taken up the order, and a lower one under a higher one
    /// is caught.
    #[test]
    #[cfg(debug_assertions)]
    fn locks_are_taken_up_the_order() {
        std::thread::spawn(|| {
            let group = take(Rank::Group);
            let mem = take(Rank::Mem);
            drop(mem);
            drop(group);
            let _mem = take(Rank::Mem);
            let lower = std::panic::catch_unwind(|| take(Rank::Group));
            assert!(lower.is_err(), "the group lock under the records' lock");
        })
        .join()
        .unwrap();
    }
}
