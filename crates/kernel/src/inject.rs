//! Failures provoked, for CI's stress runs (the `inject` feature): at
//! fwe's points where processes and threads meet (a lock taken, a shared
//! entry written, a wake sent) the thread yields now and then; a host
//! wait now and then ends at once as a signal would end it; and the host
//! calls that carry fwe's own messages between its processes (requests
//! for descriptors, signal notes, a VM's memory) now and then fail as the
//! host can fail them: `EINTR` for a call that waits, `EAGAIN` for one
//! that does not, a stream's transfer cut short. `FWE_INJECT=N` sets how
//! often: a point yields once in `N` passes, a wait or a call fails once
//! in `4N` (`N` is 64 when the variable is unset or not a number above
//! zero). Without the feature, nothing: each point is an empty inline
//! function.

#[cfg(feature = "inject")]
mod on {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    /// A counter stepped by every point, its steps mixed into a number that
    /// looks random (SplitMix64). Async-signal-safe.
    static STEP: AtomicU64 = AtomicU64::new(0);

    /// One in how many passes a point yields ([`super::init`]).
    pub(super) static RATE: AtomicU64 = AtomicU64::new(64);

    /// The next number of the sequence. Async-signal-safe.
    pub(super) fn draw() -> u64 {
        let mut z = STEP.fetch_add(0x9e37_79b9_7f4a_7c15, Relaxed);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Whether this pass is the one in `n` times the rate.
    /// Async-signal-safe.
    pub(super) fn one_in(times: u64) -> bool {
        draw() % RATE.load(Relaxed).saturating_mul(times).max(1) == 0
    }
}

/// Take `FWE_INJECT` from the environment, as fwe starts.
pub fn init() {
    #[cfg(feature = "inject")]
    if let Some(n) =
        std::env::var("FWE_INJECT").ok().and_then(|v| v.parse::<u64>().ok()).filter(|&n| n > 0)
    {
        on::RATE.store(n, std::sync::atomic::Ordering::Relaxed);
    }
}

/// A point where a race can happen: with the feature, the thread yields
/// once in `N` passes. Async-signal-safe.
#[inline(always)]
pub fn point() {
    #[cfg(feature = "inject")]
    if on::one_in(1) {
        // SAFETY: a plain host call.
        unsafe { libc::sched_yield() };
    }
}

/// Whether a host wait about to begin ends at once, as a signal landing
/// would end it (`EINTR`): with the feature, once in `4N`.
#[inline(always)]
pub fn interrupted() -> bool {
    #[cfg(feature = "inject")]
    return on::one_in(4);
    #[cfg(not(feature = "inject"))]
    false
}

/// Whether a host call of fwe's own about to be made fails without being
/// made, as the host can fail it: with the feature, once in `4N`, errno
/// then set to `EINTR` for a call that `waits` (a signal's handler ran
/// first), `EAGAIN` for one that does not (nothing to take, or no room).
/// Async-signal-safe.
#[inline(always)]
pub fn failed(waits: bool) -> bool {
    #[cfg(feature = "inject")]
    if on::one_in(4) {
        let e = if waits { libc::EINTR } else { libc::EAGAIN };
        crate::host::set_errno(crate::host::HostErrno::new(e));
        return true;
    }
    let _ = waits;
    false
}

/// How many of `len` bytes a stream's transfer about to be made moves:
/// with the feature, once in `4N` fewer (at least one), as the host moves
/// part of a transfer a signal cut short or whose buffer had less room;
/// otherwise all of them. Async-signal-safe.
#[inline(always)]
pub fn short(len: usize) -> usize {
    #[cfg(feature = "inject")]
    if len > 1 && on::one_in(4) {
        return 1 + (on::draw() as usize) % (len - 1);
    }
    len
}

#[cfg(all(test, feature = "inject"))]
mod tests {
    #[test]
    fn a_short_transfer_moves_at_least_one_byte_and_less_than_all() {
        let mut cut = 0;
        for _ in 0..100_000 {
            let n = super::short(10);
            assert!((1..=10).contains(&n), "{n}");
            cut += usize::from(n < 10);
        }
        // Once in 256 at the default rate: about 390 of 100,000.
        assert!((100..1000).contains(&cut), "{cut}");
    }

    #[test]
    fn a_failure_sets_errno_as_the_host_would() {
        let mut failed = 0;
        for i in 0..100_000 {
            let waits = i % 2 == 0;
            if super::failed(waits) {
                failed += 1;
                let e = crate::host::last_errno();
                assert!(e.is(if waits { libc::EINTR } else { libc::EAGAIN }));
            }
        }
        assert!((100..1000).contains(&failed), "{failed}");
    }
}
