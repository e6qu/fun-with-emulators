//! Failures provoked, for CI's stress runs (the `inject` feature): at
//! fwe's points where processes and threads meet (a lock taken, a shared
//! entry written, a wake sent) the thread yields now and then, and a host
//! wait now and then ends at once as a signal would end it, widening the
//! windows a race needs. Without the feature, nothing: each point is an
//! empty inline function.

#[cfg(feature = "inject")]
mod on {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    /// A counter stepped by every point, its steps mixed into a number that
    /// looks random (SplitMix64). Async-signal-safe.
    static STEP: AtomicU64 = AtomicU64::new(0);

    pub(super) fn one_in(n: u64) -> bool {
        let mut z = STEP.fetch_add(0x9e37_79b9_7f4a_7c15, Relaxed);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % n == 0
    }
}

/// A point where a race can happen: with the feature, the thread yields
/// once in 64 passes. Async-signal-safe.
#[inline(always)]
pub fn point() {
    #[cfg(feature = "inject")]
    if on::one_in(64) {
        // SAFETY: a plain host call.
        unsafe { libc::sched_yield() };
    }
}

/// Whether a host wait about to begin ends at once, as a signal landing
/// would end it (`EINTR`): with the feature, once in 256.
#[inline(always)]
pub fn interrupted() -> bool {
    #[cfg(feature = "inject")]
    return on::one_in(256);
    #[cfg(not(feature = "inject"))]
    false
}
