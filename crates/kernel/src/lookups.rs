//! Path lookups counted by how they were made, for `FWE_TIMING`'s mark as
//! a process ends ([`crate::timing::calls_and_signals`]): where the time
//! of a call that names a file goes, and which lookups a cache would
//! spare the host. Off (the default), a count costs one relaxed load.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// How a lookup was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// In one host call from the root, which follows no link on the way
    /// ([`crate::fs::Fs::direct`]).
    OneCall,
    /// Name by name, on the host.
    Walked,
    /// Name by name, ending in a filesystem of fwe's store (a tmpfs).
    InStore,
    /// Name by name, ending in an overlay (an image's layers).
    InOverlay,
    /// A file fwe makes up (`/proc`, `/sys`).
    Synthetic,
    /// Found absent (`ENOENT`), by any of the above.
    Absent,
}

const KINDS: [(Kind, &str); 6] = [
    (Kind::OneCall, "in one host call"),
    (Kind::Walked, "walked on the host"),
    (Kind::InStore, "in fwe's store"),
    (Kind::InOverlay, "in an overlay"),
    (Kind::Synthetic, "made up by fwe"),
    (Kind::Absent, "absent"),
];

static COUNTS: [AtomicU64; KINDS.len()] = [const { AtomicU64::new(0) }; KINDS.len()];

/// A lookup of kind `kind` made, if `FWE_TIMING` is on.
#[inline]
pub fn counted(kind: Kind) {
    if crate::timing::on() {
        COUNTS[kind as usize].fetch_add(1, Relaxed);
    }
}

/// The lookups counted by kind, `None` if none was.
pub fn counts() -> Option<String> {
    let made: Vec<String> = KINDS
        .iter()
        .map(|&(kind, name)| (name, COUNTS[kind as usize].load(Relaxed)))
        .filter(|&(_, n)| n > 0)
        .map(|(name, n)| format!("{name} {n}"))
        .collect();
    (!made.is_empty()).then(|| format!("path lookups: {}", made.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kinds_are_listed_in_their_order() {
        for (i, (kind, _)) in KINDS.iter().enumerate() {
            assert_eq!(*kind as usize, i);
        }
    }
}
