//! The room's bookkeeping (`fwe_kernel::room`): where the host's window
//! lies in the guest's address space, what of the room is free as far as
//! a process knows (an [`Index`] of free ranges), the places taken from
//! it, and how a range let go is split between the room and the host.
//!
//! The Lean proofs of `verify/lean/Fwe/Addrspace/Room.lean` show, of a
//! free index whose ranges are apart and outside the host's window: what
//! [`note_free`] and [`note_taken`] leave is the free space with the range
//! added or taken away, still apart; the place [`first_fit`] finds is
//! aligned, at or above where it looked from and free, and one [`take`]
//! takes is no longer free, so no later place overlaps it until it is let
//! go; and [`split_unmap`] splits a range into parts that cover it once,
//! those going back to the room inside its bounds and outside the window.

use crate::{Index, align_up, below, max, min};

/// The start of the host's window: past the place a program linked below
/// 4 GiB is moved to (1 TiB up, its 4 GiB with it,
/// `fwe_native::loader::MOVE`): `(1 << 40) + (1 << 32)`.
pub const TOP: u64 = 0x101_0000_0000;

/// A page of fwe's, 4 TiB up, at the end of the host's window: the guest's
/// mappings fwe places fill upwards from beside it (`fwe_kernel::room`
/// maps it, and touches it before a place). The host frees a last-level
/// page table (one per 32 MiB) as the last page mapped through it goes,
/// and makes it again, zeroed, as a page is mapped there next: a mapping
/// alone in its 32 MiB, made and let go repeatedly (a buffer, a shared
/// memory segment attached and detached), would pay for that each time,
/// more than the rest of the mapping costs. The page, beside the first
/// mappings (as Linux's vDSO is beside a program's first), keeps their
/// table. `1 << 42`.
pub const ANCHOR: u64 = 0x400_0000_0000;

/// The anchor's length: a host page, 16 KiB.
pub const ANCHOR_LEN: u64 = 0x4000;

/// The end of the host's window, `[TOP, HOST_END)`: almost 3 TiB of address
/// space for what the host maps anywhere (fwe's views of files, its code,
/// its libraries' memory), and last two pages of fwe's own
/// ([`TRAMPOLINE`], [`ANCHOR`]). The guest's mappings fwe places go above
/// it. `ANCHOR + ANCHOR_LEN`.
pub const HOST_END: u64 = 0x400_0000_4000;

/// The page of fwe's signal-return trampoline, below the anchor: the same
/// place in every image of fwe, which the host, placing from the window's
/// bottom up, has not reached. A process that moves into a fresh fwe maps
/// it back there, where nothing is yet; at the window's bottom, the fresh
/// image's own first mappings would be in its way. `ANCHOR - ANCHOR_LEN`.
pub const TRAMPOLINE: u64 = 0x3ff_ffff_c000;

/// Whether any of `[host, host + len)` is in the host's window.
pub fn in_window(host: u64, len: u64) -> bool {
    let end = if host > u64::MAX - len { u64::MAX } else { host + len };
    host < HOST_END && end > TOP
}

/// The parts of `[start, end)` outside the host's window: below it, and
/// above it (either empty, its start at or past its end).
pub fn outside_window(start: u64, end: u64) -> [(u64, u64); 2] {
    [(start, min(end, TOP)), (max(start, HOST_END), end)]
}

/// `[start, end)` free in the index `free`, merged with its neighbours.
pub fn note_free<I: Index<()>>(free: &mut I, start: u64, end: u64) {
    if start >= end {
        return;
    }
    let mut lo = start;
    let mut hi = end;
    let prev = match free.at_or_below(start) {
        Some((s, e)) => {
            if e >= start {
                Some((s, e))
            } else {
                None
            }
        }
        None => None,
    };
    if let Some((s, e)) = prev {
        lo = s;
        hi = max(hi, e);
        free.remove(s);
    }
    let mut more = true;
    while more {
        let next = match free.at_or_above(lo) {
            Some((s, e)) => {
                if s <= hi {
                    Some((s, e))
                } else {
                    None
                }
            }
            None => None,
        };
        match next {
            Some((s, e)) => {
                hi = max(hi, e);
                free.remove(s);
            }
            None => more = false,
        }
    }
    free.put(lo, hi, ());
}

/// `[start, end)` no longer free in the index `free`.
pub fn note_taken<I: Index<()>>(free: &mut I, start: u64, end: u64) {
    if start >= end {
        return;
    }
    // A free range from below `start` reaching into it.
    let prev = match below(free, start) {
        Some((s, e)) => {
            if e > start {
                Some((s, e))
            } else {
                None
            }
        }
        None => None,
    };
    if let Some((s, e)) = prev {
        free.set_end(s, start);
        if e > end {
            free.put(end, e, ());
        }
    }
    let mut more = true;
    while more {
        let next = match free.at_or_above(start) {
            Some((s, e)) => {
                if s < end {
                    Some((s, e))
                } else {
                    None
                }
            }
            None => None,
        };
        match next {
            Some((s, e)) => {
                free.remove(s);
                if e > end {
                    free.put(end, e, ());
                }
            }
            None => more = false,
        }
    }
}

/// The free range of the index `free` holding `at`, else the first above
/// it.
fn range_from<I: Index<()>>(free: &I, at: u64) -> Option<(u64, u64)> {
    if let Some((s, e)) = free.at_or_below(at)
        && e > at
    {
        return Some((s, e));
    }
    free.at_or_above(at)
}

/// Where `len` bytes on an `align` boundary (not 0) fit in the free range
/// `[s, e)` at or above `from`: the lowest place, if any.
fn fit(s: u64, e: u64, from: u64, len: u64, align: u64) -> Option<u64> {
    match align_up(max(s, from), align) {
        Some(at) => {
            if at <= u64::MAX - len && at + len <= e {
                Some(at)
            } else {
                None
            }
        }
        None => None,
    }
}

/// The first place of `len` bytes on an `align` boundary (not 0) at or
/// above `from` that the index `free` has free, with the free range it is
/// in, as `(place, start, end)`.
pub fn first_fit<I: Index<()>>(
    free: &I,
    from: u64,
    len: u64,
    align: u64,
) -> Option<(u64, u64, u64)> {
    let mut cursor = from;
    let mut found = None;
    let mut more = true;
    while more {
        match range_from(free, cursor) {
            Some((s, e)) => match fit(s, e, cursor, len, align) {
                Some(at) => {
                    found = Some((at, s, e));
                    more = false;
                }
                None => cursor = e,
            },
            None => more = false,
        }
    }
    found
}

/// A place of `len` bytes on an `align` boundary (not 0) taken from the
/// index `free`: the first free at or above `hint`, else the
/// first at or above `floor`, no longer free once taken.
pub fn take<I: Index<()>>(
    free: &mut I,
    hint: u64,
    floor: u64,
    len: u64,
    align: u64,
) -> Option<u64> {
    let found = match first_fit(free, max(hint, floor), len, align) {
        Some((at, _, _)) => Some(at),
        None => match first_fit(free, floor, len, align) {
            Some((at, _, _)) => Some(at),
            None => None,
        },
    };
    if let Some(at) = found {
        note_taken(free, at, at + len);
    }
    found
}

/// How `[host, end)` is let go: the parts that go back to the room (from
/// `floor` to `ceiling`, outside the host's window) and the rest, the
/// host's, each part empty or `(start, end)` with its start below its end.
#[derive(Clone, Copy)]
pub struct Unmap {
    pub room: [(u64, u64); 2],
    pub rest: [(u64, u64); 3],
}

/// Whether a part of [`Unmap`] has something in it.
pub fn some(part: (u64, u64)) -> bool {
    part.0 < part.1
}

/// The parts of `[host, end)` that go back to the room, whose part of
/// the guest's address space is from `floor` to `ceiling` but the host's
/// window, and the rest.
pub fn split_unmap(host: u64, end: u64, floor: u64, ceiling: u64) -> Unmap {
    let lo = max(host, floor);
    let hi = min(end, ceiling);
    // The room's parts: below the window, and above it.
    let below = (lo, min(hi, TOP));
    let above = (max(lo, HOST_END), hi);
    let r0 = if some(below) { below } else { (0, 0) };
    let r1 = if some(above) { above } else { (0, 0) };
    // The rest: before the first part of the room, between the two, and
    // after the last.
    let (q0, at) = if some(r0) {
        (if r0.0 > host { (host, r0.0) } else { (0, 0) }, r0.1)
    } else {
        ((0, 0), host)
    };
    let (q1, at) =
        if some(r1) { (if r1.0 > at { (at, r1.0) } else { (0, 0) }, r1.1) } else { ((0, 0), at) };
    let q2 = if at < end { (at, end) } else { (0, 0) };
    Unmap { room: [r0, r1], rest: [q0, q1, q2] }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The window's bounds are the sums their documents give.
    #[test]
    fn the_windows_bounds_are_their_sums() {
        assert_eq!(TOP, (1 << 40) + (1 << 32));
        assert_eq!(ANCHOR, 1 << 42);
        assert_eq!(ANCHOR_LEN, 16 << 10);
        assert_eq!(HOST_END, ANCHOR + ANCHOR_LEN);
        assert_eq!(TRAMPOLINE, ANCHOR - ANCHOR_LEN);
    }
}
