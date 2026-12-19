//! An address space's mappings as Linux keeps them: ranges of pages that
//! never overlap, each with what it maps ([`crate::Mapping`]), split and replaced
//! as `mmap`, `munmap`, `mprotect` and `mremap` cut through them, and
//! merged again where neighbours continue each other. The mappings are an
//! [`Index`]'s entries; the kernel's `fwe_kernel::vmas` keeps them in a
//! B-tree and reads them there.
//!
//! The Lean proofs of `verify/lean/Fwe/Addrspace/Regions.lean` show, of
//! entries that are apart (none empty, none overlapping another): each
//! edit leaves them apart; [`clear`] unmaps exactly its range, [`insert`]
//! maps exactly its range, each page with the value seen from it, and
//! [`update`] changes the value of the mapped pages of its range only;
//! the place [`find_free`] gives is aligned, inside its bounds and free.

use crate::{Edit, Index, align_down, align_up, below, min};

/// Split the mapping containing `addr` there, if it starts before it.
pub fn cut<V, I: Index<V>>(map: &mut I, addr: u64) {
    if let Some((s, e)) = below(map, addr)
        && e > addr
    {
        let rest = map.value_at(s, addr - s);
        map.set_end(s, addr);
        map.put(addr, e, rest);
    }
}

/// Remove every mapping that starts in `[start, end)`.
fn remove_from<V, I: Index<V>>(map: &mut I, start: u64, end: u64) {
    let mut more = true;
    while more {
        let next = match map.at_or_above(start) {
            Some((k, _)) => {
                if k < end {
                    Some(k)
                } else {
                    None
                }
            }
            None => None,
        };
        match next {
            Some(k) => map.remove(k),
            None => more = false,
        }
    }
}

/// Unmap `[start, end)`.
pub fn clear<V, I: Index<V>>(map: &mut I, start: u64, end: u64) {
    if start >= end {
        return;
    }
    // Most often the range is free, or inside one mapping: one look, at
    // the last mapping that starts before its end.
    if let Some((s, e)) = below(map, end)
        && e > start
    {
        if s <= start {
            // What it keeps past the range, if the range is inside it.
            if e > end {
                let rest = map.value_at(s, end - s);
                map.put(end, e, rest);
            }
            if s < start {
                map.set_end(s, start);
            } else {
                map.remove(s);
            }
        } else {
            cut(map, start);
            cut(map, end);
            remove_from(map, start, end);
        }
    }
}

/// The start of the mapping that ends at `start` and that `value`, from
/// `start`, continues, if there is one.
fn joined_before<V, I: Index<V>>(map: &I, start: u64, value: &V) -> Option<u64> {
    match below(map, start) {
        Some((ps, pe)) => {
            if pe == start && map.continues(ps, start - ps, value) {
                Some(ps)
            } else {
                None
            }
        }
        None => None,
    }
}

/// The end of the mapping that starts at `end` and continues `value`
/// (mapped from `start`), if there is one.
fn joined_after<V, I: Index<V>>(map: &I, start: u64, end: u64, value: &V) -> Option<u64> {
    match map.at_or_above(end) {
        Some((ns, ne)) => {
            if ns == end && map.continues_from(value, end - start, ns) {
                Some(ne)
            } else {
                None
            }
        }
        None => None,
    }
}

/// Map `[start, end)` to `value`, replacing what was there (as
/// `MAP_FIXED` does), merged with its neighbours where they continue each
/// other.
pub fn insert<V, I: Index<V>>(map: &mut I, start: u64, end: u64, value: V) {
    if start >= end {
        return;
    }
    clear(map, start, end);
    let before = joined_before(map, start, &value);
    let after = joined_after(map, start, end, &value);
    let last = match after {
        Some(ne) => {
            map.remove(end);
            ne
        }
        None => end,
    };
    match before {
        Some(ps) => map.set_end(ps, last),
        None => map.put(start, last, value),
    }
}

/// Give every mapped part of `[start, end)` the value `f` makes of its
/// own (`mprotect`); unmapped parts stay unmapped.
pub fn update<V, I: Index<V>, F: Edit<V>>(map: &mut I, start: u64, end: u64, f: &F) {
    if start >= end {
        return;
    }
    cut(map, start);
    cut(map, end);
    let mut at = start;
    let mut more = true;
    while more {
        let next = match map.at_or_above(at) {
            Some((k, e)) => {
                if k < end {
                    Some((k, e))
                } else {
                    None
                }
            }
            None => None,
        };
        match next {
            Some((k, e)) => {
                let v = map.value_at(k, 0);
                map.put(k, e, f.edit(&v));
                at = e;
            }
            None => more = false,
        }
    }
    merge_around(map, start, end);
}

/// A step of [`merge_around`].
enum Step {
    /// The mapping after the current one, from its start to its end,
    /// continues it: one mapping.
    Merge(u64, u64),
    /// The next mapping, at this start, is looked at next.
    Next(u64),
    /// No mapping after the current one by the range's end.
    Stop,
}

/// What [`merge_around`] does at the mapping at `cur`, with the one after
/// it, if that starts by `end`.
fn step_at<V, I: Index<V>>(map: &I, cur: u64, end: u64) -> Step {
    match map.at_or_below(cur) {
        Some((_, ce)) => match map.at_or_above(ce) {
            Some((ns, ne)) => {
                if ns > end {
                    Step::Stop
                } else if ns == ce && map.joins(cur, ce - cur, ns) {
                    Step::Merge(ns, ne)
                } else {
                    Step::Next(ns)
                }
            }
            None => Step::Stop,
        },
        None => Step::Stop,
    }
}

/// Merge the mappings in and next to `[start, end)` that continue each
/// other.
fn merge_around<V, I: Index<V>>(map: &mut I, start: u64, end: u64) {
    let first = match below(map, start) {
        Some((s, _)) => Some(s),
        None => match map.at_or_above(start) {
            Some((s, _)) => Some(s),
            None => None,
        },
    };
    if let Some(from) = first {
        let mut cur = from;
        let mut more = true;
        while more {
            let step = step_at(map, cur, end);
            match step {
                Step::Merge(ns, ne) => {
                    map.remove(ns);
                    map.set_end(cur, ne);
                }
                Step::Next(ns) => cur = ns,
                Step::Stop => more = false,
            }
        }
    }
}
/// Where `len` bytes fit in the gap `[gs, ge)` on an `align` boundary:
/// the lowest place, or with `top_down` the highest.
fn fits(gs: u64, ge: u64, len: u64, align: u64, top_down: bool) -> Option<u64> {
    if top_down {
        if ge < len {
            None
        } else {
            let s = align_down(ge - len, align);
            if s >= gs { Some(s) } else { None }
        }
    } else {
        match align_up(gs, align) {
            Some(s) => {
                if s <= u64::MAX - len && s + len <= ge {
                    Some(s)
                } else {
                    None
                }
            }
            None => None,
        }
    }
}

/// One step of [`find_free`]'s walk, at `at`: the place found so far,
/// with the gap from `at` to the next mapping (or `hi`) looked at, and
/// where the walk goes on (none: it ends).
fn gap_step<V, I: Index<V>>(
    map: &I,
    len: u64,
    hi: u64,
    align: u64,
    top_down: bool,
    at: u64,
    found: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    let next = map.at_or_above(at);
    let gap_end = match next {
        Some((s, _)) => min(s, hi),
        None => hi,
    };
    let mut found = found;
    let mut stop = false;
    if gap_end > at
        && let Some(s) = fits(at, gap_end, len, align, top_down)
    {
        found = Some(s);
        stop = !top_down;
    }
    let next_at = match next {
        Some((s, e)) => {
            if !stop && s < hi && e < hi {
                Some(e)
            } else {
                None
            }
        }
        None => None,
    };
    (found, next_at)
}

/// The lowest (or, with `top_down`, highest) start of `len` free bytes
/// inside `[lo, hi)`, aligned to `align` (not 0).
pub fn find_free<V, I: Index<V>>(
    map: &I,
    len: u64,
    lo: u64,
    hi: u64,
    align: u64,
    top_down: bool,
) -> Option<u64> {
    // The start of the gap looked at: past the mapping that holds `lo`.
    let mut at = match map.at_or_below(lo) {
        Some((_, e)) => {
            if e > lo {
                e
            } else {
                lo
            }
        }
        None => lo,
    };
    let mut found = None;
    let mut more = at < hi;
    while more {
        let (f, next) = gap_step(map, len, hi, align, top_down, at, found);
        found = f;
        match next {
            Some(e) => at = e,
            None => more = false,
        }
    }
    found
}
