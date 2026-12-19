//! An address space's mappings as Linux keeps them: ranges of pages that
//! never overlap, each with what it maps ([`Mapping`]), split and replaced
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

use crate::{Edit, Index, Mapping, align_up, below, min};

/// Split the mapping containing `addr` there, if it starts before it.
pub fn cut<V: Mapping, I: Index<V>>(map: &mut I, addr: u64) {
    let found = match below(map, addr) {
        Some((s, e, v)) => {
            if e > addr {
                Some((s, e, v.at(addr - s)))
            } else {
                None
            }
        }
        None => None,
    };
    if let Some((s, e, rest)) = found {
        map.set_end(s, addr);
        map.put(addr, e, rest);
    }
}

/// Remove every mapping that starts in `[start, end)`.
fn remove_from<V, I: Index<V>>(map: &mut I, start: u64, end: u64) {
    let mut more = true;
    while more {
        let next = match map.at_or_above(start) {
            Some((k, _, _)) => {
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
pub fn clear<V: Mapping, I: Index<V>>(map: &mut I, start: u64, end: u64) {
    if start >= end {
        return;
    }
    // Most often the range is free, or inside one mapping: one look, at
    // the last mapping that starts before its end. What it keeps past the
    // range, if the range is inside it.
    let found = match below(map, end) {
        Some((s, e, v)) => {
            if e <= start {
                None
            } else if s <= start && e > end {
                Some((s, e, Some(v.at(end - s))))
            } else {
                Some((s, e, None))
            }
        }
        None => None,
    };
    if let Some((s, e, rest)) = found {
        if s <= start {
            if let Some(r) = rest {
                map.put(end, e, r);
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

/// Map `[start, end)` to `value`, replacing what was there (as
/// `MAP_FIXED` does), merged with its neighbours where they continue each
/// other.
pub fn insert<V: Mapping, I: Index<V>>(map: &mut I, start: u64, end: u64, value: V) {
    if start >= end {
        return;
    }
    clear(map, start, end);
    let before = match below(map, start) {
        Some((ps, pe, pv)) => {
            if pe == start && pv.continues(start - ps, &value) {
                Some(ps)
            } else {
                None
            }
        }
        None => None,
    };
    let after = match map.at_or_above(end) {
        Some((ns, ne, nv)) => {
            if ns == end && value.continues(end - start, nv) {
                Some(ne)
            } else {
                None
            }
        }
        None => None,
    };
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
pub fn update<V: Mapping, I: Index<V>, F: Edit<V>>(map: &mut I, start: u64, end: u64, f: &F) {
    if start >= end {
        return;
    }
    cut(map, start);
    cut(map, end);
    let mut at = start;
    let mut more = true;
    while more {
        let next = match map.at_or_above(at) {
            Some((k, e, v)) => {
                if k < end {
                    Some((k, e, f.edit(v)))
                } else {
                    None
                }
            }
            None => None,
        };
        match next {
            Some((k, e, v)) => {
                map.put(k, e, v);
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

/// Merge the mappings in and next to `[start, end)` that continue each
/// other.
fn merge_around<V: Mapping, I: Index<V>>(map: &mut I, start: u64, end: u64) {
    let first = match below(map, start) {
        Some((s, _, _)) => Some(s),
        None => match map.at_or_above(start) {
            Some((s, _, _)) => Some(s),
            None => None,
        },
    };
    if let Some(from) = first {
        let mut cur = from;
        let mut more = true;
        while more {
            // The mapping at `cur` and the one after it, if that starts by
            // `end`.
            let step = match map.at_or_below(cur) {
                Some((_, ce, cv)) => match map.at_or_above(ce) {
                    Some((ns, ne, nv)) => {
                        if ns > end {
                            Step::Stop
                        } else if ns == ce && cv.continues(ce - cur, nv) {
                            Step::Merge(ns, ne)
                        } else {
                            Step::Next(ns)
                        }
                    }
                    None => Step::Stop,
                },
                None => Step::Stop,
            };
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
            let s = (ge - len) & !(align - 1);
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

/// The lowest (or, with `top_down`, highest) start of `len` free bytes
/// inside `[lo, hi)`, aligned to `align` (a power of two).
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
        Some((_, e, _)) => {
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
        let next = match map.at_or_above(at) {
            Some((s, e, _)) => Some((s, e)),
            None => None,
        };
        let gap_end = match next {
            Some((s, _)) => min(s, hi),
            None => hi,
        };
        if gap_end > at
            && let Some(s) = fits(at, gap_end, len, align, top_down)
        {
            found = Some(s);
            if !top_down {
                more = false;
            }
        }
        match next {
            Some((s, e)) => {
                if s < hi && e < hi {
                    at = e;
                } else {
                    more = false;
                }
            }
            None => more = false,
        }
    }
    found
}
