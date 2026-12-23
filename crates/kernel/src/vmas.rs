//! An address space's mappings as Linux keeps them: non-overlapping ranges
//! of pages, each with what it maps (its protections, its backing), split
//! and replaced as `mmap`, `munmap`, `mprotect` and `mremap` cut through
//! them, and merged again where neighbours continue each other. The edits
//! are those of [`fwe_addrspace::regions`], proved in Lean; the mappings
//! are kept in a B-tree ([`Spans`]), and read here.
//!
//! It is the bookkeeping only; a backend that manages guest memory itself
//! (the hypervisor backend, whose guest has page tables of its own) applies
//! each change to its memory and tables.

use fwe_addrspace::regions;
pub use fwe_addrspace::{Index, Mapping};
use std::collections::BTreeMap;

/// Ranges by start, `start -> (end, value)`, in a B-tree: the index the
/// region map's and the room's edits ([`fwe_addrspace`]) work on.
#[derive(Debug, Clone)]
pub struct Spans<V>(pub BTreeMap<u64, (u64, V)>);

impl<V> Spans<V> {
    pub const fn new() -> Self {
        Spans(BTreeMap::new())
    }
}

impl<V> Default for Spans<V> {
    fn default() -> Self {
        Spans::new()
    }
}

impl<V: Mapping> Index<V> for Spans<V> {
    fn at_or_below(&self, at: u64) -> Option<(u64, u64)> {
        self.0.range(..=at).next_back().map(|(&s, &(e, _))| (s, e))
    }

    fn at_or_above(&self, at: u64) -> Option<(u64, u64)> {
        self.0.range(at..).next().map(|(&s, &(e, _))| (s, e))
    }

    fn value_at(&self, start: u64, offset: u64) -> V {
        self.0[&start].1.at(offset)
    }

    fn continues(&self, start: u64, offset: u64, next: &V) -> bool {
        self.0[&start].1.continues(offset, next)
    }

    fn continues_from(&self, value: &V, offset: u64, start: u64) -> bool {
        value.continues(offset, &self.0[&start].1)
    }

    fn joins(&self, start: u64, offset: u64, next: u64) -> bool {
        self.0[&start].1.continues(offset, &self.0[&next].1)
    }

    fn put(&mut self, start: u64, end: u64, value: V) {
        self.0.insert(start, (end, value));
    }

    fn set_end(&mut self, start: u64, end: u64) {
        if let Some(x) = self.0.get_mut(&start) {
            x.0 = end;
        }
    }

    fn remove(&mut self, start: u64) {
        self.0.remove(&start);
    }
}

/// A range `[start, end)` and what it maps.
#[derive(Debug, Clone, PartialEq)]
pub struct Piece<V> {
    pub start: u64,
    pub end: u64,
    pub value: V,
}

/// The mappings, by start address.
#[derive(Debug, Clone)]
pub struct Vmas<V> {
    map: Spans<V>,
}

impl<V> Default for Vmas<V> {
    fn default() -> Self {
        Vmas { map: Spans::new() }
    }
}

/// A change made by a function, for [`fwe_addrspace::regions::update`].
struct ByFn<F>(F);

impl<V, F: Fn(&V) -> V> fwe_addrspace::Edit<V> for ByFn<F> {
    fn edit(&self, v: &V) -> V {
        (self.0)(v)
    }
}

impl<V: Mapping + Clone> Vmas<V> {
    pub const fn new() -> Self {
        Vmas { map: Spans::new() }
    }

    /// Every mapping, in address order.
    pub fn iter(&self) -> impl Iterator<Item = Piece<&V>> {
        self.map.0.iter().map(|(&start, (end, value))| Piece { start, end: *end, value })
    }

    pub fn is_empty(&self) -> bool {
        self.map.0.is_empty()
    }

    /// How many mappings there are.
    pub fn len(&self) -> usize {
        self.map.0.len()
    }

    /// The mapping containing `addr`.
    pub fn get(&self, addr: u64) -> Option<Piece<&V>> {
        let (&start, (end, value)) = self.map.0.range(..=addr).next_back()?;
        (addr < *end).then_some(Piece { start, end: *end, value })
    }

    /// The mappings that overlap `[start, end)`, whole and unclipped.
    pub fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = Piece<&V>> {
        let before = self.map.0.range(..start).next_back().filter(|(_, (e, _))| *e > start);
        before.into_iter().chain(self.map.0.range(start..end)).map(|(&start, (end, value))| Piece {
            start,
            end: *end,
            value,
        })
    }

    /// The parts of `[start, end)` that are mapped, cut to it, in order.
    pub fn pieces(&self, start: u64, end: u64) -> Vec<Piece<V>> {
        let mut out = Vec::new();
        // The mapping that might begin before `start`.
        if let Some((&s, (e, v))) = self.map.0.range(..start).next_back()
            && *e > start
        {
            out.push(Piece { start, end: (*e).min(end), value: v.at(start - s) });
        }
        for (&s, (e, v)) in self.map.0.range(start..end) {
            out.push(Piece { start: s, end: (*e).min(end), value: v.clone() });
        }
        out
    }

    /// Whether every page of `[start, end)` is mapped.
    pub fn covered(&self, start: u64, end: u64) -> bool {
        let mut at = start;
        for p in self.overlapping(start, end) {
            if p.start > at {
                return false;
            }
            at = p.end;
        }
        at >= end
    }

    /// Whether any page of `[start, end)` is mapped.
    pub fn any(&self, start: u64, end: u64) -> bool {
        self.overlapping(start, end).next().is_some()
    }

    /// Unmap `[start, end)`, returning what was mapped there.
    pub fn remove(&mut self, start: u64, end: u64) -> Vec<Piece<V>> {
        if start >= end {
            return Vec::new();
        }
        let removed = self.pieces(start, end);
        self.clear(start, end);
        removed
    }

    /// Unmap `[start, end)`.
    pub fn clear(&mut self, start: u64, end: u64) {
        regions::clear(&mut self.map, start, end);
    }

    /// Map `[start, end)` to `value`, replacing what was there (as
    /// `MAP_FIXED` does).
    pub fn insert(&mut self, start: u64, end: u64, value: V) {
        regions::insert(&mut self.map, start, end, value);
    }

    /// Give every mapped part of `[start, end)` the value `f` makes of its
    /// own (`mprotect`); unmapped parts stay unmapped. Returns the parts as
    /// they were.
    pub fn update(&mut self, start: u64, end: u64, f: impl Fn(&V) -> V) -> Vec<Piece<V>> {
        let before = self.pieces(start, end);
        regions::update(&mut self.map, start, end, &ByFn(f));
        before
    }

    /// The lowest (or, with `top_down`, highest) start of `len` free bytes
    /// inside `[lo, hi)`, aligned to `align` (not 0).
    pub fn find_free(&self, len: u64, lo: u64, hi: u64, align: u64, top_down: bool) -> Option<u64> {
        regions::find_free(&self.map, len, lo, hi, align, top_down)
    }

    /// [`find_free`](Vmas::find_free)'s highest place, looked for from
    /// `hi` down past the mappings above it alone (the proved walk goes up
    /// from `lo` through every mapping to `hi`; the test
    /// `the_walk_down_finds_what_the_proved_walk_finds` holds the two
    /// alike).
    pub fn find_free_down(&self, len: u64, lo: u64, hi: u64, align: u64) -> Option<u64> {
        // The highest place in the gap `[gs, ge)`.
        let fits = |gs: u64, ge: u64| {
            let s = ge.checked_sub(len)?;
            let s = s - s % align;
            (gs < ge && s >= gs).then_some(s)
        };
        let mut top = hi;
        for (&s, &(e, _)) in self.map.0.range(..hi).rev() {
            if top <= lo {
                return None;
            }
            if e < top
                && let Some(at) = fits(e.max(lo), top)
            {
                return Some(at);
            }
            top = top.min(s);
        }
        if top > lo { fits(lo, top) } else { None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test mapping: protections and a backing offset that moves along.
    #[derive(Debug, Clone, PartialEq)]
    struct M {
        prot: u8,
        off: u64,
    }

    impl Mapping for M {
        fn at(&self, offset: u64) -> M {
            M { prot: self.prot, off: self.off + offset }
        }

        fn continues(&self, offset: u64, next: &M) -> bool {
            self.at(offset) == *next
        }
    }

    fn m(prot: u8, off: u64) -> M {
        M { prot, off }
    }

    /// The index keeps what the region map's proofs take of an index
    /// (`Lawful` and `Valued`, verify/lean/Fwe/Addrspace): each lookup
    /// answers the nearest start at or below (at or above) an address,
    /// each edit changes one start, and a look at a mapping that is there
    /// sees it from the offset.
    #[test]
    fn the_index_keeps_the_laws_the_proofs_take() {
        const KEYS: u64 = 40;
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut index: Spans<M> = Spans::new();
        let mut model: Vec<Option<(u64, M)>> = vec![None; KEYS as usize];
        for _ in 0..20_000 {
            let k = next(KEYS);
            match next(4) {
                0 => {
                    let (end, v) = (next(100), m(next(3) as u8, next(4) * 100));
                    index.put(k, end, v.clone());
                    model[k as usize] = Some((end, v));
                }
                1 => {
                    let end = next(100);
                    index.set_end(k, end);
                    if let Some(x) = &mut model[k as usize] {
                        x.0 = end;
                    }
                }
                2 => {
                    index.remove(k);
                    model[k as usize] = None;
                }
                _ => {}
            }
            let a = next(KEYS);
            let entry = |j: u64| model[j as usize].as_ref().map(|(end, _)| (j, *end));
            assert_eq!(index.at_or_below(a), (0..=a).rev().find_map(entry), "at or below {a}");
            assert_eq!(index.at_or_above(a), (a..KEYS).find_map(entry), "at or above {a}");
            if let Some((_, v)) = &model[a as usize] {
                let o = next(5) * 10;
                assert_eq!(index.value_at(a, o), v.at(o));
                let n = m(next(3) as u8, next(8) * 10);
                assert_eq!(index.continues(a, o, &n), n == v.at(o));
                assert_eq!(index.continues_from(&n, o, a), *v == n.at(o));
            }
        }
    }

    /// Random mappings, unmappings and changes keep what a page-by-page
    /// model keeps, with no two neighbours that continue each other left
    /// apart.
    #[test]
    fn random_calls_keep_pages_and_merges() {
        const PAGES: u64 = 48;
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut v: Vmas<M> = Vmas::default();
        let mut model: Vec<Option<(u8, u64)>> = vec![None; PAGES as usize];
        for _ in 0..20_000 {
            let start = next(PAGES);
            let end = start + 1 + next(PAGES - start);
            match next(3) {
                0 => {
                    let (prot, off) = (next(3) as u8, next(4) * 100);
                    v.insert(start, end, m(prot, off));
                    for p in start..end {
                        model[p as usize] = Some((prot, off + (p - start)));
                    }
                }
                1 => {
                    v.clear(start, end);
                    for p in start..end {
                        model[p as usize] = None;
                    }
                }
                _ => {
                    let prot = next(3) as u8;
                    v.update(start, end, |x| m(prot, x.off));
                    for p in start..end {
                        if let Some(x) = &mut model[p as usize] {
                            x.0 = prot;
                        }
                    }
                }
            }
            let mut pages: Vec<Option<(u8, u64)>> = vec![None; PAGES as usize];
            let mut prev: Option<(u64, M)> = None;
            for p in v.iter() {
                for q in p.start..p.end {
                    pages[q as usize] = Some((p.value.prot, p.value.off + (q - p.start)));
                }
                if let Some((pe, pv)) = &prev {
                    assert!(!(*pe == p.start && *pv == *p.value), "left apart at {}", p.start);
                }
                prev = Some((p.end, p.value.at(p.end - p.start)));
            }
            assert_eq!(pages, model);
        }
    }

    fn list(v: &Vmas<M>) -> Vec<(u64, u64, u8, u64)> {
        v.iter().map(|p| (p.start, p.end, p.value.prot, p.value.off)).collect()
    }

    #[test]
    fn fixed_mappings_replace_and_split() {
        let mut v = Vmas::new();
        v.insert(0x1000, 0x9000, m(3, 0));
        assert_eq!(
            v.pieces(0x3000, 0x5000),
            vec![Piece { start: 0x3000, end: 0x5000, value: m(3, 0x2000) }]
        );
        v.insert(0x3000, 0x5000, m(1, 100));
        assert_eq!(
            list(&v),
            vec![(0x1000, 0x3000, 3, 0), (0x3000, 0x5000, 1, 100), (0x5000, 0x9000, 3, 0x4000)]
        );
    }

    #[test]
    fn unmapping_cuts_out_the_middle() {
        let mut v = Vmas::new();
        v.insert(0x1000, 0x9000, m(3, 0));
        let gone = v.remove(0x2000, 0x4000);
        assert_eq!(gone.len(), 1);
        assert_eq!(list(&v), vec![(0x1000, 0x2000, 3, 0), (0x4000, 0x9000, 3, 0x3000)]);
        assert!(!v.covered(0x1000, 0x9000));
        assert!(v.covered(0x4000, 0x9000));
        assert!(v.get(0x2800).is_none());
        assert_eq!(v.get(0x4800).unwrap().start, 0x4000);
    }

    #[test]
    fn protections_split_and_merge_back() {
        let mut v = Vmas::new();
        v.insert(0x1000, 0x5000, m(3, 0));
        v.update(0x2000, 0x3000, |x| m(1, x.off));
        assert_eq!(
            list(&v),
            vec![(0x1000, 0x2000, 3, 0), (0x2000, 0x3000, 1, 0x1000), (0x3000, 0x5000, 3, 0x2000)]
        );
        v.update(0x2000, 0x3000, |x| m(3, x.off));
        assert_eq!(list(&v), vec![(0x1000, 0x5000, 3, 0)]);
    }

    #[test]
    fn neighbours_merge_only_when_they_continue() {
        let mut v = Vmas::new();
        v.insert(0x1000, 0x2000, m(3, 0));
        v.insert(0x2000, 0x3000, m(3, 0x1000));
        v.insert(0x3000, 0x4000, m(3, 0x9000));
        assert_eq!(list(&v), vec![(0x1000, 0x3000, 3, 0), (0x3000, 0x4000, 3, 0x9000)]);
    }

    #[test]
    fn updating_leaves_holes_unmapped() {
        let mut v = Vmas::new();
        v.insert(0x1000, 0x2000, m(3, 0));
        v.insert(0x3000, 0x4000, m(3, 0x2000));
        v.update(0x0, 0x8000, |x| m(1, x.off));
        assert_eq!(list(&v), vec![(0x1000, 0x2000, 1, 0), (0x3000, 0x4000, 1, 0x2000)]);
    }

    #[test]
    fn free_space_is_found_from_either_end() {
        let mut v = Vmas::new();
        v.insert(0x10000, 0x20000, m(3, 0));
        v.insert(0x30000, 0x40000, m(3, 0));
        assert_eq!(v.find_free(0x8000, 0x0, 0x100000, 0x1000, false), Some(0x0));
        assert_eq!(v.find_free(0x10000, 0x8000, 0x100000, 0x1000, false), Some(0x20000));
        assert_eq!(v.find_free(0x10000, 0x0, 0x40000, 0x1000, true), Some(0x20000));
        assert_eq!(v.find_free(0x10001, 0x10000, 0x40000, 0x1000, false), None);
        assert_eq!(v.find_free(0x1000, 0x12000, 0x50000, 0x10000, false), Some(0x20000));
        // Aligned to 64 KiB, 0x18000 bytes fit only past the last mapping.
        assert_eq!(v.find_free(0x18000, 0x0, 0x80000, 0x10000, false), Some(0x40000));
    }

    /// The walk from the top finds the place the proved walk from the
    /// bottom finds top-down: random mappings, ranges (some inside a
    /// mapping, some empty), lengths (some not of whole pages) and
    /// alignments.
    #[test]
    fn the_walk_down_finds_what_the_proved_walk_finds() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        const P: u64 = 0x1000;
        for _ in 0..2_000 {
            let mut v: Vmas<M> = Vmas::default();
            for _ in 0..next(12) {
                let s = next(64) * P;
                v.insert(s, s + (1 + next(8)) * P, m(next(3) as u8, 0));
            }
            for _ in 0..20 {
                let lo = next(80) * P;
                let hi = lo + next(80) * P + next(2) * P / 2;
                let len = if next(4) == 0 { 1 + next(8 * P) } else { (1 + next(8)) * P };
                let align = [P, 2 * P, 4 * P, 3 * P][next(4) as usize];
                assert_eq!(
                    v.find_free_down(len, lo, hi, align),
                    v.find_free(len, lo, hi, align, true),
                    "{len:#x} in {lo:#x}-{hi:#x} on {align:#x}: {:?}",
                    list(&v)
                );
            }
        }
    }
}
