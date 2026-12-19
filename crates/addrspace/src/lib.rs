//! The code that places and protects a guest's memory, and nothing of the
//! host: the guest's region map ([`regions`], its mappings as Linux keeps
//! them), the room's index of free address space and the host's window in
//! it ([`room`]), and the VM's stage-1 page tables ([`pagetables`]). The
//! kernel (`fwe_kernel::vmas`, `fwe_kernel::room`) and the hypervisor
//! backend (`fwe_native::hv`) run it, with the host's part (an ordered
//! map, the memory the tables are in) given to it through [`Index`] and
//! [`pagetables::Pool`].
//!
//! The code is in the part of Rust that Aeneas translates to Lean (loops
//! with no early exit, no closures or iterators, and the ordered map
//! reached only through [`Index`]), and the Lean proofs in
//! `verify/lean/Fwe/Addrspace` are of its translation
//! (`tools/check-lean.sh`), for any index and pool that do what their
//! traits say: the region map's mappings never overlap, a mapping made
//! over a range replaces exactly that range, and a free place found is
//! free; the room's places are free, inside the room and out of the
//! host's window, and none overlaps another until it is let go; a map or
//! unmap of the page tables never reaches fwe's own pages, and every walk
//! stays in the pool.
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this crate's documentation are to be interpreted as
//! described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they
//! appear in all capitals.

#![no_std]
// The code stays in the part of Rust Aeneas translates: matches and loops
// where `Option`'s methods and iterators would take closures.
#![allow(clippy::manual_map, clippy::manual_filter, clippy::question_mark)]

extern crate alloc;

pub mod pagetables;
pub mod regions;
pub mod room;

/// Ranges of addresses by their starts, each `[start, end)` with a value:
/// an ordered map from `start` to `(end, value)` (a B-tree in the kernel).
/// Its entries are kept apart by the code that uses it (none overlaps
/// another, none is empty); the map itself only stores them. The values
/// are mappings ([`Mapping`]) the index looks at itself, so none is lent
/// out of it (Aeneas translates no borrow returned inside an `Option`).
pub trait Index<V> {
    /// The entry with the greatest start at or below `at`, as
    /// `(start, end)`.
    fn at_or_below(&self, at: u64) -> Option<(u64, u64)>;

    /// The entry with the least start at or above `at`.
    fn at_or_above(&self, at: u64) -> Option<(u64, u64)>;

    /// The value of the entry at `start`, which MUST be one, seen from
    /// `offset` bytes into it ([`Mapping::at`]).
    fn value_at(&self, start: u64, offset: u64) -> V;

    /// Whether `next` is the entry at `start`, which MUST be one, seen
    /// from `offset` bytes into it ([`Mapping::continues`]).
    fn continues(&self, start: u64, offset: u64, next: &V) -> bool;

    /// Whether the entry at `start`, which MUST be one, is `value` seen
    /// from `offset` bytes into it.
    fn continues_from(&self, value: &V, offset: u64, start: u64) -> bool;

    /// Whether the entry at `next` is the entry at `start` seen from
    /// `offset` bytes into it (both MUST be entries).
    fn joins(&self, start: u64, offset: u64, next: u64) -> bool;

    /// `[start, end)` with `value`, in place of the entry at `start`, if
    /// there is one.
    fn put(&mut self, start: u64, end: u64, value: V);

    /// The entry at `start`, if there is one, ends at `end`.
    fn set_end(&mut self, start: u64, end: u64);

    /// No entry at `start`.
    fn remove(&mut self, start: u64);
}

/// What one mapping maps. `at(offset)` is the same mapping seen from
/// `offset` bytes into it (a file mapping's offset or a backing address
/// moves with the start), so a range cut out of a mapping keeps the right
/// value, and two ranges are one mapping where the second is the first
/// seen from its end.
///
/// An implementation MUST keep `continues(offset, next)` true exactly when
/// `next` is `at(offset)`, `at(0)` the mapping itself, and `at(a)` seen
/// from `b` the same as `at(a + b)`: what the region map merges is then
/// what it split.
pub trait Mapping: Sized {
    fn at(&self, offset: u64) -> Self;

    /// Whether `next` is this mapping seen from `offset` bytes into it,
    /// which a mapping can tell without making the copy.
    fn continues(&self, offset: u64, next: &Self) -> bool;
}

/// The room's free ranges ([`room`]) are entries with no value.
impl Mapping for () {
    fn at(&self, _offset: u64) -> Self {}

    fn continues(&self, _offset: u64, _next: &()) -> bool {
        true
    }
}

/// A change made to every mapping of a range ([`regions::update`]): the
/// mapping it makes of each.
pub trait Edit<V> {
    fn edit(&self, v: &V) -> V;
}

/// The entry that starts below `at`.
fn below<V, I: Index<V>>(map: &I, at: u64) -> Option<(u64, u64)> {
    if at == 0 { None } else { map.at_or_below(at - 1) }
}

/// The larger of `a` and `b`.
fn max(a: u64, b: u64) -> u64 {
    if a > b { a } else { b }
}

/// The smaller of `a` and `b`.
fn min(a: u64, b: u64) -> u64 {
    if a < b { a } else { b }
}

/// `a` rounded up to a multiple of `align` (not 0), if that is an
/// address.
fn align_up(a: u64, align: u64) -> Option<u64> {
    let r = a % align;
    if r == 0 {
        Some(a)
    } else if a > u64::MAX - (align - r) {
        None
    } else {
        Some(a + (align - r))
    }
}

/// `a` rounded down to a multiple of `align` (not 0).
fn align_down(a: u64, align: u64) -> u64 {
    a - a % align
}
