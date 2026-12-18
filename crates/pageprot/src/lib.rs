//! The protection the host gives a 16 KiB host page that holds four of a
//! program's 4 KiB pages (its parts), as fwe's 4 KiB page mode keeps them
//! (`crates/native/src/small.rs`): what every part allows, and none at all
//! for a page of read-only and writable parts that an exclusive store was
//! made to. The host never runs a guest page (code runs by translation),
//! so a host page is at most readable and writable.
//!
//! The code is in the part of Rust that Aeneas translates to Lean (a
//! fixed array, no loops, closures, iterators or allocation), and
//! the Lean proofs in `verify/lean/Fwe/Pageprot` are of its translation
//! (`tools/check-lean.sh`): a host page never allows what one of its parts
//! does not; one whose parts agree has their protection; it is
//! inaccessible only where [`exclusive`] says it can be made so, and that
//! mark changes nothing for any other page.
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this crate's documentation are to be interpreted as
//! described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they
//! appear in all capitals.

#![no_std]

/// Linux's `PROT_READ`.
pub const PROT_READ: u64 = 1;
/// Linux's `PROT_WRITE`.
pub const PROT_WRITE: u64 = 2;
/// Linux's `PROT_EXEC`.
pub const PROT_EXEC: u64 = 4;

/// The host's `PROT_READ` (macOS's, as Linux's).
pub const HOST_READ: u32 = 1;
/// The host's `PROT_WRITE`.
pub const HOST_WRITE: u32 = 2;

/// The host's protection for a part with Linux protections `prot` (`None`:
/// unmapped, no access): readable where the program can read, write or
/// run it, writable where it can write it, never executable.
pub fn host_prot(prot: Option<u64>) -> u32 {
    match prot {
        None => 0,
        Some(p) => {
            let mut h = 0;
            if p & (PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
                h |= HOST_READ;
            }
            if p & PROT_WRITE != 0 {
                h |= HOST_WRITE;
            }
            h
        }
    }
}

/// Whether part `p` is writable on the host.
fn writable(p: Option<u64>) -> bool {
    host_prot(p) & HOST_WRITE != 0
}

/// Whether the parts are of read-only and writable ones: some writable on
/// the host, and not all.
pub fn split(parts: &[Option<u64>; 4]) -> bool {
    let any = writable(parts[0]) || writable(parts[1]) || writable(parts[2]) || writable(parts[3]);
    let all = writable(parts[0]) && writable(parts[1]) && writable(parts[2]) && writable(parts[3]);
    any && !all
}

/// Whether parts `a` and `b` are mapped alike: both unmapped, or both
/// with the same protections.
// (Matched, not `is_none`, as Aeneas translates the match.)
#[allow(clippy::redundant_pattern_matching)]
fn same(a: Option<u64>, b: Option<u64>) -> bool {
    match a {
        None => match b {
            None => true,
            Some(_) => false,
        },
        Some(x) => match b {
            None => false,
            Some(y) => x == y,
        },
    }
}

/// Whether a part's protections or mapping set it apart from the first's,
/// so that some accesses to the page are completed by fwe.
pub fn mixed(parts: &[Option<u64>; 4]) -> bool {
    !same(parts[1], parts[0]) || !same(parts[2], parts[0]) || !same(parts[3], parts[0])
}

/// The host page's protection, of its parts `parts` (each one's Linux
/// protections, `None` unmapped), an exclusive store made to it or not
/// (`exclusive`): the parts' own where all are mapped alike; else what
/// every part allows, none at all for parts read-only and writable that
/// an exclusive store was made to.
pub fn page_prot(parts: &[Option<u64>; 4], exclusive: bool) -> u32 {
    if !mixed(parts) {
        return host_prot(parts[0]);
    }
    if exclusive && split(parts) {
        return 0;
    }
    host_prot(parts[0]) & host_prot(parts[1]) & host_prot(parts[2]) & host_prot(parts[3])
}

/// Whether an exclusive store's fault in a host page of parts `parts`
/// makes it inaccessible: one of read-only and writable parts, which the
/// host reads, where the exclusive load the store pairs with ran on the
/// host unseen. Then the store fails, as one can at any time, and the
/// program's next try's exclusive load faults too, both completed by fwe.
pub fn exclusive(parts: &[Option<u64>; 4]) -> bool {
    split(parts) && page_prot(parts, false) == HOST_READ
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: Option<u64> = Some(PROT_READ);
    const RW: Option<u64> = Some(PROT_READ | PROT_WRITE);
    const RX: Option<u64> = Some(PROT_READ | PROT_EXEC);

    #[test]
    fn a_host_page_takes_what_every_part_allows() {
        assert_eq!(page_prot(&[RW; 4], false), HOST_READ | HOST_WRITE);
        assert_eq!(page_prot(&[R, RW, RW, RW], false), HOST_READ);
        assert_eq!(page_prot(&[R, RX, R, R], false), HOST_READ);
        assert_eq!(page_prot(&[R, R, R, None], false), 0);
        assert_eq!(page_prot(&[None; 4], false), 0);
    }

    /// Only a page of read-only and writable parts is made inaccessible
    /// by an exclusive store: one whose parts are all read-only (a
    /// neighbour of a mixed page, faulting for a store it refuses), or
    /// read-only and executable, is not.
    #[test]
    fn only_read_only_and_writable_parts_are_held_for_an_exclusive_store() {
        assert!(exclusive(&[R, RW, RW, RW]));
        assert_eq!(page_prot(&[R, RW, RW, RW], true), 0);
        assert!(!exclusive(&[R; 4]));
        assert!(!exclusive(&[R, RX, R, R]));
        assert!(!exclusive(&[RW, RW, RW, None]));
        assert_eq!(page_prot(&[R, RX, R, R], true), HOST_READ);
    }
}
