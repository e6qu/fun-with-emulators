//! Address spaces Linux processes share: a process made with `CLONE_VM`
//! and without `CLONE_THREAD` or `CLONE_VFORK` runs in its maker's address
//! space, as gVisor's systrap stubs do, and so does every process made so
//! from it. fwe runs each Linux process in a host process of its own, so
//! such a group is a group of host processes, each with the guest's
//! memory, and its record of it, alike.
//!
//! - **Forming.** The clone that makes the second member shares the
//!   guest's memory as it is then (the native backend's `do_fork`); the
//!   code it prepared is written whole first, so that no member owes
//!   another's pages writes ([`crate::lazycode::settle`]).
//! - **Changing.** A call that changes the address space ([`changes_memory`],
//!   and a stack's growth or a file view's first write) runs under the
//!   group's lock ([`lock`]), taken before the call looks at the address
//!   space. Once it is made, the caller sends every other member the state
//!   of each range it touched ([`Change`]): the mappings the record holds
//!   there, fwe's sets of ranges, the break and what code runs by
//!   translation. The member makes its own range so ([`crate::mm::adopt`]):
//!   its memory there is the caller's, shared (the backend maps it from the
//!   caller's task), and its record the caller's. The call returns once
//!   every member has.
//! - **Code.** Code a member maps after the group formed runs by
//!   translation, as a JIT's does: preparing it in place would write each
//!   member's stubs into the one memory.
//! - **Leaving.** `execve` and the end of a member take it out; a fork
//!   child of a member is a process of its own, its memory a copy, and a
//!   vfork child of a member a member until it execs or exits.

use crate::maps::{Area, HeldFile};
use crate::mm::Brk;
use crate::vmas::Piece;
use fwe_abi::nr;
use std::cell::Cell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Locks: address spaces shared at once by fwe's processes.
const SLOTS: usize = 64;
/// The table's size ([`crate::procstore::Area::MmGroups`]).
pub(crate) const LOCK_BYTES: usize = crate::keylock::bytes(SLOTS);

/// The group this process's address space is shared with: 0 when it is
/// its own.
static GROUP: AtomicU64 = AtomicU64::new(0);

/// The group this process's address space is shared with, 0 if none.
pub fn group() -> u64 {
    GROUP.load(Ordering::Acquire)
}

/// This process is in group `id` (0: none) from now on.
pub fn set_group(id: u64) {
    GROUP.store(id, Ordering::Release);
    if id == 0 {
        // No group's break is this process's any more.
        BRK.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

/// A name for a new group, no other group's, and none of a process's or
/// a memory object's as futexes are keyed (bit 62 set, bit 63 clear).
pub fn new_group() -> u64 {
    crate::shared::unique() & !(1 << 63) | 1 << 62
}

thread_local! {
    /// This thread holds its group's lock ([`lock`]).
    static HOLDING: Cell<bool> = const { Cell::new(false) };
}

/// The group's lock, held until dropped.
#[must_use = "dropped at once, it lets go at once"]
pub struct Held {
    _lock: crate::keylock::Held,
    /// Its place in the lock order, let go after the lock.
    _rank: crate::lockrank::Ranked,
}

impl Drop for Held {
    fn drop(&mut self) {
        // What was changed under the lock and not yet passed on goes now,
        // while the lock is still held.
        if let Some(f) = ON_RELEASE.get() {
            f();
        }
        HOLDING.set(false);
    }
}

/// Called as the group's lock is let go, still held ([`on_release`]).
static ON_RELEASE: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

/// Have `f` called each time this process lets its group's lock go, with
/// the lock still held: the backend passes on what it changed under it
/// and has not yet passed on. `f` MUST NOT take a lock that a holder of
/// the group's lock can hold while it lets it go (the kernel's).
pub fn on_release(f: fn()) {
    let _ = ON_RELEASE.set(f);
}

/// Whether this thread holds its group's lock ([`lock`]).
pub fn holding() -> bool {
    HOLDING.get()
}

impl Held {
    /// In a fork child, which inherited the lock its parent holds: the
    /// parent's still, never let go here, and none of the child's locks
    /// held ([`crate::keylock::Held::leave_held`]).
    pub fn forget_in_child(self) {
        let held = std::mem::ManuallyDrop::new(self);
        HOLDING.set(false);
        // SAFETY: [ptr] the lock and its rank are each read out of `held` once;
        // `held` itself is never dropped or used again.
        unsafe { std::ptr::read(&held._lock) }.leave_held();
        // SAFETY: [ptr] as above.
        drop(unsafe { std::ptr::read(&held._rank) });
    }
}

/// Take the lock of this process's group, waiting for it (a change of the
/// address space waits as Linux's `mmap_lock` makes it wait, whatever
/// signal comes): `None` if the process is in no group or this thread
/// holds the lock already.
pub fn lock() -> Option<Held> {
    let g = group();
    if g == 0 || HOLDING.get() {
        return None;
    }
    // The order checked before the lock is waited for.
    let rank = crate::lockrank::take(crate::lockrank::Rank::Group);
    let l = crate::keylock::lock_always(crate::procstore::Area::MmGroups, (g, 0));
    HOLDING.set(true);
    Some(Held { _lock: l, _rank: rank })
}

/// Whether call `n` with arguments `a` can change the address space: what
/// a member makes under its group's lock and passes on
/// ([`crate::Kernel`]'s dispatch).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn changes_memory(n: u64, a: &[u64; 6]) -> bool {
    if n == nr::PRCTL {
        return a[0] == fwe_abi::prctl::PR_SET_VMA || a[0] == crate::prmm::PR_SET_MM;
    }
    matches!(
        n,
        nr::MMAP
            | nr::MUNMAP
            | nr::MPROTECT
            | nr::PKEY_MPROTECT
            | nr::MREMAP
            | nr::MADVISE
            | nr::BRK
            | nr::MLOCK
            | nr::MLOCK2
            | nr::MUNLOCK
            | nr::MLOCKALL
            | nr::MUNLOCKALL
            | nr::MSEAL
            | nr::REMAP_FILE_PAGES
            | nr::SHMAT
            | nr::SHMDT
            | nr::IO_SETUP
            | nr::IO_DESTROY
    )
}

/// What a change touched, each including what the ones before it say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// The record and fwe's sets alone (a lock, a name, a seal, advice).
    Records = 0,
    /// The host protections too (`mprotect`, a guard).
    Protections = 1,
    /// The memory itself: mapped, unmapped, replaced or moved.
    Memory = 2,
}

/// The state of a range of the address space, `[start, end)` (guest
/// addresses), as the member that changed it has it: what the others make
/// theirs ([`crate::mm::adopt`]).
#[derive(Debug, Clone)]
pub struct Change {
    pub kind: Kind,
    pub start: u64,
    pub end: u64,
    /// The record's mappings there.
    pub areas: Vec<Piece<Area>>,
    /// fwe's sets of ranges, each within the range ([`crate::mm`]'s
    /// `Ranges`, in its order), at the addresses each set keeps.
    pub(crate) sets: Vec<Vec<(u64, u64)>>,
    /// The break, its reservation, and whether new mappings are locked:
    /// the address space's own, whatever the range.
    pub brk: Brk,
    pub reservation: (u64, u64),
    pub lock_future: bool,
    /// Host ranges in it whose code runs by translation.
    pub code: Vec<(u64, u64)>,
}

impl Change {
    /// The guest memory in it, as `(start, end)` host ranges: what a member
    /// maps from the one that sent it.
    pub fn guest(&self) -> &[(u64, u64)] {
        &self.sets[0]
    }

    /// `changes` as bytes, and the files their mappings hold (which travel
    /// beside the bytes, as descriptors).
    pub fn encode(changes: &[Change]) -> (Vec<u8>, Vec<HeldFile>) {
        let mut e = crate::snapshot::Enc::new();
        let mut held = Vec::new();
        e.u64(changes.len() as u64);
        for c in changes {
            c.encode_into(&mut e, &mut held);
        }
        (e.into_bytes(), held)
    }

    /// The changes [`Change::encode`] wrote, their files `files` (in their
    /// order there; `None` for one that did not arrive).
    pub fn decode(bytes: &[u8], files: &[Option<HeldFile>]) -> Result<Vec<Change>, String> {
        let mut d = crate::snapshot::Dec::new(bytes);
        let n = d.count(1 + 8 * 7 + 1 + 16);
        let changes = (0..n).map(|_| Change::decode_from(&mut d, files)).collect();
        d.finish()?;
        Ok(changes)
    }

    fn encode_into(&self, e: &mut crate::snapshot::Enc, held: &mut Vec<HeldFile>) {
        e.u8(self.kind as u8);
        for v in [self.start, self.end, self.brk.start, self.brk.current, self.brk.limit] {
            e.u64(v);
        }
        e.u64(self.reservation.0);
        e.u64(self.reservation.1);
        e.bool(self.lock_future);
        e.u64(self.areas.len() as u64);
        for p in &self.areas {
            e.u64(p.start);
            e.u64(p.end);
            p.value.encode(e, Some(held));
        }
        e.u64(self.sets.len() as u64);
        for set in self.sets.iter().chain([&self.code]) {
            e.u64(set.len() as u64);
            for &(s, end) in set {
                e.u64(s);
                e.u64(end);
            }
        }
    }

    fn decode_from(d: &mut crate::snapshot::Dec, files: &[Option<HeldFile>]) -> Change {
        let kind = match d.u8() {
            0 => Kind::Records,
            1 => Kind::Protections,
            _ => Kind::Memory,
        };
        let (start, end) = (d.u64(), d.u64());
        let brk = Brk { start: d.u64(), current: d.u64(), limit: d.u64() };
        let reservation = (d.u64(), d.u64());
        let lock_future = d.bool();
        let n = d.count(16 + 45);
        let mut areas = Vec::with_capacity(n);
        for _ in 0..n {
            let (s, e) = (d.u64(), d.u64());
            areas.push(Piece { start: s, end: e, value: Area::decode(d, files) });
        }
        let sets_n = d.count(8);
        let mut sets = Vec::with_capacity(sets_n + 1);
        for _ in 0..=sets_n {
            let k = d.count(16);
            sets.push((0..k).map(|_| (d.u64(), d.u64())).collect());
        }
        let code = sets.pop().unwrap_or_default();
        Change { kind, start, end, areas, sets, brk, reservation, lock_future, code }
    }
}

/// The break another member left, for this process's next call to take
/// ([`take_brk`]).
// fork: taken by the group's helper only while a member holds the group's lock, which the forker holds.
static BRK: Mutex<Option<Brk>> = Mutex::new(None);

/// Another member left the break so.
pub(crate) fn set_brk(b: Brk) {
    *BRK.lock().unwrap_or_else(|e| e.into_inner()) = Some(b);
}

/// The break another member left since this process last looked.
pub(crate) fn take_brk() -> Option<Brk> {
    BRK.lock().unwrap_or_else(|e| e.into_inner()).take()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maps::{Name, Object};

    /// A change comes back as it was sent, its files beside it.
    #[test]
    fn a_change_is_carried_whole() {
        let area = |prot, name| Area {
            prot,
            shared: true,
            locked: false,
            noexec: false,
            nowrite: true,
            sealed: false,
            object: Object { name, dev: 3, ino: 9, open: 5, offset: 0x2000, held: None },
            label: Some(b"[anon:x]".as_slice().into()),
        };
        let file: std::fs::File = tempfile_in_target();
        let held = HeldFile(std::sync::Arc::new(file.into()));
        let mut with_file = area(1, Name::Path(b"/memfd:m (deleted)".as_slice().into()));
        with_file.object.held = Some(held.clone());
        let c = Change {
            kind: Kind::Protections,
            start: 0x10_0000,
            end: 0x20_0000,
            areas: vec![
                Piece { start: 0x10_0000, end: 0x14_0000, value: area(3, Name::Anonymous) },
                Piece { start: 0x18_0000, end: 0x20_0000, value: with_file },
            ],
            sets: vec![vec![(0x10_0000, 0x14_0000), (0x18_0000, 0x20_0000)], vec![], vec![(1, 2)]],
            brk: Brk { start: 5, current: 6, limit: 7 },
            reservation: (5, 7),
            lock_future: true,
            code: vec![(0x18_0000, 0x19_0000)],
        };
        let (bytes, files) = Change::encode(&[c.clone(), c.clone()]);
        assert_eq!(files.len(), 2);
        let all = Change::decode(&bytes, &[Some(held.clone()), Some(held)]).expect("decoded");
        assert_eq!(all.len(), 2);
        let back = all[1].clone();
        assert_eq!(back.areas, c.areas);
        assert_eq!(
            (back.start, back.end, back.brk, back.reservation),
            (c.start, c.end, c.brk, c.reservation)
        );
        assert_eq!((back.sets, back.code, back.lock_future), (c.sets, c.code, true));
        assert_eq!(back.kind, Kind::Protections);
        assert!(back.areas[1].value.object.held.is_some());
        assert!(Change::decode(&bytes[..bytes.len() - 1], &[]).is_err());
    }

    /// A group's name keys its private futexes apart from every process's
    /// (a pid) and every memory object's (bit 63), and from other groups'.
    #[test]
    fn a_group_is_named_apart_from_processes_and_objects() {
        let (a, b) = (new_group(), new_group());
        assert_ne!(a, b);
        for g in [a, b] {
            assert_eq!(g >> 62, 1, "{g:#x}");
        }
    }

    fn tempfile_in_target() -> std::fs::File {
        let path = std::env::temp_dir().join(format!("fwe-mmgroup-{}", std::process::id()));
        let f = std::fs::File::create(&path).expect("made");
        let _ = std::fs::remove_file(&path);
        f
    }
}
