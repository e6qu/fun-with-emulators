//! Memory every fwe process of the user can map, holding one filesystem's
//! metadata ([`super`]): a POSIX shared memory object of its own, sized
//! once to [`SIZE`] bytes, of which the host gives memory only to the pages
//! written. What is in it is found by offsets from its start (each process
//! maps it where the host places it), taken from and given back to an
//! allocator in it ([`Mem::alloc`], [`Mem::free`]).
//!
//! One lock ([`Arena::lock`]) guards it all: a reader holds it too. The
//! lock names its holder's pid, and is taken over from a holder that died
//! holding it; a change is marked in progress while the lock is held, so
//! the one that takes it over knows the holder might have left a change half
//! made ([`Mem::repairs`]).
//!
//! A change is undone whole when its holder dies partway (the host's
//! `SIGKILL`, which no lock defers): before it overwrites any of what the
//! arena held as it began, it keeps the bytes in the arena's journal (its
//! last [`JOURNAL_BYTES`]), and it empties the journal only once the
//! change is made. One that takes the lock over half made puts each kept
//! range back, last first, so the arena is as it was before the change. What
//! a change writes into memory it took ([`Mem::alloc`]) from what was free
//! as it began needs no keeping; memory a change gives back to the host (a
//! large allocation's pages) goes once the change is made, so an undone
//! change finds it there. See `verify/tla/ArenaRecovery.tla`.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};

/// The bytes an arena can hold: metadata only (file data is in objects of
/// its own, [`super::data`]).
pub const SIZE: usize = 1 << 32;

/// The words the owner of an arena keeps at fixed places ([`Mem::root`]).
pub const ROOTS: usize = 64;

/// The journal's size: the last bytes of the arena, which the allocator
/// never gives out. A change keeps at most this much of what it
/// overwrites.
pub const JOURNAL_BYTES: u64 = 64 << 20;

/// Where the journal starts.
const JOURNAL: u64 = SIZE as u64 - JOURNAL_BYTES;

/// Small sizes, each a power of two: from 16 bytes up to 1 MiB.
const SMALLEST: u32 = 4;
const CLASSES: usize = 17;
const LARGEST_SMALL: u64 = 1 << (SMALLEST as usize + CLASSES - 1);

const PAGE: u64 = 16384;

/// What an arena begins with: it was made ([`MAGIC`]), its lock, its
/// change mark, where the allocator has not given out yet, its free lists
/// and its owner's roots.
#[repr(C)]
struct Header {
    magic: AtomicU64,
    lock: AtomicU32,
    changing: AtomicU32,
    /// Bumped as what processes wait for changes (a file lock let go), for
    /// them to wait on ([`Arena::changes`]).
    changes: AtomicU32,
    _pad: u32,
    bump: AtomicU64,
    free: [AtomicU64; CLASSES],
    /// Free runs of whole pages, by address: each holds the next run's
    /// offset and its own length in pages.
    runs: AtomicU64,
    /// The bytes of the journal the change under way has filled.
    journal: AtomicU64,
    roots: [AtomicU64; ROOTS],
}

const MAGIC: u64 = u64::from_le_bytes(*b"fwefsar4");

/// Where the allocator starts: past the header, on a page.
const START: u64 = PAGE;

/// A mapped arena.
pub struct Arena {
    base: usize,
    /// The mapping `base` is in, let go with the arena.
    _mapped: crate::host::Guarded,
}

/// The host name of arena `id`.
fn name(id: u64) -> std::ffi::CString {
    // (macOS allows names of 31 bytes: "/fwe" and a uid, "a", 16 digits.)
    let n = format!("/fwe{}a{id:x}", crate::host::euid());
    std::ffi::CString::new(n).expect("a name without NUL")
}

impl Arena {
    /// Arena `id`, made (empty) if `make` and it is not there: `ENOENT`
    /// if not and it is not.
    pub fn open(id: u64, make: bool) -> Result<Arena, i32> {
        let name = name(id);
        let last = || crate::host::errno_to_linux(crate::host::last_errno());
        let flags = libc::O_RDWR | if make { libc::O_CREAT } else { 0 };
        // SAFETY: [ffi] a NUL-terminated name. (No `O_CLOEXEC`: macOS 26
        // refuses it; the descriptor is closed below.)
        let fd = unsafe { libc::shm_open(name.as_ptr(), flags, 0o600 as libc::c_uint) };
        if fd < 0 {
            return Err(last());
        }
        // SAFETY: [ffi] the descriptor just opened, owned from here on.
        let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
        let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
        // Its size is set once: refused if it was made already, or while
        // another process making it at once sizes it, which `sized` waits
        // for.
        crate::host::sys::ftruncate(raw, SIZE as libc::off_t);
        let st = crate::procstore::sized(raw, SIZE).ok_or_else(last)?;
        if st.st_uid != crate::host::euid() {
            return Err(fwe_abi::errno::EACCES);
        }
        if (st.st_size as usize) < SIZE {
            eprintln!("fwe: a store's arena {name:?} is {} bytes, not {SIZE}", st.st_size);
            return Err(fwe_abi::errno::EIO);
        }
        // Between guards: files every fwe process shares, which a stack
        // overflowing beside them cannot reach.
        let mapped =
            crate::host::map_shared_guarded(raw, SIZE).map_err(crate::host::errno_to_linux)?;
        drop(fd);
        let a = Arena { base: mapped.addr(), _mapped: mapped };
        let h = a.header();
        // The first to get here sets it up; another waits under the lock.
        {
            let (_held, _) = crate::procstore::hold_word(a.static_word(&h.lock));
            if h.magic.load(SeqCst) != MAGIC {
                // New, or another layout's: begun afresh, all of it.
                h.changing.store(0, SeqCst);
                h.changes.store(0, SeqCst);
                h.bump.store(START, SeqCst);
                for w in h.free.iter().chain(h.roots.iter()).chain([&h.runs, &h.journal]) {
                    w.store(0, SeqCst);
                }
                h.magic.store(MAGIC, SeqCst);
            }
        }
        Ok(a)
    }

    /// Arena `id` goes: its name at once, its memory once no process maps
    /// it.
    pub fn remove(id: u64) {
        // SAFETY: [ffi] a NUL-terminated name of fwe's own object.
        unsafe { libc::shm_unlink(name(id).as_ptr()) };
    }

    fn header(&self) -> &Header {
        // SAFETY: [shared] the mapping starts with the header, all atomics.
        unsafe { &*(self.base as *const Header) }
    }

    /// `w`, a word of this arena's mapping, as the procstore lock wants
    /// it: the mapping lives while `self` does, which callers keep for the
    /// lock's life.
    fn static_word(&self, w: &AtomicU32) -> &'static AtomicU32 {
        // SAFETY: [shared] the mapping outlives every lock taken through `self`
        // (held only within a `Mem` borrowing `self`).
        unsafe { &*(w as *const AtomicU32) }
    }

    /// The word waiters on the arena's changes sleep on: bumped, and its
    /// waiters woken, by [`Mem::changed`].
    pub fn changes(&self) -> &AtomicU32 {
        &self.header().changes
    }

    /// The arena to read and change, for this process alone, while the
    /// result lives.
    pub fn lock(&self) -> Mem<'_> {
        let h = self.header();
        // A thread that holds it already would wait for itself for ever.
        let me = self.header() as *const Header as usize;
        LOCKED.with(|l| {
            let mut l = l.borrow_mut();
            assert!(!l.contains(&me), "a store's arena locked twice by one thread");
            l.push(me);
        });
        let (held, taken_over) = crate::procstore::hold_word(self.static_word(&h.lock));
        let half_made = taken_over && h.changing.load(SeqCst) != 0;
        if half_made {
            self.undo();
        }
        h.changing.store(1, SeqCst);
        Mem {
            arena: self,
            _held: held,
            half_made,
            fresh: Vec::new(),
            freed: Vec::new(),
            give_back: Vec::new(),
        }
    }

    /// The bytes at `off`, of the arena's mapping (its header too).
    fn raw(&self, off: u64) -> *mut u8 {
        (self.base + off as usize) as *mut u8
    }

    /// Put back what the journal keeps, last first, and empty it: the
    /// change a holder that died left half made, undone.
    fn undo(&self) {
        let h = self.header();
        let filled = h.journal.load(SeqCst).min(JOURNAL_BYTES);
        let mut kept = Vec::new();
        let mut at = 0;
        while at + 16 <= filled {
            let word = |o: u64| {
                let mut b = [0u8; 8];
                // SAFETY: [shared] inside the journal, under the lock.
                unsafe { std::ptr::copy_nonoverlapping(self.raw(JOURNAL + o), b.as_mut_ptr(), 8) };
                u64::from_le_bytes(b)
            };
            let (off, len) = (word(at), word(at + 8));
            let next = at + 16 + len.next_multiple_of(8);
            if next > filled || off.saturating_add(len) > JOURNAL {
                break;
            }
            kept.push((off, len, at + 16));
            at = next;
        }
        for &(off, len, from) in kept.iter().rev() {
            // SAFETY: [shared] a range of the arena below the journal, and
            // its copy in the journal, under the lock.
            unsafe {
                std::ptr::copy_nonoverlapping(self.raw(JOURNAL + from), self.raw(off), len as usize)
            };
        }
        h.journal.store(0, SeqCst);
    }
}

/// An arena held ([`Arena::lock`]).
pub struct Mem<'a> {
    arena: &'a Arena,
    _held: crate::procstore::Held,
    half_made: bool,
    /// What this change took from what was free as it began: written with
    /// nothing kept.
    fresh: Vec<(u64, u64)>,
    /// What this change gave back: taken again, still kept when written.
    freed: Vec<(u64, u64)>,
    /// Large allocations this change gave back, whose pages go back to the
    /// host once it is made (those still free then).
    give_back: Vec<(u64, u64)>,
}

impl Drop for Mem<'_> {
    fn drop(&mut self) {
        let h = self.arena.header();
        // The change made: nothing to undo, then the mark cleared, then the
        // pages given back (still under the lock).
        h.journal.store(0, SeqCst);
        h.changing.store(0, SeqCst);
        // Of what it gave back, the pages still free: in a run, but for the
        // run's first page, which holds the run's own words (the next run,
        // its length). Pages taken again by the same change, and the words
        // of a run written after it was given back, stay as they are.
        if !self.give_back.is_empty() {
            let mut at = h.runs.load(SeqCst);
            while at != 0 {
                let (next, len) = (self.u64_at(at), self.u64_at(at + 8));
                let (first, end) = (at + PAGE, at + len * PAGE);
                for &(off, size) in &self.give_back {
                    let (from, to) = (first.max(off), end.min(off + size));
                    if from < to {
                        // SAFETY: [shared] whole pages of the mapping, in a
                        // free run and none of its words.
                        unsafe {
                            super::data::give_back(
                                self.arena.raw(from).cast(),
                                (to - from) as usize,
                            )
                        };
                    }
                }
                at = next;
            }
        }
        let me = h as *const Header as usize;
        LOCKED.with(|l| l.borrow_mut().retain(|&a| a != me));
    }
}

thread_local! {
    /// The arenas this thread holds ([`Arena::lock`]), by their header's
    /// address.
    static LOCKED: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl Mem<'_> {
    /// Whether the lock was taken over from a holder that died changing
    /// the arena: its change undone ([`Arena::lock`]), what the arena keeps
    /// that can be made again from the rest is to be made again.
    pub fn repairs(&self) -> bool {
        self.half_made
    }

    /// The `len` bytes at `off`, about to be overwritten, kept in the
    /// journal first, unless this change took them from what was free.
    fn keep(&mut self, off: u64, len: usize) {
        let end = off + len as u64;
        if self.fresh.iter().any(|&(a, b)| a <= off && end <= b) {
            return;
        }
        let h = self.arena.header();
        let at = h.journal.load(SeqCst);
        let size = 16 + (len as u64).next_multiple_of(8);
        assert!(at + size <= JOURNAL_BYTES, "a change of a store's arena past its journal");
        let entry = JOURNAL + at;
        // SAFETY: [shared] the entry inside the journal, the range inside the
        // arena, under the lock; the journal's count follows them.
        unsafe {
            std::ptr::copy_nonoverlapping(off.to_le_bytes().as_ptr(), self.arena.raw(entry), 8);
            std::ptr::copy_nonoverlapping(
                (len as u64).to_le_bytes().as_ptr(),
                self.arena.raw(entry + 8),
                8,
            );
            std::ptr::copy_nonoverlapping(self.arena.raw(off), self.arena.raw(entry + 16), len);
        }
        h.journal.store(at + size, SeqCst);
    }

    /// Header word `w`, about to change, kept in the journal.
    fn keep_word(&mut self, w: &AtomicU64) {
        let off = (w as *const AtomicU64 as usize - self.arena.base) as u64;
        self.keep(off, 8);
    }

    /// What waiters on the arena wait for changed: they are woken (once
    /// the lock is let go, they look again).
    pub fn changed(&mut self) {
        let w = &self.arena.header().changes;
        w.fetch_add(1, SeqCst);
        crate::filestore::wait::wake_all(w);
    }

    /// Owner word `i`.
    pub fn root(&self, i: usize) -> u64 {
        self.arena.header().roots[i].load(SeqCst)
    }

    pub fn set_root(&mut self, i: usize, v: u64) {
        let h = self.arena.header();
        self.keep_word(&h.roots[i]);
        h.roots[i].store(v, SeqCst);
    }

    /// `len` bytes at `off`.
    pub fn bytes(&self, off: u64, len: usize) -> &[u8] {
        assert!(off >= START && off as usize + len <= SIZE, "arena bytes {off:#x}+{len}");
        // SAFETY: [shared] inside the mapping, read under the arena's lock.
        unsafe { std::slice::from_raw_parts((self.arena.base + off as usize) as *const u8, len) }
    }

    /// `len` bytes at `off`, to write: what they held kept first.
    pub fn bytes_mut(&mut self, off: u64, len: usize) -> &mut [u8] {
        assert!(off >= START && off + len as u64 <= JOURNAL, "arena bytes {off:#x}+{len}");
        self.keep(off, len);
        // SAFETY: [shared] inside the mapping, written under the arena's lock
        // by this process alone; `&mut self` keeps other borrows out.
        unsafe { std::slice::from_raw_parts_mut((self.arena.base + off as usize) as *mut u8, len) }
    }

    pub fn u64_at(&self, off: u64) -> u64 {
        u64::from_le_bytes(self.bytes(off, 8).try_into().expect("8 bytes"))
    }

    pub fn set_u64(&mut self, off: u64, v: u64) {
        self.bytes_mut(off, 8).copy_from_slice(&v.to_le_bytes());
    }

    /// `n` bytes of zeroes: their offset. `ENOSPC` once the arena is full.
    pub fn alloc(&mut self, n: usize) -> Result<u64, i32> {
        let size = rounded(n);
        let h = self.arena.header();
        let off = if size <= LARGEST_SMALL {
            let list = &h.free[class(size)];
            match list.load(SeqCst) {
                0 => self.bump(size, size.min(PAGE))?,
                head => {
                    let next = self.u64_at(head);
                    self.keep_word(list);
                    list.store(next, SeqCst);
                    head
                }
            }
        } else {
            match self.take_run(size / PAGE) {
                Some(off) => off,
                None => self.bump(size, PAGE)?,
            }
        };
        let end = off + size;
        if !self.freed.iter().any(|&(a, b)| a < end && off < b) {
            self.fresh.push((off, end));
        }
        self.bytes_mut(off, size as usize).fill(0);
        Ok(off)
    }

    /// Give back the `n` bytes at `off` ([`Mem::alloc`]'s).
    pub fn free(&mut self, off: u64, n: usize) {
        if off == 0 {
            return;
        }
        let size = rounded(n);
        self.fresh.retain(|&(a, b)| b <= off || off + size <= a);
        self.freed.push((off, off + size));
        if size <= LARGEST_SMALL {
            let list = &self.arena.header().free[class(size)];
            let head = list.load(SeqCst);
            self.set_u64(off, head);
            self.keep_word(list);
            list.store(off, SeqCst);
        } else {
            // Its memory goes back to the host until taken again, once the
            // change is made ([`Mem`]'s drop).
            self.give_back.push((off, size));
            self.give_run(off, size / PAGE);
        }
    }

    /// The `n` bytes at `off` made `m` long, what they held kept (the rest
    /// zeroes): where they are now.
    pub fn realloc(&mut self, off: u64, n: usize, m: usize) -> Result<u64, i32> {
        if off != 0 && rounded(n) == rounded(m) {
            if m < n {
                self.bytes_mut(off + m as u64, n - m).fill(0);
            }
            return Ok(off);
        }
        let new = self.alloc(m)?;
        if off != 0 {
            let keep = n.min(m);
            let old = self.bytes(off, keep).to_vec();
            self.bytes_mut(new, keep).copy_from_slice(&old);
            self.free(off, n);
        }
        Ok(new)
    }

    fn bump(&mut self, size: u64, align: u64) -> Result<u64, i32> {
        let h = self.arena.header();
        let at = h.bump.load(SeqCst).next_multiple_of(align);
        if at + size > JOURNAL {
            return Err(fwe_abi::errno::ENOSPC);
        }
        self.keep_word(&h.bump);
        h.bump.store(at + size, SeqCst);
        Ok(at)
    }

    /// A free run of `pages` pages, the first that is long enough (the
    /// rest of it left free).
    fn take_run(&mut self, pages: u64) -> Option<u64> {
        let h = self.arena.header();
        let mut prev: Option<u64> = None;
        let mut at = h.runs.load(SeqCst);
        while at != 0 {
            let (next, len) = (self.u64_at(at), self.u64_at(at + 8));
            if len >= pages {
                let rest = len - pages;
                let after = if rest > 0 {
                    let r = at + pages * PAGE;
                    self.set_u64(r, next);
                    self.set_u64(r + 8, rest);
                    r
                } else {
                    next
                };
                match prev {
                    Some(p) => self.set_u64(p, after),
                    None => {
                        self.keep_word(&h.runs);
                        h.runs.store(after, SeqCst);
                    }
                }
                return Some(at);
            }
            prev = Some(at);
            at = next;
        }
        None
    }

    /// Run `off` of `pages` pages is free: kept in address order, joined
    /// with the runs it touches.
    fn give_run(&mut self, off: u64, pages: u64) {
        let h = self.arena.header();
        let mut prev: Option<u64> = None;
        let mut at = h.runs.load(SeqCst);
        while at != 0 && at < off {
            prev = Some(at);
            at = self.u64_at(at);
        }
        // Joined with the next run if it starts where this ends.
        let (mut next, mut len) = (at, pages);
        if at != 0 && off + pages * PAGE == at {
            next = self.u64_at(at);
            len += self.u64_at(at + 8);
        }
        // And with the previous if it ends where this starts.
        if let Some(p) = prev {
            let plen = self.u64_at(p + 8);
            if p + plen * PAGE == off {
                self.set_u64(p, next);
                self.set_u64(p + 8, plen + len);
                return;
            }
            self.set_u64(p, off);
        } else {
            self.keep_word(&h.runs);
            h.runs.store(off, SeqCst);
        }
        self.set_u64(off, next);
        self.set_u64(off + 8, len);
    }
}

/// The size an allocation of `n` bytes takes: a power of two up to 1 MiB,
/// whole pages past it.
fn rounded(n: usize) -> u64 {
    let n = (n as u64).max(1 << SMALLEST);
    if n <= LARGEST_SMALL { n.next_power_of_two() } else { n.next_multiple_of(PAGE) }
}

fn class(size: u64) -> usize {
    (size.trailing_zeros() - SMALLEST) as usize
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    fn fresh() -> (u64, Arena) {
        let id = crate::shared::unique();
        Arena::remove(id);
        (id, Arena::open(id, true).expect("made"))
    }

    /// Small and large allocations come back zeroed, are given out again
    /// once freed, and keep their bytes through a reallocation.
    #[test]
    fn allocations_are_reused_and_kept_through_growth() {
        let (id, a) = fresh();
        {
            let mut m = a.lock();
            let x = m.alloc(10).unwrap();
            m.bytes_mut(x, 10).copy_from_slice(b"0123456789");
            let y = m.realloc(x, 10, 100).unwrap();
            assert_eq!(&m.bytes(y, 12)[..10], b"0123456789");
            assert_eq!(&m.bytes(y, 12)[10..], &[0, 0]);
            // The 16 bytes `x` took are given out again.
            assert_eq!(m.alloc(16).unwrap(), x);
            // Large ones, in pages, joined again as they are freed.
            let big = m.alloc(3 << 20).unwrap();
            let big2 = m.alloc(1 << 21).unwrap();
            assert_eq!(big % PAGE, 0);
            m.free(big, 3 << 20);
            m.free(big2, 1 << 21);
            let whole = m.alloc(5 << 20).unwrap();
            assert_eq!(whole, big);
            assert!(m.bytes(whole, 5 << 20).iter().all(|&b| b == 0));
            m.set_root(3, 77);
        }
        // Another mapping of it sees the same.
        let b = Arena::open(id, false).expect("there");
        assert_eq!(b.lock().root(3), 77);
        Arena::remove(id);
        assert!(Arena::open(id, false).is_err());
    }

    /// What a change frees goes back to the host only once the change is
    /// made, and only what is still free then: runs freed apart are each
    /// given out again (their words, in their first page, kept), and a run
    /// taken again by the change that freed it keeps what it wrote there.
    #[test]
    fn runs_given_back_stay_whole_and_taken_again_keep_their_bytes() {
        let (id, a) = fresh();
        let (x, y, z) = {
            let mut m = a.lock();
            let x = m.alloc(2 << 20).unwrap();
            let y = m.alloc(2 << 20).unwrap();
            let z = m.alloc(2 << 20).unwrap();
            m.bytes_mut(y, 4).copy_from_slice(b"keep");
            (x, y, z)
        };
        // Two runs, apart: the first's words lead to the second.
        {
            let mut m = a.lock();
            m.free(x, 2 << 20);
            m.free(z, 2 << 20);
        }
        let bump = a.header().bump.load(SeqCst);
        {
            let mut m = a.lock();
            assert_eq!(m.alloc(2 << 20).unwrap(), x);
            assert_eq!(m.alloc(2 << 20).unwrap(), z);
            assert_eq!(m.bytes(y, 4), b"keep");
        }
        assert_eq!(a.header().bump.load(SeqCst), bump, "both runs given out again");
        // Freed and taken again in one change: what it wrote stays.
        {
            let mut m = a.lock();
            m.free(z, 2 << 20);
            assert_eq!(m.alloc(2 << 20).unwrap(), z);
            m.bytes_mut(z + PAGE * 3, 5).copy_from_slice(b"again");
        }
        assert_eq!(a.lock().bytes(z + PAGE * 3, 5), b"again");
        Arena::remove(id);
    }

    /// A lock its holder died holding is taken over, and the change it was
    /// making is known to be half made.
    #[test]
    fn a_lock_left_by_the_dead_is_taken_over_as_half_made() {
        let (id, a) = fresh();
        assert!(!a.lock().repairs());
        let h = a.header();
        // A holder that is no process, mid-change.
        h.lock.store(i32::MAX as u32, SeqCst);
        h.changing.store(1, SeqCst);
        assert!(a.lock().repairs());
        assert!(!a.lock().repairs());
        Arena::remove(id);
    }

    /// A change its holder died partway through is undone whole by the one
    /// that takes the lock over: what it overwrote (a word, an owner word)
    /// is as it was, and what it took and gave back is free and taken as
    /// before; a change made is kept. (In a process of its own: the test
    /// leaves a lock held, as a holder that died does.)
    #[test]
    fn a_change_left_half_made_is_undone() {
        if !crate::alone::in_own_process(module_path!(), "a_change_left_half_made_is_undone") {
            return;
        }
        let (id, a) = fresh();
        let kept = {
            let mut m = a.lock();
            let off = m.alloc(16).unwrap();
            m.set_u64(off, 1);
            m.set_root(0, off);
            off
        };
        {
            let mut m = a.lock();
            m.set_u64(kept, 2);
            let other = m.alloc(4 << 20).unwrap();
            m.set_u64(other, 3);
            m.set_root(0, other);
            m.free(kept, 16);
            // The holder dies here: its lock and its mark left as they are
            // (and this thread's note that it holds the arena forgotten, as
            // the thread is gone with it).
            std::mem::forget(m);
            LOCKED.with(|l| l.borrow_mut().clear());
        }
        a.header().lock.store(i32::MAX as u32, SeqCst);
        let mut m = a.lock();
        assert!(m.repairs());
        assert_eq!(m.root(0), kept);
        assert_eq!(m.u64_at(kept), 1);
        // The free lists as they were: the next small allocation is not the
        // word the undone change gave back.
        assert_ne!(m.alloc(16).unwrap(), kept);
        drop(m);
        assert!(!a.lock().repairs());
        assert_eq!(a.lock().u64_at(kept), 1);
        Arena::remove(id);
    }
}
