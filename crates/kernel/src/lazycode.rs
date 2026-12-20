//! Code whose preparation is finished on first use: the instructions a
//! mapping's preparation rewrites in a page (its sites' branches to their
//! stubs, its system calls) are written when the guest first runs code in
//! that page, not when it is mapped. A large library is mostly not run (a
//! `clang --version` runs little of LLVM), and a page written is a page
//! copied: preparing every page as the library is mapped copies most of it.
//!
//! A page with writes owed is kept readable but not executable; the guest's
//! first instruction fetch there faults, the backend's fault handler asks
//! [`fault`], which writes them and gives the page the protections the
//! guest gave it. A read of the page sees the file's own bytes, as it
//! would on Linux. The guest making the page writable has the writes made
//! first ([`protected`]), so that none lands on what the guest wrote.
//!
//! Which pages a run wrote is kept with the code's preparation (the
//! backend's `prepare::keep_hot`): the next start of the same file writes
//! those at once, as it prepares the code, and owes only the rest.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::*};

/// A write owed: where, the word there now, and the word to put there.
pub type Write = (u64, u32, u32);

/// A page with writes owed: the writes, the protections the guest gave
/// the page (host bits), and the code's preparation it is of (an index
/// into [`Pages::origins`]).
struct Owed {
    writes: Vec<Write>,
    prot: i32,
    origin: usize,
}

/// A range of code whose writes are owed: its preparation's key, where it
/// starts, its pages (offsets from the start) written so far, and those
/// its kept preparation lists already (or a parent process will keep).
struct Origin {
    key: Vec<u8>,
    start: u64,
    written: std::collections::BTreeSet<u64>,
    kept: std::collections::BTreeSet<u64>,
}

/// Pages by their host address: those owed writes, and those whose writes
/// were made (a thread that faulted there while another made them runs on).
#[derive(Default)]
struct Pages {
    owed: BTreeMap<u64, Owed>,
    done: std::collections::BTreeSet<u64>,
    origins: Vec<Origin>,
}

static PAGES: crate::firstlock::Mutex<Pages> = crate::firstlock::Mutex::new(Pages {
    owed: BTreeMap::new(),
    done: std::collections::BTreeSet::new(),
    origins: Vec::new(),
});

fn pages() -> std::sync::MutexGuard<'static, Pages> {
    PAGES.lock().unwrap_or_else(|e| e.into_inner())
}

/// The host's page size, which protections are set by.
fn page() -> u64 {
    static PAGE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *PAGE.get_or_init(|| crate::host::sys::sysconf(libc::_SC_PAGESIZE) as u64)
}

/// Owe `writes` to the pages they fall in, which the caller has prepared
/// otherwise; their protections are set once the mapping's are
/// ([`protected`]). They are of the code from `start` whose preparation
/// is kept under `key`; `kept` are the pages that preparation lists
/// already.
pub fn owe(writes: Vec<Write>, key: &[u8], start: u64, kept: &[u64]) {
    let page = page();
    let mut pg = pages();
    let origin = pg.origins.len();
    pg.origins.push(Origin {
        key: key.to_vec(),
        start,
        written: Default::default(),
        kept: kept.iter().copied().collect(),
    });
    for w in writes {
        let p = w.0 & !(page - 1);
        LOW.fetch_min(p, Release);
        HIGH.fetch_max(p + page, Release);
        pg.done.remove(&p);
        pg.owed.entry(p).or_insert(Owed { writes: Vec::new(), prot: 0, origin }).writes.push(w);
    }
}

/// The page of `p` was written: noted for its origin's preparation.
fn note_written(pg: &mut Pages, p: u64, origin: usize) {
    if let Some(o) = pg.origins.get_mut(origin) {
        o.written.insert(p.wrapping_sub(o.start & !(page() - 1)) / page());
    }
}

/// The pages each owing range of code had written that its kept
/// preparation does not list yet, by its preparation's key: page numbers
/// from the range's first page (host pages). For [`crate::prepcache`], as
/// the process ends; they count as kept from then on.
pub fn new_written_pages() -> Vec<(Vec<u8>, Vec<u64>)> {
    // (Pages never taken owe nothing.)
    if !PAGES.taken() {
        return Vec::new();
    }
    taken_written_pages()
}

/// [`new_written_pages`], of pages taken.
#[inline(never)]
fn taken_written_pages() -> Vec<(Vec<u8>, Vec<u64>)> {
    let mut pg = pages();
    let mut out = Vec::new();
    for o in &mut pg.origins {
        let new: Vec<u64> = o.written.difference(&o.kept).copied().collect();
        if !new.is_empty() {
            o.kept.extend(new.iter().copied());
            out.push((o.key.clone(), new));
        }
    }
    out
}

/// The writes owed, for the process's move into a fresh fwe, whose
/// memory holds the same pages ([`load`] there).
pub fn save(e: &mut crate::snapshot::Enc) {
    let pg = pages();
    e.u64(pg.owed.len() as u64);
    for (&p, o) in &pg.owed {
        e.u64(p);
        e.i32(o.prot);
        e.u64(o.origin as u64);
        e.u64(o.writes.len() as u64);
        for &(at, was, now) in &o.writes {
            e.u64(at);
            e.u32(was);
            e.u32(now);
        }
    }
    e.u64(pg.done.len() as u64);
    for &p in &pg.done {
        e.u64(p);
    }
    e.u64(pg.origins.len() as u64);
    for o in &pg.origins {
        e.bytes(&o.key);
        e.u64(o.start);
        for set in [&o.written, &o.kept] {
            e.u64(set.len() as u64);
            for &p in set {
                e.u64(p);
            }
        }
    }
    e.u64(LOW.load(Acquire));
    e.u64(HIGH.load(Acquire));
}

/// In the fresh fwe a move made: the writes [`save`] found owed.
pub fn load(d: &mut crate::snapshot::Dec) {
    let mut pg = pages();
    let n = d.count(28);
    for _ in 0..n {
        let p = d.u64();
        let (prot, origin) = (d.i32(), d.u64() as usize);
        let m = d.count(16);
        let writes = (0..m).map(|_| (d.u64(), d.u32(), d.u32())).collect();
        pg.owed.insert(p, Owed { writes, prot, origin });
    }
    let n = d.count(8);
    for _ in 0..n {
        let p = d.u64();
        pg.done.insert(p);
    }
    let n = d.count(24);
    for _ in 0..n {
        let key = d.bytes();
        let start = d.u64();
        let mut sets = [std::collections::BTreeSet::new(), std::collections::BTreeSet::new()];
        for set in &mut sets {
            let m = d.count(8);
            set.extend((0..m).map(|_| d.u64()));
        }
        let [written, kept] = sets;
        pg.origins.push(Origin { key, start, written, kept });
    }
    LOW.fetch_min(d.u64(), Release);
    HIGH.fetch_max(d.u64(), Release);
}

/// In a fork child: the pages written so far are its parent's to keep.
pub fn forked() {
    // (Pages never taken owe nothing.)
    if !PAGES.taken() {
        return;
    }
    let mut pg = pages();
    for o in &mut pg.origins {
        let w = std::mem::take(&mut o.written);
        o.kept.extend(w);
    }
}

/// The lowest and the end of the highest page ever owed writes: every
/// page [`Pages`] holds is between them, so a call about memory outside
/// them takes no lock (a memory call on the guest's own data, say).
static LOW: AtomicU64 = AtomicU64::new(u64::MAX);
static HIGH: AtomicU64 = AtomicU64::new(0);

/// Whether `[addr, addr + len)` might hold a page owed writes or written.
fn near(addr: u64, len: u64) -> bool {
    addr.saturating_add(len) > LOW.load(Acquire) && addr < HIGH.load(Acquire)
}

/// The owed pages in `[addr, addr + len)`.
fn owed_in(pg: &Pages, addr: u64, len: u64) -> Vec<u64> {
    let page = page();
    pg.owed.range(addr & !(page - 1)..addr.saturating_add(len)).map(|(&p, _)| p).collect()
}

/// Host memory `[addr, addr + len)` was given host protections `prot`: the
/// pages in it that are owed writes keep them, but not to run, so the
/// first run faults; made writable, they are written now.
pub fn protected(addr: u64, len: u64, prot: i32) {
    if !near(addr, len) {
        return;
    }
    let page = page();
    let mut pg = pages();
    for p in owed_in(&pg, addr, len) {
        if prot & libc::PROT_WRITE != 0 {
            let owed = pg.owed.remove(&p).expect("listed");
            write(p, &owed.writes, prot);
            pg.done.insert(p);
            note_written(&mut pg, p, owed.origin);
            continue;
        }
        let e = pg.owed.get_mut(&p).expect("listed");
        e.prot = prot;
        // SAFETY: [guest] a page of guest code fwe prepared, made not to run
        // until its writes are made.
        unsafe { libc::mprotect(p as *mut libc::c_void, page as usize, prot & !libc::PROT_EXEC) };
    }
}

/// Host memory `[addr, addr + len)` is gone: nothing is owed there.
pub fn unmapped(addr: u64, len: u64) {
    if !near(addr, len) {
        return;
    }
    let page = page();
    let mut pg = pages();
    for p in owed_in(&pg, addr, len) {
        pg.owed.remove(&p);
    }
    let end = addr.saturating_add(len);
    let done: Vec<u64> = pg.done.range(addr & !(page - 1)..end).copied().collect();
    for p in done {
        pg.done.remove(&p);
    }
}

/// Make what is owed in `[addr, addr + len)` now, the pages keeping their
/// protections: before their contents move ([`crate::mm`]'s `mremap`).
pub fn settle(addr: u64, len: u64) {
    if !near(addr, len) {
        return;
    }
    let mut pg = pages();
    for p in owed_in(&pg, addr, len) {
        let owed = pg.owed.remove(&p).expect("listed");
        write(p, &owed.writes, owed.prot);
        pg.done.insert(p);
        note_written(&mut pg, p, owed.origin);
    }
}

/// The guest faulted at host address `pc` on `addr`: if the fault is the
/// first run of a page owed writes (an instruction fetch there, `addr` in
/// the page of `pc`), make them and give the page its protections, and the
/// guest runs on. Any other fault (a data access) is not one of these.
/// Called from the fault handler.
pub fn fault(pc: u64, addr: u64) -> bool {
    let p = pc & !(page() - 1);
    if !near(p, page()) {
        return false;
    }
    if addr & !(page() - 1) != p {
        return false;
    }
    // Under the lock throughout: another thread that faults on the page
    // meanwhile waits, then finds it done and runs on.
    let mut pg = pages();
    if pg.done.contains(&p) {
        return true;
    }
    let Some(prot) = pg.owed.get(&p).map(|o| o.prot) else { return false };
    // The owed pages beside it too, as one run (code that runs is mostly
    // together): one fault, and one change of protections each way, for
    // them all.
    let page = page();
    let same = |pg: &Pages, q: u64| pg.owed.get(&q).is_some_and(|o| o.prot == prot);
    let mut first = p;
    while p - first < NEIGHBOURS * page && first >= page && same(&pg, first - page) {
        first -= page;
    }
    let mut end = p + page;
    while end - p < (NEIGHBOURS + 1) * page && same(&pg, end) {
        end += page;
    }
    let mut writes: Vec<Write> = Vec::new();
    for q in (first..end).step_by(page as usize) {
        let owed = pg.owed.remove(&q).expect("owed");
        note_written(&mut pg, q, owed.origin);
        writes.extend(owed.writes);
    }
    write_run(first, end - first, &writes, prot);
    for q in (first..end).step_by(page as usize) {
        pg.done.insert(q);
    }
    WRITTEN.fetch_add((end - first) / page, Relaxed);
    true
}

/// How many owed pages on each side of a faulting one are written with it.
const NEIGHBOURS: u64 = 8;

/// How many pages were written as they first ran ([`fault`]).
static WRITTEN: AtomicU64 = AtomicU64::new(0);

/// How many pages were written as they first ran, for `FWE_TIMING`.
pub fn written() -> u64 {
    WRITTEN.load(Relaxed)
}

/// Make `writes` in page `p` and give it host protections `prot`.
fn write(p: u64, writes: &[Write], prot: i32) {
    write_run(p, page(), writes, prot);
}

/// Make `writes` in `[start, start + len)` (whole pages) and give the run
/// host protections `prot`. A word that is not what it was when the write
/// was owed (the file changed in place, keeping its size and time) is left
/// as it is.
fn write_run(start: u64, len: u64, writes: &[Write], prot: i32) {
    // SAFETY: [guest] a page of guest code fwe prepared, writable while the
    // words are written, then as the guest protected it, with the instruction
    // cache made to see the change.
    unsafe {
        libc::mprotect(
            start as *mut libc::c_void,
            len as usize,
            libc::PROT_READ | libc::PROT_WRITE,
        );
        for &(at, was, word) in writes {
            if (at as *const u32).read() == was {
                (at as *mut u32).write(word);
            }
        }
        libc::mprotect(start as *mut libc::c_void, len as usize, prot);
        #[cfg(target_os = "macos")]
        {
            unsafe extern "C" {
                fn sys_icache_invalidate(start: *mut libc::c_void, len: usize);
            }
            sys_icache_invalidate(start as *mut libc::c_void, len as usize);
        }
    }
}

/// This module's locks a fork holds ([`crate::forklock`]): threads take
/// them outside the kernel lock, and a fork child takes them.
pub(crate) fn fork_locks() -> Vec<&'static dyn crate::forklock::ForkLock> {
    vec![&PAGES]
}
#[cfg(test)]
mod tests {
    use super::*;

    /// The writes owed survive a move into a fresh fwe: what [`load`]
    /// takes back is what [`save`] gave.
    #[test]
    fn owed_writes_are_carried_whole() {
        if !crate::alone::in_own_process(module_path!(), "owed_writes_are_carried_whole") {
            return;
        }
        let p = page();
        owe(vec![(0x7000_0000, 1, 2), (0x7000_0000 + p + 8, 3, 4)], b"key", 0x7000_0000, &[1]);
        pages().done.insert(0x6000_0000);
        let mut e = crate::snapshot::Enc::new();
        save(&mut e);
        let saved = e.into_bytes();
        *pages() = Pages::default();
        let mut d = crate::snapshot::Dec::new(&saved);
        load(&mut d);
        d.finish().unwrap();
        assert_eq!(pages().owed.len(), 2);
        let mut again = crate::snapshot::Enc::new();
        save(&mut again);
        assert_eq!(again.into_bytes(), saved);
    }

    /// Owed writes are made on the first run, and at once when the page is
    /// made writable.
    #[test]
    fn writes_owed_until_run_or_written() {
        let page = page();
        let map = crate::hostmap::HostMap::anonymous(
            2 * page as usize,
            libc::PROT_READ | libc::PROT_WRITE,
        )
        .expect("mapped");
        let p = map.addr() as u64;
        owe(
            vec![(p + 8, 0, 0x1111_1111), (p + page + 4, 0, 0x2222_2222), (p + 12, 7, 0x3333_3333)],
            b"test",
            p,
            &[],
        );
        protected(p, 2 * page, libc::PROT_READ);
        // SAFETY: [ptr] the mapping above, readable.
        assert_eq!(unsafe { ((p + 8) as *const u32).read() }, 0);
        assert!(fault(p + 100, p + 100));
        // SAFETY: [ptr] as above.
        assert_eq!(unsafe { ((p + 8) as *const u32).read() }, 0x1111_1111);
        // Not what it was: left alone.
        // SAFETY: [ptr] as above.
        assert_eq!(unsafe { ((p + 12) as *const u32).read() }, 0);
        // Done: a thread that faulted there meanwhile runs on; a data
        // fault there is not one of these.
        assert!(fault(p + 100, p + 100));
        assert!(!fault(p + 100, p + 3 * page));
        protected(p + page, page, libc::PROT_READ | libc::PROT_WRITE);
        // SAFETY: [ptr] as above.
        assert_eq!(unsafe { ((p + page + 4) as *const u32).read() }, 0x2222_2222);
        assert!(pages().owed.range(p..p + 2 * page).next().is_none());
        unmapped(p, 2 * page);
        drop(map);
    }
}
