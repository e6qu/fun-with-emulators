//! Applying [`crate::rewrite`] to guest memory: in-place rewrites, stub
//! regions placed within branch range of their sites, and instruction cache
//! maintenance.

use crate::rewrite::{self, BRANCH_RANGE, STUB_WORDS, Site};
use fwe_kernel::host::reserve_fixed;

/// What stands for a file in the `mmap` of a stub region: on macOS, the
/// memory tag fwe's stubs carry (an application-specific one), so a memory
/// map (`vmmap`'s "Memory Tag 241") tells them from the program's own code;
/// the benchmarks count a program's time in them as fwe's.
#[cfg(target_os = "macos")]
pub(crate) const STUB_TAG: i32 = 241 << 24;
#[cfg(not(target_os = "macos"))]
pub(crate) const STUB_TAG: i32 = -1;

/// Statistics of one preparation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Prepared {
    pub syscalls: usize,
    pub stubs: usize,
    /// Instructions naming `x18` that were left on the hardware register
    /// (the forms [`crate::decode`] does not cover). Non-zero means the code
    /// can misbehave under preemption; reported under `--strace`.
    pub x18_deferred: usize,
    /// Host pages (address, length) of a loaded image holding sites no
    /// stub space reaches: the middle of an image larger than a branch
    /// reaches across, all of it the image's own. Their code is to run by
    /// translation ([`crate::jit::code`]), and they hold the program's own
    /// words: none of their sites leads to a stub.
    pub beyond: Vec<(u64, u64)>,
    /// Sites no stub space reaches made traps ([`rewrite::SITE_TRAP`]),
    /// their code run natively ([`trap_beyond`]).
    pub trapped: usize,
    /// With `FWE_TIMING`, for an image with sites beyond reach: what a way
    /// from them to stub space through words of the image that no function
    /// holds would find ([`band_spare`]).
    pub band: Option<String>,
}

/// No stub region could be placed within branch range of some sites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoStubSpace {
    pub near: u64,
    /// Why the last placement attempt failed.
    pub last_error: String,
}

impl std::fmt::Display for NoStubSpace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no room for code stubs near {:#x} ({})", self.near, self.last_error)
    }
}

/// Address space reserved (inaccessible) in advance for stubs: right after
/// a loaded image (`next` to `end`), and for an image larger than a branch
/// reaches, right before it too (`front_start` to `front_end`, taken from
/// its end down, nearest the code first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StubArena {
    pub next: u64,
    pub end: u64,
    pub front_start: u64,
    pub front_end: u64,
}

impl StubArena {
    /// Take `size` bytes if they are reachable according to `reachable`:
    /// after the image, or else before it.
    fn take(&mut self, size: u64, reachable: impl Fn(u64) -> bool) -> Option<u64> {
        let at = self.next;
        if at + size <= self.end && reachable(at) {
            self.next += size;
            return Some(at);
        }
        let at = self.front_end.checked_sub(size)?;
        (at >= self.front_start && reachable(at)).then(|| {
            self.front_end = at;
            at
        })
    }

    /// Whether `[lo, hi)` lies within the arena's reservation (from before
    /// the image to after it).
    fn covers(&self, lo: u64, hi: u64) -> bool {
        self.front_start <= lo && hi <= self.end
    }
}

/// Bytes of stub space needed for the code in `code`, rounded for the
/// per-group page rounding in [`prepare`].
pub fn stub_space(code: &[u8], page: u64) -> u64 {
    let sites = rewrite::count_sites(code) as u64;
    if sites == 0 {
        // Room for call stubs alone.
        return page;
    }
    let groups = (code.len() as u64).div_ceil(GROUP_SPAN);
    // Each group's region rounded up, and a page more for call stubs.
    (sites * (STUB_WORDS as u64) * 4).div_ceil(page) * page + 2 * groups * page
}

/// Every stub region: start -> end. Stubs sit in slots of
/// [`STUB_WORDS`] words from their region's start.
static STUB_REGIONS: std::sync::Mutex<std::collections::BTreeMap<u64, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn note_stub_region(start: u64, end: u64) {
    STUB_REGIONS.lock().unwrap_or_else(|e| e.into_inner()).insert(start, end);
}

/// The lowest address any [`Noted`] map ever held, and one past the
/// highest: memory let go outside them holds no prepared code, and
/// [`forget`] looks at no map for it (most `munmap`s).
static NOTED_LOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);
static NOTED_HIGH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Whether a [`Noted`] map could hold an entry in `[addr, end)`.
fn noted_in(addr: u64, end: u64) -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    addr < NOTED_HIGH.load(SeqCst) && end > NOTED_LOW.load(SeqCst)
}

/// A map of prepared code's addresses ([`SITES`], [`CALL_SITES`],
/// [`COPIES`]), whose every entry, ever, lies between [`NOTED_LOW`] and
/// [`NOTED_HIGH`]: it is written only through [`NotedHeld`], which widens
/// them before an entry goes in.
struct Noted<V>(std::sync::Mutex<std::collections::BTreeMap<u64, V>>);

impl<V> Noted<V> {
    const fn new() -> Self {
        Noted(std::sync::Mutex::new(std::collections::BTreeMap::new()))
    }

    fn lock(&self) -> NotedHeld<'_, V> {
        NotedHeld(self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// A [`Noted`] map, locked: read as a map; entries go in through
/// [`NotedHeld::insert`] and [`NotedHeld::extend`] alone.
struct NotedHeld<'a, V>(std::sync::MutexGuard<'a, std::collections::BTreeMap<u64, V>>);

impl<V> std::ops::Deref for NotedHeld<'_, V> {
    type Target = std::collections::BTreeMap<u64, V>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<V> NotedHeld<'_, V> {
    fn insert(&mut self, at: u64, v: V) {
        use std::sync::atomic::Ordering::SeqCst;
        NOTED_LOW.fetch_min(at, SeqCst);
        NOTED_HIGH.fetch_max(at.saturating_add(4), SeqCst);
        self.0.insert(at, v);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn extend(&mut self, entries: impl IntoIterator<Item = (u64, V)>) {
        for (at, v) in entries {
            self.insert(at, v);
        }
    }

    fn remove(&mut self, at: &u64) -> Option<V> {
        self.0.remove(at)
    }

    fn retain(&mut self, keep: impl FnMut(&u64, &mut V) -> bool) {
        self.0.retain(keep);
    }

    fn clear(&mut self) {
        self.0.clear();
    }

    /// The entries from `addr` to `end` gone, at the cost of those there
    /// (most unmapped memory held no code): a split and a rejoin would
    /// cost every site of the program at each `munmap`.
    fn gone(&mut self, addr: u64, end: u64) {
        self.0.extract_if(addr..end, |_, _| true).for_each(drop);
    }

    /// Whether it has an entry from `addr` to `end`.
    fn holds(&self, addr: u64, end: u64) -> bool {
        self.0.range(addr..end).next().is_some()
    }
}

/// The sites given stubs, by address: what each stood for, so code read
/// through its site (to be translated) is had as the program wrote it.
static SITES: Noted<Site> = Noted::new();

fn note_site(at: u64, site: Site) {
    SITES.lock().insert(at, site);
}

/// The sites no stub space reaches made [`rewrite::SITE_TRAP`]s, where
/// their code runs natively, by address: each one's out-of-line stub
/// ([`rewrite::Trapped::OutOfLine`]), or 0 for one the trap's handler
/// carries out itself. Each is in [`SITES`] too.
static TRAPPED: Noted<u64> = Noted::new();

/// The out-of-line stubs of [`TRAPPED`]'s sites, by address: their sites.
static TRAPPED_STUBS: std::sync::Mutex<std::collections::BTreeMap<u64, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn note_trapped(at: u64, site: Site, stub: u64) {
    note_site(at, site);
    TRAPPED.lock().insert(at, stub);
    if stub != 0 {
        TRAPPED_STUBS.lock().unwrap_or_else(|e| e.into_inner()).insert(stub, at);
    }
}

fn unnote_trapped(at: u64) {
    if let Some(stub) = TRAPPED.lock().remove(&at)
        && stub != 0
    {
        TRAPPED_STUBS.lock().unwrap_or_else(|e| e.into_inner()).remove(&stub);
    }
}

/// The site made a trap at `at`, if it is one: what it stands for, and its
/// out-of-line stub (0 for none).
pub fn trapped_site(at: u64) -> Option<(Site, u64)> {
    let stub = *TRAPPED.lock().get(&at)?;
    Some((site_at(at)?, stub))
}

/// The site whose out-of-line stub starts at `stub`, if one does.
pub fn trapped_stub_site(stub: u64) -> Option<u64> {
    TRAPPED_STUBS.lock().unwrap_or_else(|e| e.into_inner()).get(&stub).copied()
}

/// The words around a site that a copy of it holds too, at least, for the
/// copy to be taken as one ([`copied_from`]).
const COPIED_WORDS: usize = 8;

/// The program's word at `at`, if its mappings say it is readable.
fn readable_word(at: u64) -> Option<u32> {
    let readable = fwe_kernel::maps::record()
        .prot_at(at)
        .is_some_and(|prot| prot & fwe_abi::mman::PROT_READ != 0);
    // SAFETY: [guest] an address the program's mappings say is readable.
    readable.then(|| unsafe { (at as *const u32).read() })
}

/// Whether `to` is code of the program's: in an executable mapping of its.
fn program_code(to: u64) -> bool {
    fwe_kernel::maps::record().prot_at(to).is_some_and(|prot| prot & fwe_abi::mman::PROT_EXEC != 0)
}

/// The site of code fwe prepared that the word `w` at `at` was copied from,
/// with the code around it: a program that copies its own code and runs
/// the copy (gVisor's Sentry its stub's code) copies fwe's branches to
/// stubs, whose targets are then nowhere. The site holds `w`, and the
/// words around it are the copy's, [`COPIED_WORDS`] of them at least.
///
/// `w` is a branch, relative to where it is: at the site it was copied
/// from, it leads into a region of stubs. So the sites it can have been
/// copied from are those `w` leads from into one, a range of the sites
/// for each region (few) looked up, not every site.
fn copied_from(at: u64, w: u32) -> Option<u64> {
    let offset = i64::from(((w << 6) as i32) >> 4);
    let mut regions: Vec<(u64, u64)> = STUB_REGIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(&s, &e)| (s, e))
        .collect();
    regions.extend(
        CALL_STUBS.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|&(s, e, _)| (s, e)),
    );
    let mut candidates = Vec::new();
    for (s, e) in regions {
        let (from, to) = (s.wrapping_add_signed(-offset), e.wrapping_add_signed(-offset));
        if from >= to {
            continue;
        }
        candidates.extend(SITES.lock().range(from..to).map(|(&site, _)| site));
        candidates.extend(CALL_SITES.lock().range(from..to).map(|(&site, _)| site));
    }
    candidates
        .into_iter()
        .find(|&site| site != at && readable_word(site) == Some(w) && same_around(site, at))
}

/// Whether the words around `site` and `at` are the same, [`COPIED_WORDS`]
/// of them at least, each way as far as they agree.
fn same_around(site: u64, at: u64) -> bool {
    let mut same = 0;
    for step in [-4i64, 4] {
        let (mut a, mut b) = (site, at);
        while same < COPIED_WORDS {
            a = a.wrapping_add_signed(step);
            b = b.wrapping_add_signed(step);
            match (readable_word(a), readable_word(b)) {
                (Some(x), Some(y)) if x == y => same += 1,
                _ => break,
            }
        }
    }
    same >= COPIED_WORDS
}

/// Words of code run by translation that were copied from sites whose
/// code has since gone, by address: the word copied and the site's
/// instruction. A copy is read as its site while the site's words are
/// there to compare with ([`copied_from`]); before they go, the copies of
/// them are noted here ([`keep_copies`]), as a gVisor stub process unmaps
/// all but the stub code its Sentry copied.
static COPIES: Noted<(u32, u32)> = Noted::new();

/// The sites in `[addr, end)` (there are some) are about to go: the words
/// copied from them into code run by translation are noted in [`COPIES`]
/// while the sites are still there to be found by.
fn keep_copies(addr: u64, end: u64) {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        let mut kept = Vec::new();
        for (s, e) in crate::jit::regions_in(0, u64::MAX) {
            // The record's lock is not held while sites are looked up.
            let readable: Vec<(u64, u64)> = fwe_kernel::maps::record()
                .areas_in(s, e)
                .iter()
                .filter(|p| p.value.prot & fwe_abi::mman::PROT_READ != 0)
                .map(|p| (p.start.max(s), p.end.min(e)))
                .collect();
            for (ps, pe) in readable {
                for at in (ps..pe).step_by(4) {
                    if (addr..end).contains(&at) {
                        continue;
                    }
                    // SAFETY: [guest] a word of a readable mapping of the
                    // program's.
                    let w = unsafe { (at as *const u32).read() };
                    if w & 0x7c00_0000 != rewrite::B {
                        continue;
                    }
                    let to = at.wrapping_add_signed(i64::from(((w << 6) as i32) >> 4));
                    // A branch within the copy, or to a stub, is the copy's.
                    if (s..e).contains(&to) || stub_region(to).is_some() {
                        continue;
                    }
                    if let Some(site) = copied_from(at, w).filter(|site| (addr..end).contains(site))
                    {
                        kept.push((at, (w, original(site, w))));
                    }
                }
            }
        }
        COPIES.lock().extend(kept);
    }
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    let _ = (addr, end);
}

/// What the site at `at` stood for, if it was given a stub.
pub fn site_at(at: u64) -> Option<Site> {
    SITES.lock().get(&at).copied()
}

/// Call sites made a `bl` to a call stub ([`call_stub`]), by address: the
/// word the program wrote there.
static CALL_SITES: Noted<u32> = Noted::new();

/// Site `at`, which held `w`, made a `bl` or `b` to a call stub.
pub fn note_call_site(at: u64, w: u32) {
    CALL_SITES.lock().insert(at, w);
}

/// The instruction the program wrote at `at` in code fwe prepared, which
/// holds `w` now: `w` itself, unless it is fwe's own word there, the trap
/// a system call became, the branch to the stub a site became (whose
/// branch back leads past `at`) or the call or branch to a call stub a
/// call or branch site became ([`note_call_site`]); in code copied from
/// such code, the instruction of the site the word was copied from
/// ([`copied_from`]), as it reads where the copy is.
pub fn original(at: u64, w: u32) -> u32 {
    if w == rewrite::TRAP {
        return rewrite::SVC0;
    }
    if w == rewrite::SITE_TRAP
        && let Some((site, _)) = trapped_site(at)
    {
        return site_insn(site);
    }
    if w & 0x7c00_0000 == rewrite::B
        && let Some(&own) = CALL_SITES.lock().get(&at)
    {
        return own;
    }
    if w & 0x7c00_0000 != rewrite::B {
        return w;
    }
    let to = at.wrapping_add_signed(i64::from(((w << 6) as i32) >> 4));
    // A branch to nowhere: copied from a site, it is that site's
    // instruction.
    if stub_region(to).is_none() && !program_code(to) {
        if let Some(&(copied, insn)) = COPIES.lock().get(&at)
            && copied == w
        {
            return insn;
        }
        return match copied_from(at, w) {
            Some(site) => original(site, w),
            None => w,
        };
    }
    if w & 0xfc00_0000 != rewrite::B || stub_region(to).is_none() {
        return w;
    }
    let Some(site) = SITES.lock().get(&at).copied() else {
        return w;
    };
    let back = (0..STUB_WORDS as u64).any(|i| {
        let a = to + 4 * i;
        // SAFETY: [ptr] a word of a stub slot, in a stub region (readable).
        let x = unsafe { (a as *const u32).read() };
        x & 0xfc00_0000 == rewrite::B
            && a.wrapping_add_signed(i64::from(((x << 6) as i32) >> 4)) == at + 4
    });
    if !back {
        return w;
    }
    site_insn(site)
}

/// The instruction the program wrote at a site of kind `site`.
fn site_insn(site: Site) -> u32 {
    match site {
        Site::ReadThreadPointer { rt } => rewrite::MRS_TPIDR | rt,
        Site::WriteThreadPointer { rt } => rewrite::MSR_TPIDR | rt,
        Site::X18 { insn } => insn,
        Site::Syscall { .. } => rewrite::SVC0,
        Site::Flush { rt, .. } => rewrite::IC_IVAU | rt,
    }
}

/// Regions holding call stubs ([`call_stub`]): start, end, next free.
static CALL_STUBS: std::sync::Mutex<Vec<(u64, u64, u64)>> = std::sync::Mutex::new(Vec::new());

/// The rest of a loader's arena, `[start, end)` (reserved, inaccessible),
/// once the code it served is prepared: room for call stubs.
pub fn spare_arena(start: u64, end: u64) {
    if start >= end {
        return;
    }
    // SAFETY: [ffi] replacing the rest of our own reservation with fresh memory
    // of fwe's.
    let p = unsafe {
        libc::mmap(
            start as *mut libc::c_void,
            (end - start) as usize,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
            STUB_TAG,
            0,
        )
    };
    if p != libc::MAP_FAILED {
        note_stub_region(start, end);
        spare(start, end);
    }
}

/// `[start, end)`, the end of a stub region no stub took: room for call
/// stubs.
fn spare(start: u64, end: u64) {
    if start < end {
        CALL_STUBS.lock().unwrap_or_else(|e| e.into_inner()).push((start, end, start));
    }
}

/// Place `words` as a stub in a stub region within branch reach of
/// `site`, executable: its address, or `None` with no room in reach. Other
/// threads are to be stopped (a region in use is made writable a moment).
pub fn call_stub(site: u64, words: &[u32]) -> Option<u64> {
    let len = 4 * words.len() as u64;
    let page = fwe_kernel::mm::host_page_size();
    let mut regions = CALL_STUBS.lock().unwrap_or_else(|e| e.into_inner());
    let reach = |a: u64| a.abs_diff(site) + len < BRANCH_RANGE;
    let i = match regions.iter().position(|&(_, e, c)| c + len <= e && reach(c)) {
        Some(i) => i,
        None => {
            let r =
                find_region(page, page, site, site + 4, |r| r.abs_diff(site) + page < BRANCH_RANGE)
                    .ok()?;
            // SAFETY: [ffi] replacing the region just reserved by us with fresh
            // memory, carrying fwe's tag.
            let p = unsafe {
                libc::mmap(
                    r as *mut libc::c_void,
                    page as usize,
                    libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                    STUB_TAG,
                    0,
                )
            };
            if p == libc::MAP_FAILED {
                return None;
            }
            note_stub_region(r, r + page);
            regions.push((r, r + page, r));
            regions.len() - 1
        }
    };
    let (start, end, at) = regions[i];
    // SAFETY: [ffi] a stub region of fwe's, no other thread running.
    unsafe {
        libc::mprotect(
            start as *mut libc::c_void,
            (end - start) as usize,
            libc::PROT_READ | libc::PROT_WRITE,
        );
        for (k, &w) in words.iter().enumerate() {
            ((at + 4 * k as u64) as *mut u32).write(w);
        }
        libc::mprotect(
            start as *mut libc::c_void,
            (end - start) as usize,
            libc::PROT_READ | libc::PROT_EXEC,
        );
        flush_icache(at, len);
    }
    regions[i].2 = (at + len + 7) & !7;
    Some(at)
}

/// A new program in this process (an `execve` in place): the old one's
/// stub regions went with its memory, and with them what is known of them
/// (sites, room for call stubs).
pub fn reset() {
    STUB_REGIONS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    SITES.lock().clear();
    CALL_SITES.lock().clear();
    COPIES.lock().clear();
    CALL_STUBS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    TRAPPED.lock().clear();
    TRAPPED_STUBS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// `[addr, addr + len)` is unmapped or mapped anew: the sites noted there
/// go, so the words a later mapping holds there are taken as they are
/// ([`original`]), and so do the copies noted there; copies of its sites
/// elsewhere are noted first ([`keep_copies`]).
pub fn forget(addr: u64, len: u64) {
    let end = addr.saturating_add(len);
    // Memory let go seldom held prepared code (every `munmap` comes here):
    // outside every address noted, no map is looked at; the sites, their
    // copies and the index of them by word are seen to only where there
    // were sites.
    if !noted_in(addr, end) {
        return;
    }
    if SITES.lock().holds(addr, end) || CALL_SITES.lock().holds(addr, end) {
        keep_copies(addr, end);
        SITES.lock().gone(addr, end);
        CALL_SITES.lock().gone(addr, end);
    }
    if TRAPPED.lock().holds(addr, end) {
        let gone: Vec<u64> = TRAPPED.lock().range(addr..end).map(|(&at, _)| at).collect();
        for at in gone {
            unnote_trapped(at);
        }
    }
    COPIES.lock().gone(addr, end);
}

/// The stub region holding `pc`, if any: (start, end).
pub fn stub_region(pc: u64) -> Option<(u64, u64)> {
    let regions = STUB_REGIONS.lock().unwrap_or_else(|e| e.into_inner());
    let (&start, &end) = regions.range(..=pc).next_back()?;
    (pc < end).then_some((start, end))
}

/// Whether `pc` is in a region of call stubs ([`call_stub`]), which are
/// packed one after another rather than in slots.
pub fn in_call_stubs(pc: u64) -> bool {
    CALL_STUBS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|&(s, e, _)| (s..e).contains(&pc))
}

/// The stub slot `pc` is in, if any: its start and its words. A call
/// stub has none ([`in_call_stubs`]).
pub fn stub_slot(pc: u64) -> Option<(u64, &'static [u32])> {
    if in_call_stubs(pc) {
        return None;
    }
    let (start, _) = stub_region(pc)?;
    let slot = (STUB_WORDS * 4) as u64;
    let stub = start + (pc - start) / slot * slot;
    // SAFETY: [ptr] a slot of a stub region, mapped and readable while fwe runs
    // (stub regions are never unmapped).
    Some((stub, unsafe { std::slice::from_raw_parts(stub as *const u32, STUB_WORDS) }))
}

/// `x` (the program's general registers, `x[18]` its `x18`) of a thread
/// stopped at `pc` in a stub fwe prepared, made the program's state
/// ([`rewrite::to_guest`]): as at the stub's site before its instruction,
/// past it after. The address the thread goes on at, if `pc` is in such a
/// stub (a `br x18`'s, which goes into fwe, is the translator's:
/// `jit::to_guest`). Async-signal-safe: it reads this thread's TSD and the
/// stub, and writes the program's `x18` and thread pointer slots.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn stub_to_guest(pc: u64, x: &mut [u64; 31]) -> Option<u64> {
    let (stub, words) = stub_slot(pc)?;
    // An out-of-line stub of a trapped site ends in a trap, not a branch
    // back.
    let site = trapped_stub_site(stub).or_else(|| rewrite::site_of(words, stub))?;
    let kind = site_at(site)?;
    if kind == (Site::X18 { insn: rewrite::BR_X18 }) {
        return None;
    }
    let slots = crate::slots();
    let tsd: u64;
    // SAFETY: [asm] reading this thread's TSD base, which the host keeps in
    // `tpidrro_el0`.
    unsafe { std::arch::asm!("mrs {}, tpidrro_el0", out(reg) tsd, options(nomem, nostack)) };
    Some(rewrite::to_guest(
        words,
        stub,
        (site, kind),
        pc,
        tsd,
        (&slots.scratch, slots.x18),
        x,
        // SAFETY: [ptr] this thread's TSD slots, which a stub's words address.
        |a| unsafe { (a as *const u64).read() },
        // SAFETY: [ptr] as above.
        |a, v| unsafe { (a as *mut u64).write(v) },
    ))
}

/// Distance between candidate stub region placements.
const PLACEMENT_STEP: u64 = 1 << 20;

/// Sites grouped so that one stub region can reach all of them.
const GROUP_SPAN: u64 = BRANCH_RANGE / 4;

/// The least code whose preparation is kept on disk
/// ([`fwe_kernel::prepcache`]): below it, looking through the code again
/// costs less than reading the record.
const KEEP_FROM: u64 = 64 << 10;

/// What was kept of a range of code: the words [`rewrite::patch`] noted,
/// the `x18` uses it left, and the pages runs wrote as they first ran
/// them (host pages, from the range's first; see
/// [`fwe_kernel::lazycode`]).
struct Kept {
    noted: Vec<rewrite::Noted>,
    deferred: usize,
    hot: Vec<u64>,
}

/// Keep `k` under `key`.
fn keep(key: &[u8], k: &Kept) {
    let mut e = fwe_kernel::snapshot::Enc::new();
    e.u64(k.deferred as u64);
    e.u64(k.noted.len() as u64);
    for &(off, orig, flags) in &k.noted {
        e.u64(off);
        e.u32(orig);
        e.u32(u32::from(flags));
    }
    e.u64(k.hot.len() as u64);
    for &p in &k.hot {
        e.u64(p);
    }
    fwe_kernel::prepcache::store(key, &e.into_bytes());
}

/// What was kept under `key`.
fn kept(key: &[u8]) -> Option<Kept> {
    let v = fwe_kernel::prepcache::load(key)?;
    let mut d = fwe_kernel::snapshot::Dec::new(&v);
    let deferred = d.u64() as usize;
    let n = d.count(16);
    let noted = (0..n).map(|_| (d.u64(), d.u32(), d.u32() as u8)).collect();
    let n = d.count(8);
    let hot = (0..n).map(|_| d.u64()).collect();
    d.finish().ok()?;
    Some(Kept { noted, deferred, hot })
}

/// As the process ends: the pages of each range of code it wrote as they
/// first ran, kept with the range's preparation for the next start (which
/// writes them at once, sparing a fault each), with those kept before.
pub fn keep_hot() {
    let written = fwe_kernel::lazycode::new_written_pages();
    if !written.is_empty() {
        keep_written(written);
    }
}

/// [`keep_hot`]'s pages `written`, by their preparations' keys.
#[inline(never)]
fn keep_written(written: Vec<(Vec<u8>, Vec<u64>)>) {
    for (key, pages) in written {
        let Some(mut k) = kept(&key) else { continue };
        let before = k.hot.len();
        k.hot.extend(pages);
        k.hot.sort_unstable();
        k.hot.dedup();
        if k.hot.len() != before {
            keep(&key, &k);
        }
    }
}

/// Prepare guest code in `[addr, addr + len)` for execution. `known`, when
/// given, is the host address ranges known to be code (see
/// [`rewrite::patch`]).
///
/// # Safety
/// The range MUST be readable and writable guest memory that no thread is
/// executing.
pub unsafe fn prepare(
    addr: u64,
    len: u64,
    slots: rewrite::Slots,
    page: u64,
    mut arena: Option<&mut StubArena>,
    known: Option<&[(u64, u64)]>,
    cache: Option<&[u8]>,
) -> Result<Prepared, NoStubSpace> {
    let start = addr & !3;
    let len = (len + (addr - start)) & !3;
    // SAFETY: [guest] guaranteed by the caller.
    let code = unsafe { std::slice::from_raw_parts_mut(start as *mut u8, len as usize) };
    let known: Option<Vec<(u64, u64)>> = known
        .map(|ranges| {
            ranges
                .iter()
                .filter_map(|&(a, l)| {
                    let lo = a.max(start);
                    let hi = a.saturating_add(l).min(start + len);
                    (lo < hi).then(|| (lo - start, hi - lo))
                })
                .collect::<Vec<_>>()
        })
        // The unwind table tells code from data only where it describes
        // most of the range: a program built without unwind tables has
        // entries for a few functions only (musl's assembly), and the rest
        // of its code is code all the same.
        .filter(|r| r.iter().map(|&(_, l)| l).sum::<u64>() * 2 >= len);
    // Code mapped from a file whose preparation is known: its writes are
    // made as each page is first run ([`fwe_kernel::lazycode`]), not now.
    // The loader's images (`arena`) are copies, written already.
    // Code the host maps from its file, not written as a whole: only the
    // pages written need the instruction cache invalidated.
    let from_file = cache.is_some() && arena.is_none();
    let kept = cache.and_then(kept);
    let mut defer: Option<std::collections::BTreeMap<u64, (u32, u32)>> = None;
    let mut hot: Vec<u64> = Vec::new();
    let replayed = match kept {
        Some(k) if arena.is_none() && !imaging() => {
            let (p, words) = rewrite::plan(&k.noted, k.deferred);
            defer =
                Some(words.into_iter().map(|(off, was, now)| (start + off, (was, now))).collect());
            hot = k.hot;
            Some(p)
        }
        Some(k) => rewrite::replay(code, &k.noted, k.deferred),
        None => None,
    };
    let patched = match replayed {
        Some(p) => p,
        None => {
            let p = rewrite::patch(code, known.as_deref());
            if let Some(key) = cache
                && len >= KEEP_FROM
            {
                keep(
                    key,
                    &Kept { noted: p.noted.clone(), deferred: p.x18_deferred, hot: Vec::new() },
                );
            }
            p
        }
    };
    // A system call's site calls the gate through a stub, where there is
    // one; it is already the trap otherwise.
    let gate = crate::syscall_gate();
    let all: Vec<(u64, Site)> = patched
        .sites
        .iter()
        .filter_map(|&(off, site)| match site {
            Site::Syscall { .. } | Site::Flush { .. } if gate == 0 => None,
            Site::Syscall { .. } => Some((off, Site::Syscall { gate })),
            Site::Flush { rt, .. } => Some((off, Site::Flush { rt, gate })),
            _ => Some((off, site)),
        })
        .collect();
    let mut stats = Prepared {
        syscalls: patched.syscalls,
        x18_deferred: patched.x18_deferred,
        ..Prepared::default()
    };

    let mut sites = all.as_slice();
    let mut beyond = Vec::new();
    while let Some(&(first, _)) = sites.first() {
        let n = sites.iter().take_while(|(off, _)| off - first < GROUP_SPAN).count();
        let (group, rest) = sites.split_at(n);
        if let Some(arena) = arena.as_deref_mut() {
            // SAFETY: [guest] the sites lie inside the caller's range.
            stats.stubs += unsafe {
                place_in_image(start, group, slots, page, (start, start + len), arena, &mut beyond)
            };
            sites = rest;
            continue;
        }
        // SAFETY: [guest] the sites lie inside the caller's range.
        let placed = unsafe {
            redirect(start, group, slots, page, (start, start + len), None, defer.as_mut())
        };
        match placed {
            Ok(()) => stats.stubs += group.len(),
            Err(e) => {
                // With no room for stubs, system calls keep the trap; the
                // other sites need theirs.
                let needed: Vec<(u64, Site)> = group
                    .iter()
                    .copied()
                    .filter(|(_, site)| !matches!(site, Site::Syscall { .. }))
                    .collect();
                if needed.len() == group.len() {
                    return Err(e);
                }
                if !needed.is_empty() {
                    // SAFETY: [guest] as above.
                    unsafe {
                        redirect(
                            start,
                            &needed,
                            slots,
                            page,
                            (start, start + len),
                            None,
                            defer.as_mut(),
                        )
                    }?;
                    stats.stubs += needed.len();
                }
            }
        }
        sites = rest;
    }
    if !beyond.is_empty() && fwe_kernel::timing::on() {
        stats.band = Some(match (arena.as_deref(), known.as_deref()) {
            (Some(a), Some(k)) => band_spare(start, code, &all, &beyond, k, a),
            (_, k) => format!(
                "{} sites beyond its stubs' reach, and no unwind table describing most of \
                 its code ({} ranges of functions given)",
                beyond.len(),
                k.map_or(0, <[_]>::len)
            ),
        });
    }
    // Where every site beyond reach on a host page can be carried out from a
    // trap, the page's code runs natively, those sites traps.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let beyond = match arena {
        Some(a) if !beyond.is_empty() => {
            // SAFETY: [guest] the sites lie inside the caller's range,
            // writable.
            let (rest, n) = unsafe { trap_beyond(start, beyond, &all, slots, page, a) };
            stats.trapped = n;
            rest
        }
        _ => beyond,
    };
    // The host pages of the sites beyond reach, runs of them together.
    let host_page = fwe_kernel::mm::host_page_size();
    for at in beyond {
        let p = (start + at) & !(host_page - 1);
        match stats.beyond.last_mut() {
            Some((a, l)) if *a + *l >= p + host_page => {}
            Some((a, l)) if *a + *l == p => *l += host_page,
            _ => stats.beyond.push((p, host_page)),
        }
    }
    // Those pages run by translation, which reads them as code made at run
    // time: each word as it is. So they hold the program's own words again,
    // the sites on them that took stubs (a branch to a stub, taken for a
    // branch elsewhere, would leave the function with `x16` and `x17` as
    // the procedure call standard leaves them at a call: clobbered) and the
    // system calls made traps alike.
    if !stats.beyond.is_empty() {
        let translated = |at: u64| stats.beyond.iter().any(|&(a, l)| (a..a + l).contains(&at));
        for &(off, orig, _) in &patched.noted {
            if translated(start + off) {
                // SAFETY: [guest] a word of the range, writable (the caller's
                // guarantee).
                unsafe { ((start + off) as *mut u32).write(orig) };
            }
        }
        let mut sites = SITES.lock();
        sites.retain(|&at, _| !translated(at));
        drop(sites);
    }
    if let Some(d) = defer {
        // The pages earlier runs wrote as they first ran are written now,
        // while the range is still writable; the rest are owed.
        let host_page = fwe_kernel::mm::host_page_size();
        let first = start & !(host_page - 1);
        let kept_hot = hot.clone();
        let hot: std::collections::BTreeSet<u64> = hot.into_iter().collect();
        let mut owed = Vec::new();
        let mut written = Vec::new();
        for (at, (was, now)) in d.into_iter().filter(|(_, (was, now))| was != now) {
            if hot.contains(&((at - first) / host_page)) {
                // SAFETY: [guest] a word of the range, writable now (the
                // caller's guarantee); one not as the preparation found it is
                // left.
                unsafe {
                    if (at as *const u32).read() == was {
                        (at as *mut u32).write(now);
                    }
                }
                written.push(at);
            } else {
                owed.push((at, was, now));
            }
        }
        // SAFETY: [ffi] the pages are of the range, mapped.
        unsafe { flush_pages(written) };
        if let Some(key) = cache {
            fwe_kernel::lazycode::owe(owed, key, start, &kept_hot);
        }
    } else if from_file {
        // Mapped from its file by the host: the words changed in place,
        // and the sites' branches to their stubs, every one noted.
        // SAFETY: [ffi] the pages are of the range, mapped.
        unsafe { flush_pages(patched.noted.iter().map(|&(off, ..)| start + off)) };
    } else {
        // Written as a whole (the loader's copies, memory the guest wrote):
        // all of it.
        // SAFETY: [ffi] the range is mapped.
        unsafe { flush_icache(start, len) };
    }
    Ok(stats)
}

/// Make traps ([`rewrite::SITE_TRAP`]) of the sites no stub space reaches
/// (`beyond`, offsets from `base` of sites of `all`) on the host pages
/// whose every such site can be carried out from one
/// ([`rewrite::trapped`]): those pages' code runs natively, only their
/// sites through fwe's handler. Those carried out out of line get their
/// stubs in the arena, anywhere (the handler sends the thread there, and
/// their trap back to the site). The sites left, whose pages run by
/// translation, and how many were made traps.
///
/// # Safety
/// The sites MUST be writable guest code that no thread runs.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
unsafe fn trap_beyond(
    base: u64,
    beyond: Vec<u64>,
    all: &[(u64, Site)],
    slots: rewrite::Slots,
    page: u64,
    arena: &mut StubArena,
) -> (Vec<u64>, usize) {
    let host_page = fwe_kernel::mm::host_page_size();
    let page_of = |off: u64| (base + off) & !(host_page - 1);
    // `all` is in the code's order; every site beyond is one of its.
    let kind = |off: u64| {
        all[all.binary_search_by_key(&off, |&(o, _)| o).expect("a site beyond is a site")].1
    };
    let mut kept: std::collections::BTreeSet<u64> = beyond
        .iter()
        .filter(|&&o| rewrite::trapped(kind(o)).is_none())
        .map(|&o| page_of(o))
        .collect();
    let out: Vec<(u64, Site)> = beyond
        .iter()
        .filter(|&&o| !kept.contains(&page_of(o)))
        .filter(|&&o| rewrite::trapped(kind(o)) == Some(rewrite::Trapped::OutOfLine))
        .map(|&o| (base + o, kind(o)))
        .collect();
    let mut region = None;
    if !out.is_empty() {
        let size = ((out.len() * STUB_WORDS * 4) as u64).div_ceil(page) * page;
        let mapped = arena.take(size, |_| true).filter(|&r| {
            // SAFETY: [ffi] replacing the arena's reserved room just taken
            // with fresh writable memory, carrying fwe's tag.
            let p = unsafe {
                libc::mmap(
                    r as *mut libc::c_void,
                    size as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                    STUB_TAG,
                    0,
                )
            };
            p != libc::MAP_FAILED
        });
        match mapped {
            Some(r) => region = Some((r, size)),
            // No room for their stubs: their pages run by translation.
            None => kept.extend(out.iter().map(|&(at, _)| at & !(host_page - 1))),
        }
    }
    let (rest, trap): (Vec<u64>, Vec<u64>) =
        beyond.into_iter().partition(|&o| kept.contains(&page_of(o)));
    let mut here = Vec::new();
    let mut cursor = region.map_or(0, |(r, _)| r);
    for &off in &trap {
        let (at, site) = (base + off, kind(off));
        if rewrite::trapped(site) == Some(rewrite::Trapped::OutOfLine) {
            for (i, w) in rewrite::trapped_stub(site, slots, at).iter().enumerate() {
                // SAFETY: [ptr] inside the region just mapped, writable.
                unsafe { ((cursor + 4 * i as u64) as *mut u32).write(*w) };
            }
            note_trapped(at, site, cursor);
            cursor += (STUB_WORDS * 4) as u64;
        } else {
            note_trapped(at, site, 0);
            here.push((at, site));
        }
        // SAFETY: [guest] the site is writable guest code (the caller's
        // guarantee).
        unsafe { (at as *mut u32).write(rewrite::SITE_TRAP) };
    }
    if let Some(regions) = IMAGE.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        if !here.is_empty() {
            regions.push(ImageRegion {
                at: 0,
                size: 0,
                sites: here,
                trapped: true,
                copied: Vec::new(),
            });
        }
        if let Some((r, size)) = region {
            regions.push(ImageRegion {
                at: r,
                size,
                sites: out,
                trapped: true,
                copied: Vec::new(),
            });
        }
    }
    if let Some((r, size)) = region {
        note_stub_region(r, r + size);
        // SAFETY: [ffi] making our stub region executable and visible to
        // fetch.
        unsafe {
            libc::mprotect(
                r as *mut libc::c_void,
                size as usize,
                libc::PROT_READ | libc::PROT_EXEC,
            );
            flush_icache(r, size);
        }
    }
    (rest, trap.len())
}

/// What the middle of an image wider than a branch reaches holds, and
/// what a way from its sites to stub space through the image's own words
/// would find: the sites beyond reach (`beyond`, offsets from `start`) and
/// the system calls among them kept as traps (of `all`); the words of
/// `code` that no function of the unwind table (`known`) holds, by value;
/// the pairs of such words, one after the other, in reach of every site
/// beyond and of the stub space before or after the image (`arena`): a
/// branch from a site to the first and one from its stub back to the
/// second, each to the next; and the runs of such words in reach of every
/// site beyond, by length (a stub takes up to [`STUB_WORDS`]).
fn band_spare(
    start: u64,
    code: &[u8],
    all: &[(u64, Site)],
    beyond: &[u64],
    known: &[(u64, u64)],
    arena: &StubArena,
) -> String {
    let lo = start + beyond.iter().min().copied().unwrap_or(0);
    let hi = start + beyond.iter().max().copied().unwrap_or(0) + 4;
    let traps = all
        .iter()
        .filter(|(off, site)| {
            matches!(site, Site::Syscall { .. }) && (lo..hi).contains(&(start + off))
        })
        .count();
    // (A megabyte spare each way: a stub's region is placed in steps.)
    let near = |a: u64, b: u64| a.abs_diff(b) + (1 << 20) < BRANCH_RANGE;
    let in_reach = |h: u64| {
        near(h, lo) && near(h, hi + 4) && (near(h, arena.front_end) || near(h + 4, arena.next))
    };
    let mut ranges = known.to_vec();
    ranges.sort_unstable();
    let word = |off: u64| {
        let i = off as usize;
        u32::from_le_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]])
    };
    // The words between the functions, by value, and the pairs of them in
    // reach: (first offset, its value, its pair's value).
    let mut values: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    let mut pairs = Vec::new();
    // Runs in reach of the band by length: 1, 2, 3, 4-7, 8-17, 18 or more.
    let mut runs = [0u64; 6];
    let mut gap = |from: u64, to: u64| {
        let n = to.saturating_sub(from.next_multiple_of(4)) / 4;
        if n > 0 && near(start + from, lo) && near(start + to, hi) {
            runs[match n {
                1..=3 => n as usize - 1,
                4..=7 => 3,
                8..=17 => 4,
                _ => 5,
            }] += 1;
        }
        let mut off = from.next_multiple_of(4);
        while off + 4 <= to {
            *values.entry(word(off)).or_default() += 1;
            if off + 8 <= to && (off - from.next_multiple_of(4)).is_multiple_of(8) {
                pairs.push((off, word(off), word(off + 4)));
            }
            off += 4;
        }
    };
    let mut at = 0;
    for &(off, len) in &ranges {
        if off > at {
            gap(at, off);
        }
        at = at.max(off + len);
    }
    gap(at, code.len() as u64);
    let spare: u64 = values.values().sum();
    let mut most: Vec<(u32, u64)> = values.into_iter().collect();
    most.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let commonest = most.first().map(|&(v, _)| v);
    let reached: Vec<_> = pairs.iter().filter(|&&(off, ..)| in_reach(start + off)).collect();
    let filled =
        reached.iter().filter(|&&&(_, a, b)| Some(a) == commonest && Some(b) == commonest).count();
    let top: Vec<String> = most.iter().take(6).map(|(v, n)| format!("{v:#010x} {n}")).collect();
    format!(
        "{} sites beyond its stubs' reach from {lo:#x} to {hi:#x}, and {traps} system calls \
         there kept as traps; {spare} words no function of the unwind table holds ({} ranges \
         of functions), most often {}; {} pairs of them one after the other in reach of those \
         sites and of stub space, {filled} of them both the commonest word; runs of them in \
         reach of those sites, of 1, 2, 3, 4 to 7, 8 to 17 and 18 or more words: {runs:?}",
        beyond.len(),
        ranges.len(),
        top.join(", "),
        reached.len()
    )
}

/// Invalidate the instruction cache for the pages holding the words at
/// `addrs` (in any order), neighbouring pages in one run: the cache is
/// walked a line at a time, and a page walked is a page brought in, so the
/// rest of a large library is left alone.
///
/// # Safety
/// The pages MUST be mapped.
unsafe fn flush_pages(addrs: impl IntoIterator<Item = u64>) {
    let page = fwe_kernel::mm::host_page_size();
    let pages: std::collections::BTreeSet<u64> =
        addrs.into_iter().map(|a| a & !(page - 1)).collect();
    let mut run: Option<(u64, u64)> = None;
    for p in pages {
        run = match run {
            Some((s, e)) if e == p => Some((s, p + page)),
            Some((s, e)) => {
                // SAFETY: [ffi] the caller's guarantee.
                unsafe { flush_icache(s, e - s) };
                Some((p, p + page))
            }
            None => Some((p, p + page)),
        };
    }
    if let Some((s, e)) = run {
        // SAFETY: [ffi] as above.
        unsafe { flush_icache(s, e - s) };
    }
}

/// Stubs for `group` (offsets from `base`) of a loaded image's code, whose
/// arena is `arena`: the number placed. A group no stub space reaches as a
/// whole is halved until its parts are placed; a site no stub space
/// reaches alone (in the middle of an image larger than a branch reaches
/// across) is a system call that keeps its trap, or goes into `beyond`
/// (its offset), its code to run by translation.
///
/// # Safety
/// As [`redirect`]'s.
unsafe fn place_in_image(
    base: u64,
    group: &[(u64, Site)],
    slots: rewrite::Slots,
    page: u64,
    near: (u64, u64),
    arena: &mut StubArena,
    beyond: &mut Vec<u64>,
) -> usize {
    // SAFETY: [guest] the caller's guarantee.
    if unsafe { redirect(base, group, slots, page, near, Some(arena), None) }.is_ok() {
        return group.len();
    }
    if let [(off, site)] = group {
        if !matches!(site, Site::Syscall { .. }) {
            beyond.push(*off);
        }
        return 0;
    }
    let (a, b) = group.split_at(group.len() / 2);
    // SAFETY: [guest] as above.
    unsafe {
        place_in_image(base, a, slots, page, near, arena, beyond)
            + place_in_image(base, b, slots, page, near, arena, beyond)
    }
}

/// Write stubs for `group` (offsets from `base`) into a new region near
/// `[lo, hi)` and point each site at its stub.
///
/// # Safety
/// The sites MUST be writable guest code.
#[allow(clippy::too_many_arguments)]
unsafe fn redirect(
    base: u64,
    group: &[(u64, Site)],
    slots: rewrite::Slots,
    page: u64,
    (lo, hi): (u64, u64),
    arena: Option<&mut StubArena>,
    mut defer: Option<&mut std::collections::BTreeMap<u64, (u32, u32)>>,
) -> Result<(), NoStubSpace> {
    let first = base + group[0].0;
    let last = base + group[group.len() - 1].0;
    // A page more than the stubs take: room for call stubs in reach of
    // this code ([`call_stub`]).
    let used = ((group.len() * STUB_WORDS * 4) as u64).div_ceil(page) * page;
    let size = used + page;
    let reachable =
        |region: u64| region + size <= first + BRANCH_RANGE && region + BRANCH_RANGE > last + size;
    let region = match arena {
        Some(a) => match a.take(size, reachable) {
            Some(r) => r,
            // Every place in reach is in the arena's reservation, the
            // image's own or stubs' already: no room.
            None if a.covers(
                (last + size + 1).saturating_sub(BRANCH_RANGE),
                (first + BRANCH_RANGE).saturating_sub(size) + size,
            ) =>
            {
                let last_error = String::from("in reach is only the image itself");
                return Err(NoStubSpace { near: first, last_error });
            }
            None => find_region(size, page, lo, hi, reachable)
                .map_err(|last_error| NoStubSpace { near: first, last_error })?,
        },
        None => find_region(size, page, lo, hi, reachable)
            .map_err(|last_error| NoStubSpace { near: first, last_error })?,
    };

    // SAFETY: [ffi] replacing the region just reserved by us with fresh
    // writable memory, carrying fwe's tag.
    let p = unsafe {
        libc::mmap(
            region as *mut libc::c_void,
            size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
            STUB_TAG,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        let last_error = std::io::Error::last_os_error().to_string();
        return Err(NoStubSpace { near: first, last_error });
    }
    note_stub_region(region, region + size);
    let mut cursor = region;
    for &(offset, site) in group {
        let at = base + offset;
        note_site(at, site);
        let words = rewrite::stub(site, slots, cursor, at + 4);
        for (i, w) in words.iter().enumerate() {
            // SAFETY: [ptr] inside the region, which is writable.
            unsafe { ((cursor + 4 * i as u64) as *mut u32).write(*w) };
        }
        let jump = rewrite::branch(at, cursor).expect("stub region within range");
        match defer.as_deref_mut().and_then(|d| d.get_mut(&at)) {
            // Owed until the page first runs.
            Some(word) => word.1 = jump,
            // SAFETY: [guest] the site is writable guest code (caller's
            // guarantee).
            None => unsafe { (at as *mut u32).write(jump) },
        }
        cursor += (STUB_WORDS * 4) as u64;
    }
    if let Some(regions) = IMAGE.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        regions.push(ImageRegion {
            at: region,
            size,
            sites: group.iter().map(|&(offset, site)| (base + offset, site)).collect(),
            trapped: false,
            copied: Vec::new(),
        });
    }
    // SAFETY: [ffi] making our stub region executable and visible to fetch.
    unsafe {
        libc::mprotect(
            region as *mut libc::c_void,
            size as usize,
            libc::PROT_READ | libc::PROT_EXEC,
        );
        flush_icache(region, size);
    }
    spare(region + used, region + size);
    Ok(())
}

/// A stub region of code being kept as an image
/// ([`fwe_kernel::Platform::image_begin`]): where it is, its size, and the
/// sites its stubs serve, in order; with `trapped`, sites made traps
/// ([`trap_beyond`]), its stubs their out-of-line ones (a region of size 0
/// holds those the trap's handler carries out). Of a kept image's, which
/// sites' stubs a mapping copies from the image ([`copyable`]; none of
/// those of code being prepared).
struct ImageRegion {
    at: u64,
    size: u64,
    sites: Vec<(u64, Site)>,
    trapped: bool,
    copied: Vec<bool>,
}

/// The stub of `site` in the slot at `cursor` of a region (out of line,
/// with `trapped`), written for `slots`.
fn region_stub(site: Site, at: u64, cursor: u64, trapped: bool, slots: rewrite::Slots) -> Vec<u32> {
    if trapped {
        rewrite::trapped_stub(site, slots, at)
    } else {
        rewrite::stub(site, slots, cursor, at + 4)
    }
}

/// How far [`copyable`] moves a site and its stub: a multiple of every
/// page size, as far as a mapping of an image moves from another.
const MOVED: u64 = 0x10_0000_c000;

/// Whether the stub of `site` at `at`, in the slot at `cursor`, is the same
/// wherever a mapping places its image, in any fwe: it names none of fwe's
/// own addresses ([`rewrite::names_fwe`]), and written with its site and
/// slot moved by [`MOVED`] it is the same, word for word (a stub
/// materializing an address from its site's place is not).
fn copyable(site: Site, at: u64, cursor: u64, trapped: bool, slots: rewrite::Slots) -> bool {
    !rewrite::names_fwe(site)
        && region_stub(site, at, cursor, trapped, slots)
            == region_stub(site, at.wrapping_add(MOVED), cursor.wrapping_add(MOVED), trapped, slots)
}

/// The stub regions of the code being kept as an image, while some is.
static IMAGE: std::sync::Mutex<Option<Vec<ImageRegion>>> = std::sync::Mutex::new(None);

fn imaging() -> bool {
    IMAGE.lock().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// Code to be kept as an image is about to be prepared: its stub regions
/// are noted from now on, and each word is written at once.
pub fn image_begin() {
    *IMAGE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Vec::new());
}

/// The preparation [`image_begin`] began failed: nothing is kept.
pub fn image_abandon() {
    *IMAGE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// The stub regions noted since [`image_begin`], which ends.
fn image_regions() -> Option<Vec<ImageRegion>> {
    IMAGE.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Encode site `s` for an image's layout.
fn put_site(e: &mut fwe_kernel::snapshot::Enc, s: Site) {
    let (kind, v) = match s {
        Site::ReadThreadPointer { rt } => (0, rt),
        Site::WriteThreadPointer { rt } => (1, rt),
        Site::X18 { insn } => (2, insn),
        Site::Syscall { .. } => (3, 0),
        Site::Flush { rt, .. } => (4, rt),
    };
    e.u32(kind);
    e.u32(v);
}

/// A site [`put_site`] encoded, a system call's calling `gate`.
fn get_site(d: &mut fwe_kernel::snapshot::Dec, gate: u64) -> Option<Site> {
    let (kind, v) = (d.u32(), d.u32());
    Some(match kind {
        0 => Site::ReadThreadPointer { rt: v },
        1 => Site::WriteThreadPointer { rt: v },
        2 => Site::X18 { insn: v },
        3 if gate != 0 => Site::Syscall { gate },
        4 if gate != 0 => Site::Flush { rt: v, gate },
        _ => return None,
    })
}

/// What the process keeps of the code it prepared, for its move into a
/// fresh fwe (`crate::moving`), whose memory holds the same stubs and
/// sites: the stub regions, the sites, the words copied from sites, the
/// call sites made calls to call stubs, and the room for call stubs.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn save(e: &mut fwe_kernel::snapshot::Enc) {
    use std::sync::atomic::Ordering::SeqCst;
    let regions = STUB_REGIONS.lock().unwrap_or_else(|e| e.into_inner());
    e.u64(regions.len() as u64);
    for (&start, &end) in regions.iter() {
        e.u64(start);
        e.u64(end);
    }
    drop(regions);
    e.u64(NOTED_LOW.load(SeqCst));
    e.u64(NOTED_HIGH.load(SeqCst));
    let sites = SITES.lock();
    e.u64(sites.len() as u64);
    for (&at, &site) in sites.iter() {
        e.u64(at);
        put_site(e, site);
    }
    drop(sites);
    let copies = COPIES.lock();
    e.u64(copies.len() as u64);
    for (&at, &(word, site)) in copies.iter() {
        e.u64(at);
        e.u32(word);
        e.u32(site);
    }
    drop(copies);
    let calls = CALL_SITES.lock();
    e.u64(calls.len() as u64);
    for (&at, &own) in calls.iter() {
        e.u64(at);
        e.u32(own);
    }
    drop(calls);
    let room = CALL_STUBS.lock().unwrap_or_else(|e| e.into_inner());
    e.u64(room.len() as u64);
    for &(start, end, next) in room.iter() {
        e.u64(start);
        e.u64(end);
        e.u64(next);
    }
    drop(room);
    let trapped = TRAPPED.lock();
    e.u64(trapped.len() as u64);
    for (&at, &stub) in trapped.iter() {
        e.u64(at);
        e.u64(stub);
    }
}

/// In the fresh fwe a move made: what [`save`] kept, its system calls'
/// and flushes' sites calling this image's gate, `gate`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn load(d: &mut fwe_kernel::snapshot::Dec, gate: u64) -> Result<(), String> {
    use std::sync::atomic::Ordering::SeqCst;
    let n = d.count(16);
    let mut regions = STUB_REGIONS.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..n {
        let (start, end) = (d.u64(), d.u64());
        regions.insert(start, end);
    }
    drop(regions);
    NOTED_LOW.fetch_min(d.u64(), SeqCst);
    NOTED_HIGH.fetch_max(d.u64(), SeqCst);
    let n = d.count(16);
    let mut sites = SITES.lock();
    for _ in 0..n {
        let at = d.u64();
        let site = get_site(d, gate).ok_or("a site of no kind")?;
        sites.insert(at, site);
    }
    drop(sites);
    let n = d.count(16);
    let mut copies = COPIES.lock();
    for _ in 0..n {
        let at = d.u64();
        copies.insert(at, (d.u32(), d.u32()));
    }
    drop(copies);
    let n = d.count(12);
    let mut calls = CALL_SITES.lock();
    for _ in 0..n {
        let at = d.u64();
        calls.insert(at, d.u32());
    }
    drop(calls);
    let n = d.count(24);
    let mut room = CALL_STUBS.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..n {
        room.push((d.u64(), d.u64(), d.u64()));
    }
    drop(room);
    // The sites are in `SITES` already.
    let n = d.count(16);
    let mut trapped = TRAPPED.lock();
    let mut stubs = TRAPPED_STUBS.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..n {
        let (at, stub) = (d.u64(), d.u64());
        trapped.insert(at, stub);
        if stub != 0 {
            stubs.insert(stub, at);
        }
    }
    Ok(())
}

/// Encode `regions` as offsets from `origin`, their stubs written for
/// `slots`.
fn put_regions(
    e: &mut fwe_kernel::snapshot::Enc,
    regions: &[ImageRegion],
    origin: u64,
    slots: rewrite::Slots,
) {
    e.u32(slots.tp);
    e.u32(slots.x18);
    for s in slots.scratch {
        e.u32(s);
    }
    e.u64(regions.len() as u64);
    for r in regions {
        e.u64(r.at.wrapping_sub(origin));
        e.u64(r.size);
        e.u64(u64::from(r.trapped));
        e.u64(r.sites.len() as u64);
        for &(at, site) in &r.sites {
            e.u64(at.wrapping_sub(origin));
            put_site(e, site);
        }
        for (i, &(at, site)) in r.sites.iter().enumerate() {
            let cursor = r.at + (i * STUB_WORDS * 4) as u64;
            e.u8(u8::from(r.size != 0 && copyable(site, at, cursor, r.trapped, slots)));
        }
    }
}

/// The regions [`put_regions`] encoded, placed from `origin`, their system
/// calls calling this process's gate, and the slots their stubs were
/// written for; `None` if one cannot be made here.
fn get_regions(
    d: &mut fwe_kernel::snapshot::Dec,
    origin: u64,
) -> Option<(rewrite::Slots, Vec<ImageRegion>)> {
    let gate = crate::syscall_gate();
    let (tp, x18) = (d.u32(), d.u32());
    let scratch = std::array::from_fn(|_| d.u32());
    let slots = rewrite::Slots { tp, x18, scratch };
    let n = d.count(32);
    let mut regions = Vec::with_capacity(n);
    for _ in 0..n {
        let (rel, size, trapped) = (d.u64(), d.u64(), d.u64() != 0);
        let m = d.count(16);
        let mut sites = Vec::with_capacity(m);
        for _ in 0..m {
            let at = origin.wrapping_add(d.u64());
            sites.push((at, get_site(d, gate)?));
        }
        let copied = (0..m).map(|_| d.u8() != 0).collect();
        regions.push(ImageRegion { at: origin.wrapping_add(rel), size, sites, trapped, copied });
    }
    Some((slots, regions))
}

/// The bytes of a placed region's stubs, one slot of [`STUB_WORDS`] for
/// each of its sites.
fn stub_bytes(r: &ImageRegion) -> usize {
    if r.size == 0 { 0 } else { r.sites.len() * STUB_WORDS * 4 }
}

/// The stubs of `regions` as they are now, one region's after another's:
/// kept after an image's pages, from which [`place_region`] reads them.
///
/// # Safety
/// Each region of `regions` MUST be mapped and readable, its stubs
/// written.
unsafe fn region_stubs(regions: &[ImageRegion]) -> Vec<u8> {
    let mut out = Vec::with_capacity(regions.iter().map(stub_bytes).sum());
    for r in regions.iter().filter(|r| stub_bytes(r) != 0) {
        // SAFETY: [ptr] the caller's guarantee: the region's stubs, written.
        out.extend_from_slice(unsafe {
            std::slice::from_raw_parts(r.at as *const u8, stub_bytes(r))
        });
    }
    out
}

/// The stubs [`region_stubs`] kept after an image's `len` bytes of pages in
/// `file` (`size` bytes), if `regions`' layout says the file holds them
/// and they were written for `slots`: `Err` if the file is not what the
/// layout says or cannot be read, `Ok(None)` if the stubs are for other
/// slots (each is then written afresh).
fn read_stubs(
    file: &std::fs::File,
    size: u64,
    len: u64,
    regions: &[ImageRegion],
    built: rewrite::Slots,
    slots: rewrite::Slots,
) -> Result<Option<Vec<u8>>, ()> {
    use std::os::unix::fs::FileExt;
    let bytes: usize = regions.iter().map(stub_bytes).sum();
    if size != len + bytes as u64 {
        return Err(());
    }
    if built != slots {
        return Ok(None);
    }
    let mut stubs = vec![0u8; bytes];
    file.read_exact_at(&mut stubs, len).map_err(|_| ())?;
    Ok(Some(stubs))
}

/// Map stub region `r` (exactly where it was, or, without `fixed`, only if
/// nothing is there) and write its stubs for this process, copied from
/// `kept` (its stubs as [`region_stubs`] kept them, written for `slots`)
/// where there are those, but each not the same wherever fwe and the image
/// are ([`copyable`]) written afresh: `None` if it cannot be placed, else
/// how many stubs were copied.
fn place_region(
    r: &ImageRegion,
    fixed: bool,
    slots: rewrite::Slots,
    kept: Option<&[u8]>,
) -> Option<usize> {
    // Sites made traps that the trap's handler carries out: no stubs.
    if r.size == 0 {
        for &(at, site) in &r.sites {
            note_trapped(at, site, 0);
        }
        return Some(0);
    }
    // The guest's room there is a place to take (`fwe_kernel::room`).
    let fixed = fixed || fwe_kernel::room::claim(r.at, r.size);
    let flags = libc::MAP_PRIVATE | libc::MAP_ANON | if fixed { libc::MAP_FIXED } else { 0 };
    // SAFETY: [ffi] a fresh anonymous mapping of fwe's where the region was:
    // inside fwe's own reservation (or the room just claimed) with
    // `fixed`, else wherever the host finds room, which is kept only if it
    // is that place.
    let p = unsafe {
        libc::mmap(
            r.at as *mut libc::c_void,
            r.size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            flags,
            STUB_TAG,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return None;
    }
    if p as u64 != r.at {
        // SAFETY: [ptr] the mapping just made, elsewhere.
        unsafe { fwe_kernel::room::unmap(p as u64, r.size) };
        return None;
    }
    note_stub_region(r.at, r.at + r.size);
    // The guest's memory, as other stub regions are: an `execve` releases it.
    fwe_kernel::mm::track(r.at, r.size);
    if let Some(kept) = kept {
        assert_eq!(kept.len(), stub_bytes(r), "a region's kept stubs, one slot for each site");
        // SAFETY: [ptr] the region just mapped, writable, at least as long as
        // its sites' slots.
        unsafe { std::ptr::copy_nonoverlapping(kept.as_ptr(), r.at as *mut u8, kept.len()) };
    }
    let mut copied = 0;
    let mut cursor = r.at;
    for (n, &(at, site)) in r.sites.iter().enumerate() {
        if r.trapped {
            note_trapped(at, site, cursor);
        } else {
            note_site(at, site);
        }
        if kept.is_some() && r.copied.get(n) == Some(&true) {
            copied += 1;
        } else {
            let words = region_stub(site, at, cursor, r.trapped, slots);
            for (i, w) in words.iter().enumerate() {
                // SAFETY: [ptr] inside the region just mapped, writable.
                unsafe { ((cursor + 4 * i as u64) as *mut u32).write(*w) };
            }
        }
        cursor += (STUB_WORDS * 4) as u64;
    }
    Some(copied)
}

/// Undo [`place_region`] for region `r` (`unmap`: one it mapped outside
/// fwe's own reservation): forgotten, its sites with it, and with `unmap`
/// its memory given back, to the guest's room where it is in it.
fn unplace_region(r: &ImageRegion, unmap: bool) {
    {
        let mut sites = SITES.lock();
        for &(at, _) in &r.sites {
            sites.remove(&at);
        }
    }
    if r.trapped {
        for &(at, _) in &r.sites {
            unnote_trapped(at);
        }
    }
    if r.size == 0 {
        return;
    }
    STUB_REGIONS.lock().unwrap_or_else(|e| e.into_inner()).remove(&r.at);
    fwe_kernel::mm::untrack(r.at, r.size);
    if unmap {
        // SAFETY: [ptr] a region `place_region` mapped, which nothing uses: its
        // sites are forgotten and its code was never made executable.
        unsafe { fwe_kernel::room::unmap(r.at, r.size) };
    }
}

/// Place each of `regions` ([`place_region`]; `fixed` says which go exactly
/// where they were), their stubs copied from `stubs` ([`region_stubs`])
/// where there are those: false, with those placed undone by `undo`, if
/// one cannot be.
fn place_regions(
    regions: &[ImageRegion],
    stubs: Option<&[u8]>,
    slots: rewrite::Slots,
    fixed: impl Fn(&ImageRegion) -> bool,
    undo: impl Fn(&[ImageRegion]),
) -> bool {
    let (mut from, mut copied, mut sites) = (0, 0, 0);
    for (i, r) in regions.iter().enumerate() {
        let n = stub_bytes(r);
        let kept = stubs.map(|s| &s[from..from + n]);
        from += n;
        match place_region(r, fixed(r), slots, kept) {
            Some(c) => copied += c,
            None => {
                undo(&regions[..i]);
                return false;
            }
        }
        sites += if r.size == 0 { 0 } else { r.sites.len() };
    }
    if fwe_kernel::timing::on() {
        fwe_kernel::timing::mark(&format!(
            "a prepared image's stubs: {copied} copied from it, {} written afresh",
            sites - copied
        ));
    }
    true
}

/// Make placed stub regions executable and visible to instruction fetch.
fn finish_regions(regions: &[ImageRegion]) {
    for r in regions.iter().filter(|r| r.size != 0) {
        // SAFETY: [ffi] a stub region just written.
        unsafe {
            libc::mprotect(
                r.at as *mut libc::c_void,
                r.size as usize,
                libc::PROT_READ | libc::PROT_EXEC,
            );
            flush_icache(r.at, r.size);
        }
        let page = fwe_kernel::mm::host_page_size();
        spare(
            (r.at + (r.sites.len() * STUB_WORDS * 4) as u64).div_ceil(page) * page,
            r.at + r.size,
        );
    }
}

/// Map `len` bytes of image `file` from `offset` at `addr`, writable and
/// private (macOS maps no file executable at once; its pages stay the
/// host's cached ones until written).
fn map_image_pages(file: &std::fs::File, addr: u64, len: u64, offset: u64) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: [ffi] replacing memory the caller owns for this code with the
    // image of it.
    let p = unsafe {
        libc::mmap(
            addr as *mut libc::c_void,
            len as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            file.as_raw_fd(),
            offset as libc::off_t,
        )
    };
    p != libc::MAP_FAILED
}

/// The mapping [`image_begin`] began, `[addr, addr + len)`, is prepared:
/// its pages, and its stub regions as offsets from it with their sites and
/// their stubs, written for `slots`, are kept under `key`.
///
/// # Safety
/// The range MUST be readable guest memory.
pub unsafe fn keep_image(key: &[u8], addr: u64, len: u64, slots: rewrite::Slots) {
    let Some(regions) = image_regions() else { return };
    let mut e = fwe_kernel::snapshot::Enc::new();
    put_regions(&mut e, &regions, addr, slots);
    // SAFETY: [guest] the caller's guarantee.
    let image = unsafe { std::slice::from_raw_parts(addr as *const u8, len as usize) };
    // SAFETY: [ptr] the regions this preparation placed, written.
    let stubs = unsafe { region_stubs(&regions) };
    fwe_kernel::prepcache::store_image(key, &e.into_bytes(), &[image, &stubs]);
}

/// Map the image kept under `key` at `[addr, addr + len)` with host
/// protections `prot`, its stub regions at their places with stubs written
/// for this process: `Ok(false)`, with nothing changed, if there is none
/// or a place is taken; an error (the host's errno) if the image replaced
/// the mapping but could not be given its protections.
pub fn map_image(
    key: &[u8],
    addr: u64,
    len: u64,
    prot: i32,
    slots: rewrite::Slots,
) -> Result<bool, fwe_kernel::host::HostErrno> {
    let Some((layout, file, size)) = fwe_kernel::prepcache::open_image(key) else {
        return Ok(false);
    };
    let mut d = fwe_kernel::snapshot::Dec::new(&layout);
    let Some((built, regions)) = get_regions(&mut d, addr) else { return Ok(false) };
    if d.finish().is_err() {
        return Ok(false);
    }
    let Ok(stubs) = read_stubs(&file, size, len, &regions, built, slots) else {
        return Ok(false);
    };
    // The stub regions first, each only where nothing is.
    let undo = |placed: &[ImageRegion]| {
        for r in placed {
            unplace_region(r, true);
        }
    };
    if !place_regions(&regions, stubs.as_deref(), slots, |_| false, &undo) {
        return Ok(false);
    }
    if !map_image_pages(&file, addr, len, 0) {
        undo(&regions);
        return Ok(false);
    }
    // SAFETY: [ffi] the mapping just made.
    if unsafe { libc::mprotect(addr as *mut libc::c_void, len as usize, prot) } != 0 {
        let e = fwe_kernel::host::last_errno();
        undo(&regions);
        return Err(e);
    }
    finish_regions(&regions);
    Ok(true)
}

/// The loader's image of a program (see [`crate::loader::load`]): its runs
/// of pages `runs` (address and length), loaded from `base` with the stub
/// arena `arena` as its stubs left it and its code `translated` to run by
/// translation, kept under `key` once prepared.
///
/// # Safety
/// The runs MUST be readable memory.
pub unsafe fn keep_load_image(
    key: &[u8],
    base: u64,
    runs: &[(u64, u64)],
    arena: &StubArena,
    translated: &[(u64, u64)],
    slots: rewrite::Slots,
) {
    let Some(regions) = image_regions() else { return };
    let mut e = fwe_kernel::snapshot::Enc::new();
    e.u64(arena.next - base);
    e.u64(arena.front_end.wrapping_sub(base));
    e.u64(translated.len() as u64);
    for &(at, len) in translated {
        e.u64(at - base);
        e.u64(len);
    }
    put_regions(&mut e, &regions, base, slots);
    // SAFETY: [ptr] the regions this preparation placed, written.
    let stubs = unsafe { region_stubs(&regions) };
    let mut parts: Vec<&[u8]> = Vec::with_capacity(runs.len() + 1);
    for &(at, len) in runs {
        // SAFETY: [guest] the caller's guarantee.
        parts.push(unsafe { std::slice::from_raw_parts(at as *const u8, len as usize) });
    }
    parts.push(&stubs);
    fwe_kernel::prepcache::store_image(key, &e.into_bytes(), &parts);
}

/// Where a kept image's stubs left its arenas ([`map_load_image`]).
pub struct MappedImage {
    /// The arena's next free place after the image.
    pub arena_next: u64,
    /// The end of what is free of the arena before the image.
    pub front_end: u64,
    /// Its code that runs by translation.
    pub translated: Vec<(u64, u64)>,
}

/// Map the loader's image kept under `key`, loaded from `base`, over runs
/// `runs` of fwe's own reservation `[start, end)` (mapped writable), with
/// its stubs where they were (in the reservation's arenas, or, where they
/// ran out, wherever nothing is): the arenas' next free places (after the
/// image, and the end of what is free before it) and the code to run by
/// translation, or `None` if there is no such image or a place is taken
/// (the runs might then hold some of it, to be written over).
pub fn map_load_image(
    key: &[u8],
    base: u64,
    (start, end): (u64, u64),
    runs: &[(u64, u64)],
    slots: rewrite::Slots,
) -> Option<MappedImage> {
    let total = runs.iter().map(|r| r.1).sum();
    let (layout, file, size) = fwe_kernel::prepcache::open_image(key)?;
    let mut d = fwe_kernel::snapshot::Dec::new(&layout);
    let arena_next = base + d.u64();
    let front_end = base.wrapping_add(d.u64());
    let translated: Vec<(u64, u64)> = (0..d.count(16)).map(|_| (base + d.u64(), d.u64())).collect();
    let (built, regions) = get_regions(&mut d, base)?;
    d.finish().ok()?;
    let stubs = read_stubs(&file, size, total, &regions, built, slots).ok()?;
    let mut offset = 0;
    for &(at, len) in runs {
        if !map_image_pages(&file, at, len, offset) {
            return None;
        }
        offset += len;
    }
    let ours = |r: &ImageRegion| r.at >= start && r.at + r.size <= end;
    let undo = |placed: &[ImageRegion]| {
        for r in placed {
            unplace_region(r, !ours(r));
        }
    };
    if !place_regions(&regions, stubs.as_deref(), slots, &ours, &undo) {
        return None;
    }
    finish_regions(&regions);
    Some(MappedImage { arena_next, front_end, translated })
}

/// Reserve `size` bytes near `[lo, hi)` satisfying `reachable`.
fn find_region(
    size: u64,
    page: u64,
    lo: u64,
    hi: u64,
    reachable: impl Fn(u64) -> bool,
) -> Result<u64, String> {
    let mut last_error = String::from("no candidate in range");
    let after = (hi + page - 1) & !(page - 1);
    let before = (lo & !(page - 1)).saturating_sub(size);
    // Outward from the code in both directions, over the whole window the
    // sites can reach: around a large library the nearest megabytes are
    // often taken (by its own reservation, its neighbours and earlier stub
    // regions).
    let steps = 2 * BRANCH_RANGE / PLACEMENT_STEP;
    let candidates = (0..steps).flat_map(|k| {
        [after.checked_add(k * PLACEMENT_STEP), before.checked_sub(k * PLACEMENT_STEP)]
    });
    // Never in the host's window, whose bottom the host maps from: there a
    // move into a fresh fwe would find the fresh image's own mappings in
    // the way (code in reach of the window, a program moved up to 1 TiB,
    // finds room below it).
    let candidates = candidates.flatten().filter(|&r| !fwe_kernel::room::in_window(r, size));
    for r in candidates.filter(|&r| r != 0 && reachable(r)) {
        match reserve_fixed(r, size, fwe_kernel::host::Kept::Filled) {
            Ok(()) => {
                fwe_kernel::mm::track(r, size);
                return Ok(r);
            }
            Err(e) => last_error = format!("{r:#x}: {e}"),
        }
    }
    // The first place free near the code: the guest's room's, where it is
    // held (never in the host's window).
    for hint in [after, before] {
        let p = if fwe_kernel::room::held() {
            match fwe_kernel::room::place(hint, size, fwe_kernel::mm::host_page_size()) {
                Some(p) => p as *mut libc::c_void,
                None => continue,
            }
        } else {
            // SAFETY: [ffi] a fresh inaccessible mapping; the address is only a
            // hint.
            unsafe {
                libc::mmap(
                    hint as *mut libc::c_void,
                    size as usize,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            }
        };
        if p == libc::MAP_FAILED {
            continue;
        }
        if reachable(p as u64) {
            fwe_kernel::mm::track(p as u64, size);
            return Ok(p as u64);
        }
        last_error = format!("host placed stubs at {:#x}, out of range", p as u64);
        // SAFETY: [ptr] releasing the mapping just made.
        unsafe { fwe_kernel::room::unmap(p as u64, size) };
    }
    Err(last_error)
}

/// Invalidate the instruction cache for freshly written code.
///
/// # Safety
/// The range MUST be mapped.
#[cfg(target_os = "macos")]
pub unsafe fn flush_icache(addr: u64, len: u64) {
    unsafe extern "C" {
        fn sys_icache_invalidate(start: *mut libc::c_void, len: libc::size_t);
    }
    // SAFETY: [ffi] guaranteed by the caller.
    unsafe { sys_icache_invalidate(addr as *mut libc::c_void, len as usize) }
}

/// Invalidate the instruction cache for freshly written code.
///
/// # Safety
/// The range MUST be mapped.
#[cfg(not(target_os = "macos"))]
pub unsafe fn flush_icache(_addr: u64, _len: u64) {}

#[cfg(test)]
mod tests {
    use super::*;

    const SLOTS: rewrite::Slots = rewrite::Slots { tp: 16, x18: 24, scratch: [32, 40, 48] };

    /// A mapping copies from its image the stubs that are the same wherever
    /// the image is mapped and in any fwe: not those materializing an
    /// address from their site's place, nor those naming fwe's gates.
    #[test]
    fn stubs_copied_are_those_the_same_wherever_mapped() {
        let copy = |site, trapped| copyable(site, 0x40_1000, 0x80_2000, trapped, SLOTS);
        // mrs x3, tpidr_el0; msr tpidr_el0, x3; add x0, x18, #1.
        assert!(copy(Site::ReadThreadPointer { rt: 3 }, false));
        assert!(copy(Site::WriteThreadPointer { rt: 3 }, false));
        assert!(copy(Site::X18 { insn: 0x9100_0640 }, false));
        assert!(copy(Site::X18 { insn: 0x9100_0640 }, true));
        // adrp x18, 0; adr x18, 0; blr x18 (its link register the site's).
        assert!(!copy(Site::X18 { insn: 0x9000_0012 }, false));
        assert!(!copy(Site::X18 { insn: 0x1000_0012 }, false));
        assert!(!copy(Site::X18 { insn: 0xd63f_0240 }, false));
        assert!(!copy(Site::X18 { insn: 0x9000_0012 }, true));
        assert!(!copy(Site::Syscall { gate: 0x1_0000_1000 }, false));
        assert!(!copy(Site::Flush { rt: 3, gate: 0x1_0000_1000 }, false));
    }

    /// An image's layout comes back with its stubs' slots and which of its
    /// sites' stubs a mapping copies, placed from wherever it is mapped.
    #[test]
    fn an_images_layout_comes_back() {
        let sites = vec![
            (0x40_1000, Site::ReadThreadPointer { rt: 3 }),
            (0x40_2000, Site::X18 { insn: 0x9000_0012 }),
        ];
        let regions = [
            ImageRegion { at: 0x80_0000, size: 0x4000, sites, trapped: false, copied: Vec::new() },
            ImageRegion {
                at: 0,
                size: 0,
                sites: vec![(0x40_3000, Site::ReadThreadPointer { rt: 4 })],
                trapped: true,
                copied: Vec::new(),
            },
        ];
        let mut e = fwe_kernel::snapshot::Enc::new();
        put_regions(&mut e, &regions, 0x40_0000, SLOTS);
        let bytes = e.into_bytes();
        let mut d = fwe_kernel::snapshot::Dec::new(&bytes);
        let (slots, back) = get_regions(&mut d, 0x1_0040_0000).expect("the layout's regions");
        assert!(d.finish().is_ok());
        assert_eq!(slots, SLOTS);
        assert_eq!(back.len(), 2);
        assert_eq!((back[0].at, back[0].size, back[0].trapped), (0x1_0080_0000, 0x4000, false));
        assert_eq!(
            back[0].sites,
            [
                (0x1_0040_1000, Site::ReadThreadPointer { rt: 3 }),
                (0x1_0040_2000, Site::X18 { insn: 0x9000_0012 })
            ]
        );
        assert_eq!(back[0].copied, [true, false]);
        assert_eq!((back[1].size, back[1].trapped, &back[1].copied[..]), (0, true, &[false][..]));
        assert_eq!(stub_bytes(&back[0]), 2 * STUB_WORDS * 4);
        assert_eq!(stub_bytes(&back[1]), 0);
    }

    /// What a move into a fresh fwe carries of the prepared code comes
    /// back as it was, its system calls' sites calling the new gate.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn prepared_code_is_carried_whole() {
        if !fwe_kernel::alone::in_own_process(module_path!(), "prepared_code_is_carried_whole") {
            return;
        }
        note_stub_region(0x5000_0000, 0x5000_4000);
        note_site(0x4000_0000, Site::Syscall { gate: 0x1_0000_1000 });
        note_site(0x4000_0010, Site::X18 { insn: 0xd61f_0240 });
        note_call_site(0x4000_0020, 0x9400_0010);
        COPIES.lock().insert(0x4800_0000, (5, 6));
        spare(0x5000_2000, 0x5000_4000);
        let mut e = fwe_kernel::snapshot::Enc::new();
        save(&mut e);
        let saved = e.into_bytes();
        STUB_REGIONS.lock().unwrap().clear();
        SITES.lock().clear();
        COPIES.lock().clear();
        CALL_SITES.lock().clear();
        CALL_STUBS.lock().unwrap().clear();
        let mut d = fwe_kernel::snapshot::Dec::new(&saved);
        load(&mut d, 0x1_0000_2000).unwrap();
        d.finish().unwrap();
        assert_eq!(SITES.lock().get(&0x4000_0000), Some(&Site::Syscall { gate: 0x1_0000_2000 }));
        assert_eq!(original(0x4000_0020, 0x9400_0040), 0x9400_0010);
        let mut again = fwe_kernel::snapshot::Enc::new();
        save(&mut again);
        assert_eq!(again.into_bytes(), saved);
    }

    #[test]
    fn forgetting_a_range_keeps_what_is_outside_it() {
        let m: Noted<u32> = Noted::new();
        for (at, v) in [(0x1000, 1), (0x2000, 2), (0x2ffc, 3), (0x3000, 4)] {
            m.lock().insert(at, v);
        }
        m.lock().gone(0x2000, 0x3000);
        let left: Vec<(u64, u32)> = m.lock().iter().map(|(&a, &v)| (a, v)).collect();
        assert_eq!(left, [(0x1000, 1), (0x3000, 4)]);
        m.lock().gone(0x5000, 0x6000);
        assert_eq!(m.lock().len(), 2);
    }

    /// Every address a noted map takes lies within the bounds [`forget`]
    /// looks at; a range past every one is outside them.
    #[test]
    fn noted_addresses_are_within_the_bounds() {
        let m: Noted<u32> = Noted::new();
        m.lock().insert(0x7000, 1);
        assert!(noted_in(0x7000, 0x7004));
        assert!(noted_in(0x6000, 0x8000));
        assert!(!noted_in(u64::MAX - 0x1000, u64::MAX));
    }

    #[test]
    fn stub_space_estimate() {
        let page = 0x4000;
        // No sites: a page for call stubs.
        assert_eq!(stub_space(&[0u8; 64], page), page);
        // One: its stub's page, rounding room, and a page for call stubs.
        let one = 0xd53b_d049u32.to_le_bytes(); // mrs x9, tpidr_el0
        assert_eq!(stub_space(&one, page), 3 * page);
    }

    #[test]
    fn arena_hands_out_reachable_space() {
        let mut arena = StubArena { next: 0x1000, end: 0x3000, front_start: 0, front_end: 0 };
        assert_eq!(arena.take(0x1000, |_| true), Some(0x1000));
        assert_eq!(arena.take(0x1000, |_| false), None);
        assert_eq!(arena.take(0x1000, |_| true), Some(0x2000));
        assert_eq!(arena.take(0x1000, |_| true), None);
        // Before the image too: from its end down, where reachable.
        let mut arena =
            StubArena { next: 0x9000, end: 0xa000, front_start: 0x1000, front_end: 0x4000 };
        assert_eq!(arena.take(0x1000, |at| at < 0x5000), Some(0x3000));
        assert_eq!(arena.take(0x1000, |at| at == 0x9000), Some(0x9000));
        assert_eq!(arena.take(0x1000, |_| true), Some(0x2000));
        assert_eq!(arena.take(0x2000, |_| true), None);
        assert_eq!(arena.take(0x1000, |_| true), Some(0x1000));
    }

    fn page() -> u64 {
        fwe_kernel::host::sys::sysconf(libc::_SC_PAGESIZE) as u64
    }

    #[test]
    fn redirects_thread_pointer_accesses_to_reachable_stubs() {
        let page = page();
        // SAFETY: [ffi] a fresh mapping owned by the test.
        let code = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        } as u64;
        let insns: [u32; 3] = [0xd53b_d049, rewrite::SVC0, 0xd51b_d040];
        for (i, w) in insns.iter().enumerate() {
            // SAFETY: [ptr] inside the mapping.
            unsafe { ((code + 4 * i as u64) as *mut u32).write(*w) };
        }
        // SAFETY: [guest] the mapping is ours, writable and not executing.
        let stats = unsafe {
            prepare(
                code,
                12,
                rewrite::Slots { tp: 8, x18: 16, scratch: [24, 32, 40] },
                page,
                None,
                None,
                None,
            )
        }
        .unwrap();
        // The system call has a stub where there is a gate to call.
        let gate = crate::syscall_gate();
        let stubs = if gate == 0 { 2 } else { 3 };
        assert_eq!(stats, Prepared { syscalls: 1, stubs, ..Prepared::default() });
        // SAFETY: [ptr] reading the rewritten code.
        let read = |a: u64| unsafe { (a as *const u32).read() };
        let stub_of = |site: u64| {
            let b = read(site);
            assert_eq!(b & 0xfc00_0000, 0x1400_0000, "site is a branch");
            let offset = (((b & 0x03ff_ffff) << 6) as i32 >> 4) as i64;
            (site as i64 + offset) as u64
        };
        for site in [code, code + 8] {
            let stub = stub_of(site);
            // The stub ends with a branch back to the instruction after the site.
            // mrs x9, tpidr_el0 and msr tpidr_el0, x0: four words each.
            let words = 4;
            let back = read(stub + 4 * (words - 1));
            assert_eq!(rewrite::branch(stub + 4 * (words - 1), site + 4), Some(back));
        }
        if gate == 0 {
            assert_eq!(read(code + 4), rewrite::TRAP);
        } else {
            // Its stub calls the gate, then branches back past it.
            let stub = stub_of(code + 4);
            assert_eq!(read(stub + 40) as u64 | (read(stub + 44) as u64) << 32, gate);
            assert_eq!(rewrite::branch(stub + 36, code + 8), Some(read(stub + 36)));
        }
    }

    /// A range's preparation is kept with the pages runs wrote, which a
    /// later run adds to.
    #[test]
    fn kept_preparation_carries_the_pages_written() {
        let key = format!("prepare-test-{}", std::process::id()).into_bytes();
        keep(&key, &Kept { noted: vec![(8, 0xd400_0001, 1)], deferred: 2, hot: vec![3, 1] });
        let k = kept(&key).unwrap();
        assert_eq!((k.noted, k.deferred, k.hot), (vec![(8, 0xd400_0001, 1)], 2, vec![3, 1]));
    }
}
