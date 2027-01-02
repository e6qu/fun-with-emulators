//! Named FIFOs, as Linux has them, where macOS differs.
//!
//! On Linux, once the last writer of a FIFO closes, its readers are
//! readable (`read` returns end-of-file) and `poll` and `epoll` report
//! `POLLHUP` for as long as no writer comes: every reader but one opened
//! with `O_NONBLOCK` while no writer was there, which is not hung up until
//! a writer has come. macOS's `read` returns end-of-file too, but neither
//! `kqueue` nor `poll` reports anything, so a reader that waits with them
//! never learns it. `select` does: the host's FIFO is a pair of sockets,
//! and the reading one is readable once its writers have gone, as Linux's
//! is. fwe waits that watch a FIFO's read end look with it between short
//! slices ([`probe`]). It reads nothing, so another reader of the FIFO (a
//! process can hold one only to keep it open) loses no data to the look.
//!
//! The host forgets the end-of-file, for every reader, at the first read
//! of the FIFO that returns no bytes: the end, or `EAGAIN` or `EINTR`
//! while the last writer closes. A reader that waits then is never woken
//! by `select`, and a later reader's `read` still returns the end. The
//! host marks it again whenever a last writer closes, so fwe puts it back
//! by being one: after each read of a FIFO that returned nothing, the
//! reader opens the FIFO to write and closes it ([`restore`]), which marks
//! the end if no other writer is there and changes nothing if one is. The
//! read counts as under way until then.
//!
//! `select` finds the reader readable for data too, so the probe asks the
//! host how much is waiting after it: none, and the writers have gone.
//! The two looks are not one: a read that takes the data between them
//! leaves a reader `select` found readable with nothing waiting, its
//! writers still there. So each read of a FIFO by an fwe process, through
//! any descriptor of it, is told to every other ([`reading`]): while it is
//! under way, an entry in a table every fwe process of the user maps
//! ([`crate::procstore::Area::FifoReads`]) holds its process and the
//! FIFO's key, and the count of the key's slot is raised as it starts. A
//! probe that finds a read of its FIFO under way before it looks, or the
//! count moved since, is unsure ([`Probe::Unsure`]): it reports neither a
//! hang-up nor its absence, and the next looks again
//! (verify/tla/FifoHangUp.tla). A read whose process has ended (or is a
//! zombie) can have made the host forget the end and never put it back:
//! the probe that finds its entry frees it and puts the end back itself.
//!
//! A writer of fwe's made to put the end back lets a reader waiting in a
//! blocking `open` through, as any writer would; an open of fwe's that it
//! let through, the writers gone again, waits again ([`restores_before`],
//! [`let_through_by_restore`]). As the end stays marked, a blocking open
//! takes a hang-up it finds as it begins for the end of writers gone
//! before it, which lets nothing through on Linux, unless a writer of fwe's
//! opened the FIFO since ([`writers_made_since`]). And a reader opened with
//! `O_NONBLOCK` while no writer is there is held not hung up until a writer
//! is seen ([`opened_for_reading`], [`hang_up`]) (verify/tla/FifoOpen.tla).
//!
//! Reads, writes and opens by processes that are not fwe's are not told: a
//! read that takes the data between the looks makes the probe report a
//! hang-up with the writers still there (a read that then finds nothing and
//! does not end, `EAGAIN`, shows the writers there, and an edge-triggered
//! set takes a hang-up after it as news,
//! [`crate::epoll::read_found_nothing`]); one that returns the end makes
//! the host forget it for every reader.
//!
//! Whether a descriptor is a FIFO's a read asks the host once for each
//! file at its number ([`changed`] forgets it as the number is closed or
//! made anew), and again for each read of a FIFO, whose key is its file's.
//!
//! Anonymous pipes need none of this: the host reports their writer's end.

use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

/// What a probe found: the writers have gone, data is waiting, neither, or
/// it cannot tell (a read of the FIFO overlapped it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    HungUp,
    Data,
    Nothing,
    Unsure,
}

/// FIFOs' slots: a FIFO's reads are counted in the slot its host device
/// and inode make; a probe is unsure for the reads started of every FIFO
/// of its slot.
const SLOTS: usize = 256;
/// Reads of FIFOs under way at once, in all of the user's fwe processes
/// (another waits for an entry to be free).
const ENTRIES: usize = 512;
/// The table's words ([`crate::procstore::Area::FifoReads`]): for each
/// slot, its count of the reads started, of the ends being put back, of
/// those put back, of the opens to write of fwe's under way, and the last
/// such open's number; the entries, each a read's process (its host pid)
/// and, above it, its FIFO's key (0: free); and the count of opens to write
/// of fwe's made, which numbers them.
const WORDS: usize = 5 * SLOTS + ENTRIES + 1;
/// The table's size.
pub(crate) const BYTES: usize = WORDS * 8;

/// How long a read naps while every entry is taken.
const NAP_NS: i64 = 200_000;

fn table() -> &'static [AtomicU64] {
    &crate::procstore::area(crate::procstore::Area::FifoReads)[..WORDS]
}

/// Each slot's count of reads started.
fn counts() -> &'static [AtomicU64] {
    &table()[..SLOTS]
}

/// Each slot's ends being put back now ([`restore`]).
fn restoring() -> &'static [AtomicU64] {
    &table()[SLOTS..2 * SLOTS]
}

/// Each slot's count of ends put back.
fn restored() -> &'static [AtomicU64] {
    &table()[2 * SLOTS..3 * SLOTS]
}

/// Each slot's opens to write of fwe's under way ([`writer_opening`]).
fn opening() -> &'static [AtomicU64] {
    &table()[3 * SLOTS..4 * SLOTS]
}

/// Each slot's last open to write of fwe's made: its number.
fn last_opened() -> &'static [AtomicU64] {
    &table()[4 * SLOTS..5 * SLOTS]
}

/// The entries of reads under way.
fn entries() -> &'static [AtomicU64] {
    &table()[5 * SLOTS..5 * SLOTS + ENTRIES]
}

/// The count of opens to write of fwe's made.
fn opened() -> &'static AtomicU64 {
    &table()[5 * SLOTS + ENTRIES]
}

/// A named FIFO's place in the table: its slot, and 23 more bits of its
/// host device and inode, which an entry holds so that only reads of the
/// FIFO itself leave its probe unsure or are put back by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key {
    slot: usize,
    id: u64,
}

impl Key {
    /// The bits above an entry's pid: the slot plus 1, then the id.
    fn tag(self) -> u64 {
        (self.slot as u64 + 1) | self.id << 9
    }
}

/// The key of the named FIFO `fd` is a descriptor of, if it is one (an
/// anonymous pipe has no device).
fn key_of(fd: i32) -> Option<Key> {
    let mut st: libc::stat = crate::host::sys::zeroed();
    if crate::host::sys::fstat(fd, &mut st) != 0 {
        return None;
    }
    key_of_stat(&st)
}

fn key_of_stat(st: &libc::stat) -> Option<Key> {
    if st.st_mode & libc::S_IFMT != libc::S_IFIFO || st.st_dev == 0 {
        return None;
    }
    const MIX: u64 = 0x9e37_79b9_7f4a_7c15;
    let h = (crate::host::dev_of(st).wrapping_mul(MIX) ^ st.st_ino).wrapping_mul(MIX);
    Some(Key { slot: (h >> 32) as usize % SLOTS, id: h & ((1 << 23) - 1) })
}

/// The entry of a read of the FIFO of `key` by host process `pid`.
fn entry_of(pid: i32, key: Key) -> u64 {
    u64::from(pid as u32) | key.tag() << 32
}

/// Whether the process of entry `v` has ended: gone, or a zombie, whose
/// threads read no more (pid 0: one of a program that ran `execve`,
/// [`left_by`]). This process has not.
fn ended(v: u64) -> bool {
    let pid = v as u32 as i32;
    pid != crate::host::pid().get()
        && !crate::ids::HostPid::new(pid)
            .and_then(crate::procreg::host_info)
            .is_some_and(|(_, _, zombie)| !zombie)
}

/// What each guest descriptor is known to be for its reads: its kind
/// ([`KIND`]), and above it a count [`changed`] raises, so that the kind of
/// the file a number named is never written as a later file's.
static KINDS: [AtomicU64; crate::fdtable::GUEST_CAP as usize] =
    [const { AtomicU64::new(0) }; crate::fdtable::GUEST_CAP as usize];

/// A descriptor's kind: not asked of the host, a named FIFO's, or
/// another's.
const UNKNOWN: u64 = 0;
const NAMED: u64 = 1;
const OTHER: u64 = 2;
/// A word of [`KINDS`]: its kind, and one [`changed`] above it.
const KIND: u64 = 3;
const CHANGED: u64 = 4;

/// The guest descriptors opened with `O_NONBLOCK` while no writer was
/// there, not hung up until one is seen ([`hang_up`]): the opens to write
/// of fwe's made before, plus 1 (0: not waiting).
static WAITING_FOR_WRITER: [AtomicU64; crate::fdtable::GUEST_CAP as usize] =
    [const { AtomicU64::new(0) }; crate::fdtable::GUEST_CAP as usize];

std::thread_local! {
    /// The FIFO this thread's open just made, opened with `O_NONBLOCK`
    /// while no writer was there ([`opened_for_reading`]), and the opens to
    /// write of fwe's made before, for [`made`].
    static OPENED_WAITING: std::cell::Cell<(i32, u64)> = const { std::cell::Cell::new((-1, 0)) };
}

/// Descriptor `fd` is closed or made anew: what it was is forgotten.
pub fn changed(fd: i32) {
    // TEMP-FIFO-DEBUG
    if !cfg!(test) {
        debug_dump(fd);
    }
    if let Some(i) = usize::try_from(fd).ok().filter(|&i| i < KINDS.len()) {
        let _ = KINDS[i]
            .try_update(SeqCst, SeqCst, |v| Some((v & !KIND | UNKNOWN).wrapping_add(CHANGED)));
        WAITING_FOR_WRITER[i].store(0, SeqCst);
    }
}

/// Descriptors `fds` are made by the call that just ran: each is
/// [`changed`], and if the call was an open that found no writer of the
/// FIFO it opened with `O_NONBLOCK`, its descriptor waits for one
/// ([`opened_for_reading`]).
pub fn made(fds: &[i32]) {
    let (waiting, writers) = OPENED_WAITING.with(|o| o.replace((-1, 0)));
    for &fd in fds {
        changed(fd);
        if fd == waiting
            && let Some(w) = usize::try_from(fd).ok().and_then(|i| WAITING_FOR_WRITER.get(i))
        {
            // TEMP-FIFO-DEBUG
            eprintln!("[fifo-debug] pid {} fd {fd} waits for a writer", crate::host::pid().get());
            w.store(writers + 1, SeqCst);
        }
    }
}

/// A read of a FIFO under way, in its entry from its start to its end
/// ([`reading`]), and the descriptor it reads through.
#[must_use = "the read is under way until this is dropped"]
pub struct Reading(Option<(&'static AtomicU64, i32, Key)>);

/// Call `nr` with arguments `a` is about to run: if it reads through a
/// descriptor of a named FIFO (`read`, `readv`, `preadv2`, `splice` and
/// `vmsplice` out of a pipe), it is under way until what this returns is
/// given its result ([`Reading::ended`]) or dropped, after the host's call.
pub fn reading(nr: u64, a: &[u64; 6]) -> Reading {
    use fwe_abi::nr::{PREADV2, READ, READV, SPLICE, VMSPLICE};
    if cfg!(target_os = "linux") || !matches!(nr, READ | READV | PREADV2 | SPLICE | VMSPLICE) {
        return Reading(None);
    }
    let fd = a[0] as i32;
    let Some(w) = usize::try_from(fd).ok().and_then(|i| KINDS.get(i)) else {
        return Reading(None);
    };
    let seen = w.load(SeqCst);
    if seen & KIND == OTHER {
        return Reading(None);
    }
    let key = key_of(fd);
    let kind = if key.is_some() { NAMED } else { OTHER };
    if seen & KIND != kind {
        // Unless the number changed since: the host told of the file before.
        let _ = w.compare_exchange(seen, seen & !KIND | kind, SeqCst, SeqCst);
    }
    Reading(key.map(|k| (enter(k), fd, k)))
}

impl Reading {
    /// The host's call returned `r`: one that read nothing can have made
    /// the host forget the end-of-file, which is put back ([`restore`])
    /// before the read ends; one that read data shows a writer there.
    pub fn ended(mut self, r: i64) {
        if let Some((w, fd, key)) = self.0.take() {
            if r <= 0 {
                // TEMP-FIFO-DEBUG
                eprintln!(
                    "[fifo-debug] pid {} read fd {fd} ended {r} at {}",
                    crate::host::pid().get(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_micros() % 100_000_000)
                );
            }
            if r <= 0 {
                restore(fd, key);
            } else if let Some(waits) =
                usize::try_from(fd).ok().and_then(|i| WAITING_FOR_WRITER.get(i))
            {
                waits.store(0, SeqCst);
            }
            w.store(0, SeqCst);
        }
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        if let Some((w, fd, _)) = self.0 {
            // TEMP-FIFO-DEBUG
            eprintln!(
                "[fifo-debug] pid {} read fd {fd} dropped without its result",
                crate::host::pid().get()
            );
            w.store(0, SeqCst);
        }
    }
}

/// The entry of a read of the FIFO of `key`, under way from now on: a free
/// one, or one of a process that has ended, waiting while there is none.
fn enter(key: Key) -> &'static AtomicU64 {
    let me = entry_of(crate::host::pid().get(), key);
    let take = |w: &AtomicU64, v: u64| w.compare_exchange(v, me, SeqCst, SeqCst).is_ok();
    loop {
        let e = entries();
        let taken = e.iter().find(|w| w.load(SeqCst) == 0 && take(w, 0)).or_else(|| {
            e.iter().find(|w| {
                let v = w.load(SeqCst);
                v != 0 && ended(v) && take(w, v)
            })
        });
        if let Some(w) = taken {
            // Raised once the entry is there: a probe that looked through
            // the entries before it finds the count moved.
            counts()[key.slot].fetch_add(1, SeqCst);
            return w;
        }
        crate::thread::nap_ns(NAP_NS);
    }
}

/// Put back the end-of-file of the FIFO reader `fd` (of `key`) is of, that
/// the host forgot at a read that returned nothing: open it to write, as
/// the one writer if no other is there, and close it, as the host marks
/// the end when its last writer closes. Counted in the slot's ends being
/// put back, then put back ([`let_through_by_restore`]). A fork waits
/// while the writer is open ([`crate::fs::PREOPENED`] is held across it),
/// so no child holds it.
fn restore(fd: i32, key: Key) {
    restoring()[key.slot].fetch_add(1, SeqCst);
    if let Some(path) = crate::fs::host_path_of(fd).and_then(|p| std::ffi::CString::new(p).ok()) {
        let _held = crate::fs::PREOPENED.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: [ffi] a NUL-terminated path; does not wait (a reader,
        // this one, is there).
        let w = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_WRONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        // TEMP-FIFO-DEBUG
        let e = crate::host::last_errno().raw();
        eprintln!(
            "[fifo-debug] pid {} restore fd {fd} slot {} open {w} errno {e}",
            crate::host::pid().get(),
            key.slot
        );
        if w >= 0 {
            crate::host::sys::close(w);
        }
    } else {
        // TEMP-FIFO-DEBUG
        eprintln!("[fifo-debug] pid {} restore fd {fd}: no path", crate::host::pid().get());
    }
    restored()[key.slot].fetch_add(1, SeqCst);
    restoring()[key.slot].fetch_sub(1, SeqCst);
}

/// Whether an end of a FIFO of `key`'s slot is being put back now: its
/// writer can be open.
fn restoring_now(key: Key) -> bool {
    restoring()[key.slot].load(SeqCst) > 0
}

/// Whether a read of the FIFO of `key` is under way, by any fwe process.
/// The entry of a read whose process has ended is freed, and the end that
/// read can have made the host forget is put back through `fd`.
fn under_way(fd: i32, key: Key) -> bool {
    let mut busy = false;
    let mut left = false;
    for w in entries() {
        let v = w.load(SeqCst);
        if v >> 32 != key.tag() {
            continue;
        }
        if ended(v) {
            left |= w.compare_exchange(v, 0, SeqCst, SeqCst).is_ok();
        } else {
            busy = true;
        }
    }
    if left {
        restore(fd, key);
    }
    busy
}

/// Host process `pid` starts fwe's work anew (a run's first process, one
/// that ran `execve`, a fork child, as [`crate::thread::clear_left_for`]
/// clears what it shows): an entry of its pid is of a read of its program
/// before, or of an earlier process of its pid, and under way no more. It
/// is marked ended (pid 0), not freed: that read can have made the host
/// forget the end, which the probe that finds it puts back.
pub fn left_by(pid: crate::ids::HostPid) {
    let pid = pid.get() as u32;
    for w in entries() {
        let v = w.load(SeqCst);
        if v != 0 && v as u32 == pid {
            let _ = w.compare_exchange(v, v & !u64::from(u32::MAX), SeqCst, SeqCst);
        }
    }
}

/// Whether `fd` is the read end of a named FIFO (one the host would not
/// report the writers' end of).
pub fn is_reader(fd: i32) -> bool {
    if cfg!(target_os = "linux") {
        // The host is Linux: it reports a FIFO's writers going itself.
        return false;
    }
    let mut st: libc::stat = crate::host::sys::zeroed();
    if crate::host::sys::fstat(fd, &mut st) != 0 || st.st_mode & libc::S_IFMT != libc::S_IFIFO {
        return false;
    }
    // An anonymous pipe, which the host gives no device (a named FIFO has
    // its file system's, unlinked or not): the host reports its writers'
    // going.
    if st.st_dev == 0 {
        return false;
    }
    let access = crate::host::sys::fcntl(fd, libc::F_GETFL, 0) & libc::O_ACCMODE;
    access != libc::O_WRONLY && crate::fs::host_path_of(fd).is_some()
}

/// Look at FIFO reader `fd` without blocking, and without reading.
pub fn probe(fd: i32) -> Probe {
    if fd < 0 {
        return Probe::Nothing;
    }
    // The reads of its slot started before the looks, and whether one is
    // under way: one could take what makes it readable between them, or
    // make the host forget the end before it is put back.
    let key = key_of(fd);
    let before = key.map(|k| counts()[k.slot].load(SeqCst));
    let busy = key.is_some_and(|k| under_way(fd, k));
    let moved = || key.map(|k| counts()[k.slot].load(SeqCst)) != before;
    // TEMP-FIFO-DEBUG
    let note = |r: Probe, readable: bool, waiting: i32| {
        let pids: Vec<u64> = key.map_or(Vec::new(), |k| {
            entries().iter().map(|w| w.load(SeqCst)).filter(|v| v >> 32 == k.tag()).collect()
        });
        debug_probe(
            fd,
            format!(
                "{r:?} busy {busy} moved {} readable {readable} waiting {waiting} entries {pids:x?} count {:?}",
                moved(),
                key.map(|k| counts()[k.slot].load(SeqCst))
            ),
        );
        r
    };
    if !readable(fd) {
        return note(if busy || moved() { Probe::Unsure } else { Probe::Nothing }, false, 0);
    }
    let mut waiting: libc::c_int = 0;
    // SAFETY: [ffi] a valid out-parameter.
    if unsafe { libc::ioctl(fd, libc::FIONREAD, &mut waiting) } == 0 && waiting > 0 {
        return note(Probe::Data, true, waiting);
    }
    // Readable with nothing to read: end-of-file, the writers gone, unless a
    // read under way, or started since the first look, took the data
    // `select` found.
    if busy || moved() {
        return note(Probe::Unsure, true, waiting);
    }
    note(Probe::HungUp, true, waiting)
}

// TEMP-FIFO-DEBUG: the last probes of each descriptor, told as it closes.
// fork: debug only, taken briefly; a child of a fork as it is held waits.
static DEBUG_PROBES: std::sync::Mutex<Vec<(i32, String)>> = std::sync::Mutex::new(Vec::new());

// TEMP-FIFO-DEBUG
fn debug_probe(fd: i32, line: String) {
    let mut v = DEBUG_PROBES.lock().unwrap_or_else(|e| e.into_inner());
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() % 100_000_000);
    v.push((fd, format!("{at} {line}")));
    let n = v.iter().filter(|(f, _)| *f == fd).count();
    if n > 40
        && let Some(i) = v.iter().position(|(f, _)| *f == fd)
    {
        v.remove(i);
    }
}

// TEMP-FIFO-DEBUG
fn debug_dump(fd: i32) {
    let mut v = DEBUG_PROBES.lock().unwrap_or_else(|e| e.into_inner());
    if v.iter().any(|(f, _)| *f == fd) {
        for (_, l) in v.iter().filter(|(f, _)| *f == fd) {
            eprintln!("[fifo-debug] pid {} fd {fd} probe {l}", crate::host::pid().get());
        }
        v.retain(|(f, _)| *f != fd);
    }
}

/// Whether `select` finds `fd` readable now.
fn readable(fd: i32) -> bool {
    // A set of the bits up to `fd`, however high: the host's `select`
    // takes any number of descriptors in its unlimited form.
    let mut set = vec![0u32; fd as usize / 32 + 1];
    set[fd as usize / 32] |= 1 << (fd % 32);
    let mut tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
    // SAFETY: [ffi] `set` spans `fd + 1` bits; `tv` is a zero timeout.
    let n = unsafe {
        select_any(
            fd + 1,
            set.as_mut_ptr().cast(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut tv,
        )
    };
    n > 0 && set[fd as usize / 32] & (1 << (fd % 32)) != 0
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    /// `select` without the `FD_SETSIZE` bound (`_DARWIN_UNLIMITED_SELECT`).
    #[link_name = "select$DARWIN_EXTSN"]
    fn select_any(
        n: libc::c_int,
        r: *mut libc::fd_set,
        w: *mut libc::fd_set,
        e: *mut libc::fd_set,
        t: *mut libc::timeval,
    ) -> libc::c_int;
}

#[cfg(not(target_os = "macos"))]
use libc::select as select_any;

/// What a blocking open's first end of a FIFO found as it opened
/// ([`first_end`]): the opens to write of fwe's made before it
/// ([`writers_before`]), the ends put back by then and whether one was
/// being put back, and whether the end was marked, data waiting, or a
/// probe could not tell.
pub struct FirstEnd {
    key: Key,
    writers: u64,
    restored: u64,
    restoring: bool,
    found: bool,
}

/// [`FirstEnd`] of reader `fd`, just opened, `writers` noted before it
/// opened.
pub fn first_end(fd: i32, writers: u64) -> Option<FirstEnd> {
    let key = key_of(fd)?;
    let restored = restored()[key.slot].load(SeqCst);
    let restoring = restoring()[key.slot].load(SeqCst) > 0;
    let found = probe(fd) != Probe::Nothing;
    Some(FirstEnd { key, writers, restored, restoring, found })
}

impl FirstEnd {
    /// Whether what reader `fd` of the same FIFO shows now is of a writer
    /// that came since the first end opened, which lets the open through
    /// as Linux's: data, or the end marked, where the first end found
    /// nothing, or where a writer's open of fwe's was made since. Data or
    /// an end there as the first end opened is of writers gone before the
    /// open (another reader holds the FIFO open), which lets nothing
    /// through on Linux; an end marked since by one put back is no
    /// writer's.
    pub fn came(&self, fd: i32) -> bool {
        let made = writers_made_since(fd, self.writers);
        let moved = self.restoring
            || restoring()[self.key.slot].load(SeqCst) > 0
            || restored()[self.key.slot].load(SeqCst) != self.restored;
        match probe(fd) {
            Probe::Data => !self.found || made,
            Probe::HungUp => made || (!self.found && !moved),
            Probe::Nothing | Probe::Unsure => false,
        }
    }
}

/// Put back the end of the FIFO reader `fd` is of, if it is one: a
/// blocking open's before it waits, so that the end is marked if no
/// writer is there ([`restores_before`]).
pub fn put_back(fd: i32) {
    if let Some(key) = key_of(fd) {
        restore(fd, key);
    }
}

/// The ends of a FIFO put back so far, and the opens to write of fwe's
/// made ([`restores_before`]).
pub struct Restores(Key, u64, u64);

/// What a blocking open of the FIFO `fd` is a reader of notes before it
/// waits, the end put back ([`put_back`]), if the end is marked (no writer
/// is there, so the wait waits): the opens to write of fwe's made, then
/// the ends put back so far ([`let_through_by_restore`]). None if data is
/// waiting (a writer can be there) or a writer is (or a read is under
/// way): then whatever lets it through, it returns.
pub fn restores_before(fd: i32) -> Option<Restores> {
    let key = key_of(fd)?;
    let writers = writers_before();
    let n = restored()[key.slot].load(SeqCst);
    (probe(fd) == Probe::HungUp).then_some(Restores(key, n, writers))
}

/// Whether `fd`, the reader a blocking open of the FIFO `before` is of
/// made, was let through by a writer of fwe's that put back the end
/// ([`restore`]): one was, or is being, put back since, no open to write
/// of fwe's of the FIFO's slot overlapped the wait, and no data is
/// waiting (the end marked, or a writer of fwe's putting one back open).
/// On Linux the open waits on; it waits again. (A writer of another
/// process that came and went as well, without writing, is taken for
/// none.)
pub fn let_through_by_restore(fd: i32, before: &Restores) -> bool {
    let Restores(key, n, writers) = *before;
    (restoring()[key.slot].load(SeqCst) > 0 || restored()[key.slot].load(SeqCst) != n)
        && !writers_since(fd, writers)
        && probe(fd) != Probe::Data
}

/// An open of a FIFO to write by this process, under way until what this
/// returns is dropped: a blocking reader's open that finds the end marked
/// as it begins takes it for a writer that came since if one of its FIFO's
/// slot overlapped it ([`writers_since`]).
pub struct WriterOpening(Option<Key>);

/// [`WriterOpening`] of the FIFO of `st`, begun (none if it is no named
/// FIFO).
pub fn writer_opening(st: &libc::stat) -> WriterOpening {
    let key = key_of_stat(st);
    if let Some(k) = key {
        opening()[k.slot].fetch_add(1, SeqCst);
    }
    WriterOpening(key)
}

impl Drop for WriterOpening {
    fn drop(&mut self) {
        if let Some(k) = self.0 {
            let n = opened().fetch_add(1, SeqCst) + 1;
            last_opened()[k.slot].fetch_max(n, SeqCst);
            // TEMP-FIFO-DEBUG
            eprintln!(
                "[fifo-debug] pid {} writer opened slot {} n {n}",
                crate::host::pid().get(),
                k.slot
            );
            opening()[k.slot].fetch_sub(1, SeqCst);
        }
    }
}

/// The opens to write of fwe's made so far: what a blocking reader's open
/// notes before its first end of the FIFO is open ([`writers_since`]).
pub fn writers_before() -> u64 {
    opened().load(SeqCst)
}

/// Whether an open to write of fwe's of a FIFO of the slot of the FIFO
/// `fd` is a reader of is under way, or was made since `before`
/// ([`writers_before`]).
pub fn writers_since(fd: i32, before: u64) -> bool {
    key_of(fd).is_some_and(|k| opening()[k.slot].load(SeqCst) > 0) || writers_made_since(fd, before)
}

/// Whether an open to write of fwe's of a FIFO of the slot of the FIFO
/// `fd` is a reader of was made since `before` ([`writers_before`]).
pub fn writers_made_since(fd: i32, before: u64) -> bool {
    key_of(fd).is_some_and(|k| last_opened()[k.slot].load(SeqCst) > before)
}

/// The guest's open of a FIFO of `st` with Linux `flags` made host
/// descriptor `fd`: a reader opened with `O_NONBLOCK` while no writer is
/// there waits for one before it is hung up, as Linux's does. Whether one
/// is there is what the host tells once the end is marked if none is
/// ([`restore`]). [`made`] notes it for the descriptor's number.
pub fn opened_for_reading(fd: i32, st: &libc::stat, flags: u64) {
    use fwe_abi::fcntl as f;
    if cfg!(target_os = "linux")
        || flags & f::O_ACCMODE != f::O_RDONLY
        || flags & (f::O_NONBLOCK | f::O_PATH) != f::O_NONBLOCK
    {
        return;
    }
    let Some(key) = key_of_stat(st) else { return };
    let writers = writers_before();
    restore(fd, key);
    // (Not marked while another writer of fwe's that puts the end back is
    // open: no writer need be there. A read under way, which leaves the
    // probe unsure, waits only with a writer there: a read of a FIFO with
    // none returns at once.)
    let found = probe(fd);
    // TEMP-FIFO-DEBUG
    eprintln!(
        "[fifo-debug] pid {} nonblocking reader fd {fd} slot {} probe {found:?} restoring {} writers {writers}",
        crate::host::pid().get(),
        key.slot,
        restoring_now(key)
    );
    if found == Probe::HungUp || restoring_now(key) {
        OPENED_WAITING.with(|o| o.set((fd, writers)));
    }
}

/// How long a wait that watches FIFO readers sleeps between probes.
pub const SLICE_MS: i32 = 20;

/// Whether a wait for `fd` to be readable looks between slices for a
/// hang-up the host does not report: a FIFO's read end's, or a pty
/// master's ([`crate::pty::hung_up`]).
pub fn watched(fd: i32) -> bool {
    is_reader(fd) || crate::pty::is_master(fd)
}

/// Whether `fd`, a descriptor [`watched`] says is, has hung up (a pty
/// master's slave might have left data to read, as Linux reports it):
/// `None` when a probe cannot tell ([`Probe::Unsure`]). A reader waiting
/// for a writer ([`opened_for_reading`]) has not, until a look finds one
/// there (the end not marked, no writer of fwe's that puts it back open,
/// or data) or one of fwe's has opened the FIFO since
/// ([`writers_made_since`]).
pub fn hang_up(fd: i32) -> Option<bool> {
    if crate::pty::is_master(fd) {
        return Some(crate::pty::hung_up(fd));
    }
    let waits = usize::try_from(fd).ok().and_then(|i| WAITING_FOR_WRITER.get(i));
    let found = probe(fd);
    if let Some(w) = waits
        && let v = w.load(SeqCst)
        && v != 0
    {
        let there = match found {
            Probe::Data => true,
            Probe::Nothing => key_of(fd).is_some_and(|k| !restoring_now(k)),
            Probe::HungUp | Probe::Unsure => false,
        };
        if there || writers_made_since(fd, v - 1) {
            // TEMP-FIFO-DEBUG
            eprintln!(
                "[fifo-debug] pid {} fd {fd} let go: found {found:?}",
                crate::host::pid().get()
            );
            w.store(0, SeqCst);
        } else {
            return if found == Probe::Unsure { None } else { Some(false) };
        }
    }
    match found {
        Probe::HungUp => Some(true),
        Probe::Unsure => None,
        Probe::Data | Probe::Nothing => Some(false),
    }
}

/// Whether `fd`, a descriptor [`watched`] says is, is known to have hung
/// up ([`hang_up`]): a wait that finds it unsure looks again at its next
/// slice.
pub fn hung_up(fd: i32) -> bool {
    hang_up(fd) == Some(true)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::ffi::CString;

    /// A FIFO of the test's own in a directory of its own, read end first
    /// (no writer yet), then a writer: both close on exec, so a child
    /// another test spawns meanwhile holds neither open.
    fn fifo(name: &str) -> (std::path::PathBuf, i32, i32) {
        let dir = std::env::temp_dir().join(format!("fwe-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = path_in(&dir);
        // SAFETY: [ffi] plain host calls on a FIFO of this test's own.
        unsafe {
            assert_eq!(libc::mkfifo(path.as_ptr(), 0o600), 0);
            let r = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC);
            assert!(r >= 0);
            assert_eq!(probe(r), Probe::Nothing, "no writer yet");
            let w = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC);
            assert!(w >= 0);
            (dir, r, w)
        }
    }

    fn path_in(dir: &std::path::Path) -> CString {
        CString::new(dir.join("f").to_str().unwrap()).unwrap()
    }

    /// A read of `fd` as the guest's are made: told, and its result given.
    fn read_told(fd: i32, b: &mut [u8]) -> isize {
        let read = reading(fwe_abi::nr::READ, &[fd as u64, 0, 0, 0, 0, 0]);
        // SAFETY: [ffi] a read into the caller's buffer.
        let n = unsafe { libc::read(fd, b.as_mut_ptr().cast(), b.len()) };
        read.ended(n as i64);
        n
    }

    /// The host's `select` says what Linux's `poll` would: nothing before a
    /// writer has been there or while one is, data once written, end of
    /// file once the writers have gone; and the look takes nothing. A read
    /// that returns the end makes the host forget it, for every reader; a
    /// writer that opens and closes marks it again, where no other is
    /// there, and changes nothing where one is. (Alone: another test's read
    /// of a FIFO of the same slot would leave the probe unsure.)
    #[test]
    fn probe_sees_writers_go() {
        if !crate::alone::in_own_process(module_path!(), "probe_sees_writers_go") {
            return;
        }
        let (dir, r, w) = fifo("fifo");
        let key = key_of(r).unwrap();
        assert_eq!(probe(r), Probe::Nothing, "a writer, nothing written");
        restore(r, key);
        assert_eq!(probe(r), Probe::Nothing, "a writer there, put back: no change");
        let mut b = [0u8; 4];
        // SAFETY: [ffi] plain host calls on the test's own FIFO.
        unsafe {
            assert_eq!(libc::write(w, b"ab".as_ptr().cast(), 2), 2);
            assert_eq!(probe(r), Probe::Data);
            libc::close(w);
            assert_eq!(probe(r), Probe::Data, "gone, data left");
            assert_eq!(libc::read(r, b.as_mut_ptr().cast(), 4), 2, "the look took nothing");
            assert_eq!(probe(r), Probe::HungUp);
            assert_eq!(libc::read(r, b.as_mut_ptr().cast(), 4), 0, "the end");
            assert_eq!(probe(r), Probe::Nothing, "the host forgot it");
            assert_eq!(libc::read(r, b.as_mut_ptr().cast(), 4), 0, "the end still");
        }
        restore(r, key);
        assert_eq!(probe(r), Probe::HungUp, "put back");
        assert_eq!(read_told(r, &mut b), 0);
        assert_eq!(probe(r), Probe::HungUp, "a read told puts it back");
        crate::host::sys::close(r);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A read of the FIFO under way leaves the probe unsure, even of a
    /// reader whose writers have gone, whether it is this process's or
    /// another's that lives; once it is done, or its process has ended, the
    /// probe tells, and the ended one's entry is free. Another FIFO's read
    /// in the same slot leaves it sure.
    #[test]
    fn a_read_under_way_leaves_the_probe_unsure() {
        if !crate::alone::in_own_process(module_path!(), "a_read_under_way_leaves_the_probe_unsure")
        {
            return;
        }
        let (dir, r, w) = fifo("fifo-read");
        crate::host::sys::close(w);
        let read = reading(fwe_abi::nr::READ, &[r as u64, 0, 0, 0, 0, 0]);
        assert!(read.0.is_some(), "a named FIFO's read is told");
        assert_eq!(probe(r), Probe::Unsure, "a read under way");
        assert_eq!(hang_up(r), None);
        drop(read);
        assert_eq!(probe(r), Probe::HungUp, "the read done");
        assert_eq!(hang_up(r), Some(true));
        let key = key_of(r).unwrap();
        let parent = crate::host::sys::getppid();
        let other = enter(key);
        other.store(entry_of(parent, key), SeqCst);
        assert_eq!(probe(r), Probe::Unsure, "another's read under way");
        other.store(entry_of(parent, Key { id: key.id ^ 1, ..key }), SeqCst);
        assert_eq!(probe(r), Probe::HungUp, "another FIFO's of the slot");
        other.store(entry_of(i32::MAX, key), SeqCst);
        assert_eq!(probe(r), Probe::HungUp, "its process ended");
        assert_eq!(other.load(SeqCst), 0, "its entry freed");
        crate::host::sys::close(r);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Whether a descriptor is a FIFO's is asked once per file at its
    /// number: a file's reads are not told, and the number's next file is
    /// asked of anew once it has changed.
    #[test]
    fn a_number_is_asked_of_once_per_file() {
        if !crate::alone::in_own_process(module_path!(), "a_number_is_asked_of_once_per_file") {
            return;
        }
        let (dir, r, w) = fifo("fifo-kind");
        let file = std::fs::File::open("/dev/null").unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
        let kind = || KINDS[fd as usize].load(SeqCst) & KIND;
        assert!(reading(fwe_abi::nr::READ, &[fd as u64, 0, 0, 0, 0, 0]).0.is_none());
        assert_eq!(kind(), OTHER);
        // The FIFO at its number, as a `dup2` puts it: not told until the
        // number has changed, then told.
        assert_eq!(crate::host::sys::dup2(r, fd), fd);
        assert!(reading(fwe_abi::nr::READ, &[fd as u64, 0, 0, 0, 0, 0]).0.is_none());
        changed(fd);
        assert_eq!(kind(), UNKNOWN);
        assert!(reading(fwe_abi::nr::READ, &[fd as u64, 0, 0, 0, 0, 0]).0.is_some());
        assert_eq!(kind(), NAMED);
        // A kind the host told of the number's file before it changed is
        // not written over the next's.
        let seen = KINDS[fd as usize].load(SeqCst);
        changed(fd);
        assert!(
            KINDS[fd as usize]
                .compare_exchange(seen, seen & !KIND | OTHER, SeqCst, SeqCst)
                .is_err()
        );
        drop(file);
        crate::host::sys::close(r);
        crate::host::sys::close(w);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A reader in another process that reads to the end, told, and
    /// leaves; or one that returns the end and ends before its read does (a
    /// process killed there), a zombie or reaped: the probe tells the
    /// writers' going, the end put back.
    #[test]
    fn another_process_reading_holds_no_hang_up_back() {
        if !crate::alone::in_own_process(
            module_path!(),
            "another_process_reading_holds_no_hang_up_back",
        ) {
            return;
        }
        for (case, ends) in [("told", true), ("zombie", false), ("reaped", false)] {
            let (dir, r, w) = fifo(&format!("fifo-{case}"));
            let path = path_in(&dir);
            let _ = crate::host::pid();
            // The child's word that it opened, and the parent's to read.
            let (mut up, mut down) = ([0i32; 2], [0i32; 2]);
            // SAFETY: [ffi] plain host calls; the child makes only these
            // and the table's (atomics of the store mapped before it).
            let child = unsafe {
                assert_eq!(libc::pipe(up.as_mut_ptr()), 0);
                assert_eq!(libc::pipe(down.as_mut_ptr()), 0);
                let child = libc::fork();
                if child == 0 {
                    libc::close(w);
                    let fd = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK);
                    let mut b = [0u8; 1];
                    libc::write(up[1], b"o".as_ptr().cast(), 1);
                    libc::read(down[0], b.as_mut_ptr().cast(), 1);
                    if ends {
                        while read_told(fd, &mut b) > 0 {}
                    } else {
                        let read = reading(fwe_abi::nr::READ, &[fd as u64, 0, 0, 0, 0, 0]);
                        libc::read(fd, b.as_mut_ptr().cast(), 1);
                        std::mem::forget(read);
                    }
                    libc::_exit(0);
                }
                child
            };
            let mut b = [0u8; 1];
            // SAFETY: [ffi] plain host calls on the test's own descriptors.
            unsafe {
                assert_eq!(libc::read(up[0], b.as_mut_ptr().cast(), 1), 1, "opened");
                if ends {
                    assert_eq!(libc::write(w, b"ab".as_ptr().cast(), 2), 2);
                }
                libc::close(w);
                libc::write(down[1], b"g".as_ptr().cast(), 1);
                if case == "reaped" {
                    libc::waitpid(child, std::ptr::null_mut(), 0);
                }
            }
            let start = std::time::Instant::now();
            let mut last = probe(r);
            while last != Probe::HungUp && start.elapsed() < std::time::Duration::from_secs(2) {
                crate::thread::nap_ns(1_000_000);
                last = probe(r);
            }
            assert_eq!(last, Probe::HungUp, "{case}");
            // SAFETY: [ffi] waits for the test's own child.
            unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
            crate::host::sys::close(r);
            for fd in up.into_iter().chain(down) {
                crate::host::sys::close(fd);
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The entries an earlier program of this process's pid left are
    /// marked ended as it starts anew, their key kept; another pid's stay.
    #[test]
    fn a_pid_starting_anew_leaves_no_read_under_way() {
        if !crate::alone::in_own_process(
            module_path!(),
            "a_pid_starting_anew_leaves_no_read_under_way",
        ) {
            return;
        }
        let key = Key { slot: 3, id: 5 };
        let me = crate::host::pid();
        let mine = enter(key);
        let parent = crate::host::sys::getppid();
        let other = enter(key);
        other.store(entry_of(parent, key), SeqCst);
        left_by(me);
        assert_eq!(mine.load(SeqCst), entry_of(0, key));
        assert!(ended(mine.load(SeqCst)));
        assert_eq!(other.load(SeqCst), entry_of(parent, key));
        mine.store(0, SeqCst);
        other.store(0, SeqCst);
    }

    /// A blocking open's reader let through by an end put back, the writers
    /// gone, is told apart from one a writer there let through; a writer's
    /// open of fwe's is seen by a reader's open that noted the count before
    /// it.
    #[test]
    fn an_open_tells_what_let_it_through() {
        if !crate::alone::in_own_process(module_path!(), "an_open_tells_what_let_it_through") {
            return;
        }
        let (dir, r, w) = fifo("fifo-open");
        let key = key_of(r).unwrap();
        assert!(restores_before(r).is_none(), "a writer there: the open does not wait");
        crate::host::sys::close(w);
        let before = restores_before(r).unwrap();
        assert!(!let_through_by_restore(r, &before), "nothing put back");
        restore(r, key);
        assert!(let_through_by_restore(r, &before), "put back, no writer");
        let mut st: libc::stat = crate::host::sys::zeroed();
        assert_eq!(crate::host::sys::fstat(r, &mut st), 0);
        let before = restores_before(r).unwrap();
        restore(r, key);
        drop(writer_opening(&st));
        assert!(!let_through_by_restore(r, &before), "a writer of fwe's came too");
        let noted = writers_before();
        assert!(!writers_since(r, noted));
        let opening = writer_opening(&st);
        assert!(writers_since(r, noted), "under way");
        assert!(!writers_made_since(r, noted), "under way, not made");
        drop(opening);
        assert!(writers_since(r, noted), "made since");
        assert!(writers_made_since(r, noted));
        assert!(!writers_since(r, writers_before()));
        crate::host::sys::close(r);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A reader opened with `O_NONBLOCK` while no writer is there is not
    /// hung up, where one opened before the writers went is, until a
    /// writer has come; then it is, once the writers have gone.
    #[test]
    fn a_reader_opened_with_no_writer_waits_for_one() {
        if !crate::alone::in_own_process(
            module_path!(),
            "a_reader_opened_with_no_writer_waits_for_one",
        ) {
            return;
        }
        let (dir, r, w) = fifo("fifo-wait");
        crate::host::sys::close(w);
        let path = path_in(&dir);
        // SAFETY: [ffi] plain host calls on the test's own FIFO.
        let late = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
        let mut st: libc::stat = crate::host::sys::zeroed();
        assert_eq!(crate::host::sys::fstat(late, &mut st), 0);
        use fwe_abi::fcntl as f;
        opened_for_reading(late, &st, f::O_RDONLY | f::O_NONBLOCK);
        made(&[late]);
        assert_eq!(hang_up(r), Some(true));
        assert_eq!(hang_up(late), Some(false), "opened with no writer");
        // SAFETY: [ffi] as above.
        let w = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK) };
        assert_eq!(hang_up(late), Some(false), "a writer there");
        crate::host::sys::close(w);
        assert_eq!(hang_up(late), Some(true), "the writer gone");
        // A writer of fwe's that comes and goes between two looks is seen.
        // SAFETY: [ffi] as above.
        let later = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
        opened_for_reading(later, &st, f::O_RDONLY | f::O_NONBLOCK);
        made(&[later]);
        assert_eq!(hang_up(later), Some(false), "opened with no writer");
        {
            let _opening = writer_opening(&st);
            // SAFETY: [ffi] as above.
            let w = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK) };
            crate::host::sys::close(w);
        }
        assert_eq!(hang_up(later), Some(true), "a writer came and went");
        // One opened, a writer there, while a read is under way (which a
        // probe cannot see past) is not held.
        // SAFETY: [ffi] as above.
        let w = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK) };
        let read = reading(fwe_abi::nr::READ, &[r as u64, 0, 0, 0, 0, 0]);
        // SAFETY: [ffi] as above.
        let busy = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
        opened_for_reading(busy, &st, f::O_RDONLY | f::O_NONBLOCK);
        made(&[busy]);
        drop(read);
        crate::host::sys::close(w);
        assert_eq!(hang_up(busy), Some(true), "opened as a read was under way");
        // One opened with a writer there is not held.
        // SAFETY: [ffi] as above.
        let w = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK) };
        // SAFETY: [ffi] as above.
        let third = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
        opened_for_reading(third, &st, f::O_RDONLY | f::O_NONBLOCK);
        made(&[third]);
        crate::host::sys::close(w);
        assert_eq!(hang_up(third), Some(true));
        for fd in [r, late, later, busy, third] {
            changed(fd);
            crate::host::sys::close(fd);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A blocking open's first end takes for a writer that came only what
    /// came since it opened: not data, nor an end, there before; not an end
    /// put back since (of a FIFO no writer has opened); a writer's open of
    /// fwe's made since, or an end a writer of another process left.
    #[test]
    fn a_first_end_tells_what_came_since() {
        if !crate::alone::in_own_process(module_path!(), "a_first_end_tells_what_came_since") {
            return;
        }
        let (dir, r, w) = fifo("fifo-first");
        let path = path_in(&dir);
        let mut st: libc::stat = crate::host::sys::zeroed();
        assert_eq!(crate::host::sys::fstat(r, &mut st), 0);
        // A writer there as it opens, which goes.
        let first = first_end(r, writers_before()).unwrap();
        crate::host::sys::close(w);
        assert!(first.came(r), "a writer of another process left the end");
        // The end there before it opened.
        let first = first_end(r, writers_before()).unwrap();
        assert!(!first.came(r), "the end there before");
        {
            let _opening = writer_opening(&st);
            // SAFETY: [ffi] plain host calls on the test's own FIFO.
            let w = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK) };
            crate::host::sys::close(w);
        }
        assert!(first.came(r), "a writer's open of fwe's since");
        // Data there before it opened.
        // SAFETY: [ffi] as above.
        unsafe {
            let w = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK);
            assert_eq!(libc::write(w, b"a".as_ptr().cast(), 1), 1);
            crate::host::sys::close(w);
        }
        let first = first_end(r, writers_before()).unwrap();
        assert!(!first.came(r), "data there before");
        let mut b = [0u8; 1];
        assert_eq!(read_told(r, &mut b), 1);
        crate::host::sys::close(r);
        // A FIFO no writer has opened, its end put back since.
        let _ = std::fs::remove_file(dir.join("f"));
        // SAFETY: [ffi] as above.
        let r = unsafe {
            assert_eq!(libc::mkfifo(path.as_ptr(), 0o600), 0);
            libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK)
        };
        let first = first_end(r, writers_before()).unwrap();
        assert!(!first.came(r), "nothing there");
        put_back(r);
        assert_eq!(probe(r), Probe::HungUp, "marked, no writer");
        assert!(!first.came(r), "an end put back");
        crate::host::sys::close(r);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Another process taking a FIFO's data as it comes (its reads told),
    /// a writer of fwe's writing it, and a reader opened with `O_NONBLOCK`
    /// looking on, opened before either (no writer there) or once the
    /// writer writes (the taker's reads under way): no hang-up while the
    /// writer is there, then the hang-up once it has gone and the taker
    /// has read the end.
    #[test]
    fn a_reader_looking_on_sees_a_taker_read_the_end() {
        if !crate::alone::in_own_process(
            module_path!(),
            "a_reader_looking_on_sees_a_taker_read_the_end",
        ) {
            return;
        }
        for first in [true, false] {
            let dir =
                std::env::temp_dir().join(format!("fwe-fifo-taker-{first}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = path_in(&dir);
            let _ = crate::host::pid();
            let _ = writers_before();
            let (mut wrote, mut seen, mut writing) = ([0i32; 2], [0i32; 2], [0i32; 2]);
            let open_mine = || {
                // SAFETY: [ffi] plain host calls on the test's own FIFO.
                let mine = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
                let mut st: libc::stat = crate::host::sys::zeroed();
                assert_eq!(crate::host::sys::fstat(mine, &mut st), 0);
                use fwe_abi::fcntl as f;
                opened_for_reading(mine, &st, f::O_RDONLY | f::O_NONBLOCK);
                made(&[mine]);
                mine
            };
            // SAFETY: [ffi] plain host calls; the children make only these
            // and the table's (atomics of the store mapped before them).
            let (taker, writer, mine) = unsafe {
                assert_eq!(libc::mkfifo(path.as_ptr(), 0o600), 0);
                for p in [&mut wrote, &mut seen, &mut writing] {
                    assert_eq!(libc::pipe(p.as_mut_ptr()), 0);
                }
                let early = if first { open_mine() } else { -1 };
                let taker = libc::fork();
                if taker == 0 {
                    let t = libc::open(path.as_ptr(), libc::O_RDONLY);
                    let mut b = [0u8; 1];
                    while read_told(t, &mut b) > 0 {}
                    libc::_exit(0);
                }
                let writer = libc::fork();
                if writer == 0 {
                    let mut st: libc::stat = crate::host::sys::zeroed();
                    libc::stat(path.as_ptr(), &mut st);
                    let opening = writer_opening(&st);
                    let w = libc::open(path.as_ptr(), libc::O_WRONLY);
                    drop(opening);
                    for i in 0..20000 {
                        libc::write(w, b"z".as_ptr().cast(), 1);
                        if i == 100 {
                            libc::write(writing[1], b"g".as_ptr().cast(), 1);
                        }
                    }
                    libc::write(wrote[1], b"w".as_ptr().cast(), 1);
                    let mut x = [0u8; 1];
                    libc::read(seen[0], x.as_mut_ptr().cast(), 1);
                    libc::close(w);
                    libc::_exit(0);
                }
                let mine = if first {
                    early
                } else {
                    let mut x = [0u8; 1];
                    libc::read(writing[0], x.as_mut_ptr().cast(), 1);
                    open_mine()
                };
                (taker, writer, mine)
            };
            let waited = WAITING_FOR_WRITER[mine as usize].load(SeqCst) != 0;
            let mut false_hups = 0;
            loop {
                let mut pf = libc::pollfd { fd: wrote[0], events: libc::POLLIN, revents: 0 };
                // SAFETY: [ffi] one pollfd of the test's own.
                if unsafe { libc::poll(&mut pf, 1, 0) } > 0 {
                    break;
                }
                if hang_up(mine) == Some(true) {
                    false_hups += 1;
                }
            }
            // SAFETY: [ffi] as above.
            unsafe { libc::write(seen[1], b"s".as_ptr().cast(), 1) };
            let start = std::time::Instant::now();
            let mut last = hang_up(mine);
            let mut probes = Vec::new();
            while last != Some(true) && start.elapsed() < std::time::Duration::from_secs(2) {
                crate::thread::nap_ns(20_000_000);
                probes.push(probe(mine));
                last = hang_up(mine);
            }
            let still = WAITING_FOR_WRITER[mine as usize].load(SeqCst) != 0;
            // SAFETY: [ffi] waits for the test's own children.
            unsafe {
                libc::waitpid(writer, std::ptr::null_mut(), 0);
                libc::waitpid(taker, std::ptr::null_mut(), 0);
            }
            assert_eq!(
                (false_hups, last),
                (0, Some(true)),
                "first {first}: waited for a writer at open {waited}, still {still}, probes {probes:?}"
            );
            changed(mine);
            for fd in [mine, wrote[0], wrote[1], seen[0], seen[1], writing[0], writing[1]] {
                crate::host::sys::close(fd);
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
