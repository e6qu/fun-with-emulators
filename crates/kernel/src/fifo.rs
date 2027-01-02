//! Named FIFOs, as Linux has them, where macOS differs.
//!
//! On Linux, once the last writer of a FIFO closes, its reader is readable
//! (`read` returns end-of-file) and `poll` and `epoll` report `POLLHUP` —
//! once a writer has been there: a reader that never had one is not hung
//! up. macOS's `read` returns end-of-file too, but neither `kqueue` nor
//! `poll` reports anything, so a reader that waits with them never learns
//! it. `select` does: the host's FIFO is a pair of sockets, and `select`
//! asks the reading one, which is readable once its writers have gone (and
//! not before one has been there), as Linux's is. fwe waits that watch a
//! FIFO's read end look with it between short slices ([`probe`]). It reads
//! nothing, so another reader of the FIFO (a process can hold one only to
//! keep it open) loses no data to the look.
//!
//! `select` finds the reader readable for data too, so the probe asks the
//! host how much is waiting after it: none, and the writers have gone.
//! The two looks are not one: a read that takes the data between them
//! leaves a reader `select` found readable with nothing waiting, its
//! writers still there. So each read of a FIFO by an fwe process, through
//! any descriptor of it, is told to every other ([`reading`]): while it is
//! under way, an entry in a table every fwe process of the user maps
//! ([`crate::procstore::Area::FifoReads`]) holds its process and the
//! FIFO's slot, and the slot's count of reads is raised as it starts. A
//! probe that finds a read of its FIFO's slot under way before it looks,
//! or the count moved since, is unsure ([`Probe::Unsure`]): it reports no
//! hang-up, and the next looks again (verify/tla/FifoHangUp.tla). The
//! entry of a read whose process has ended (or is a zombie) is freed by
//! the probe that finds it. A read by a process that is not fwe's is not
//! told, and one that takes the data between the looks makes the probe
//! report a hang-up with the writers still there; a read that then finds
//! nothing and does not end (`EAGAIN`) shows the writers there, and an
//! edge-triggered set takes a hang-up after it as news
//! ([`crate::epoll::read_found_nothing`]).
//!
//! Whether a descriptor is a FIFO's a read asks the host once for each
//! file at its number ([`changed`] forgets it as the number is closed or
//! made anew), and again for each read of a FIFO, whose slot is its file's.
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
/// and inode make; a probe is unsure for the reads of every FIFO of its
/// slot.
const SLOTS: usize = 256;
/// Reads of FIFOs under way at once, in all of the user's fwe processes
/// (another waits for an entry to be free).
const ENTRIES: usize = 512;
/// The table's size ([`crate::procstore::Area::FifoReads`]): each slot's
/// count of the reads started, then the entries, each a read's process
/// (its host pid) and, above it, its FIFO's slot plus 1 (0: free).
pub(crate) const BYTES: usize = (SLOTS + ENTRIES) * 8;

/// How long a read naps while every entry is taken.
const NAP_NS: i64 = 200_000;

/// Each slot's count of reads started.
fn counts() -> &'static [AtomicU64] {
    &crate::procstore::area(crate::procstore::Area::FifoReads)[..SLOTS]
}

/// The entries of reads under way.
fn entries() -> &'static [AtomicU64] {
    &crate::procstore::area(crate::procstore::Area::FifoReads)[SLOTS..]
}

/// The slot of the named FIFO `fd` is a descriptor of, if it is one (an
/// anonymous pipe has no device).
fn slot_of(fd: i32) -> Option<usize> {
    let mut st: libc::stat = crate::host::sys::zeroed();
    if crate::host::sys::fstat(fd, &mut st) != 0
        || st.st_mode & libc::S_IFMT != libc::S_IFIFO
        || st.st_dev == 0
    {
        return None;
    }
    const MIX: u64 = 0x9e37_79b9_7f4a_7c15;
    let h = (crate::host::dev_of(&st).wrapping_mul(MIX) ^ st.st_ino).wrapping_mul(MIX);
    Some((h >> 32) as usize % SLOTS)
}

/// The entry of a read of a FIFO of `slot` by host process `pid`.
fn entry_of(pid: i32, slot: usize) -> u64 {
    u64::from(pid as u32) | (slot as u64 + 1) << 32
}

/// Whether the process of entry `v` has ended: gone, or a zombie, whose
/// threads read no more. This process has not.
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

/// Descriptor `fd` is closed or made anew: what it was is forgotten.
pub fn changed(fd: i32) {
    if let Some(w) = usize::try_from(fd).ok().and_then(|i| KINDS.get(i)) {
        let _ = w.try_update(SeqCst, SeqCst, |v| Some((v & !KIND | UNKNOWN).wrapping_add(CHANGED)));
    }
}

/// A read of a FIFO under way, in its entry from its start to its end
/// ([`reading`]).
#[must_use = "the read is under way until this is dropped"]
pub struct Reading(Option<&'static AtomicU64>);

/// Call `nr` with arguments `a` is about to run: if it reads through a
/// descriptor of a named FIFO (`read`, `readv`, `preadv2`, `splice` and
/// `vmsplice` out of a pipe), it is under way until what this returns is
/// dropped, after the host's call.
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
    let slot = slot_of(fd);
    let kind = if slot.is_some() { NAMED } else { OTHER };
    if seen & KIND != kind {
        // Unless the number changed since: the host told of the file before.
        let _ = w.compare_exchange(seen, seen & !KIND | kind, SeqCst, SeqCst);
    }
    Reading(slot.map(enter))
}

/// The entry of a read of a FIFO of `slot`, under way from now on: a free
/// one, or one of a process that has ended, waiting while there is none.
fn enter(slot: usize) -> &'static AtomicU64 {
    let me = entry_of(crate::host::pid().get(), slot);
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
            counts()[slot].fetch_add(1, SeqCst);
            return w;
        }
        crate::thread::nap_ns(NAP_NS);
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        if let Some(w) = self.0 {
            w.store(0, SeqCst);
        }
    }
}

/// Whether a read of a FIFO of `slot` is under way, by any fwe process:
/// the entries of processes that have ended are freed as they are found.
fn under_way(slot: usize) -> bool {
    entries().iter().any(|w| {
        let v = w.load(SeqCst);
        if v >> 32 != slot as u64 + 1 {
            return false;
        }
        if ended(v) {
            let _ = w.compare_exchange(v, 0, SeqCst, SeqCst);
            return false;
        }
        true
    })
}

/// Host process `pid` starts fwe's work anew (a run's first process, one
/// that ran `execve`, a fork child, as [`crate::thread::clear_left_for`]
/// clears what it shows): an entry of its pid is of a read of its program
/// before, or of an earlier process of its pid, and under way no more.
pub fn left_by(pid: crate::ids::HostPid) {
    let pid = pid.get() as u32;
    for w in entries() {
        let v = w.load(SeqCst);
        if v != 0 && v as u32 == pid {
            let _ = w.compare_exchange(v, 0, SeqCst, SeqCst);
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
    // under way: one could take what makes it readable between them.
    let slot = slot_of(fd);
    let before = slot.map(|s| counts()[s].load(SeqCst));
    let busy = slot.is_some_and(under_way);
    if !readable(fd) {
        return Probe::Nothing;
    }
    let mut waiting: libc::c_int = 0;
    // SAFETY: [ffi] a valid out-parameter.
    if unsafe { libc::ioctl(fd, libc::FIONREAD, &mut waiting) } == 0 && waiting > 0 {
        return Probe::Data;
    }
    // Readable with nothing to read: end-of-file, the writers gone, unless a
    // read under way, or started since the first look, took the data
    // `select` found.
    if busy || slot.map(|s| counts()[s].load(SeqCst)) != before {
        return Probe::Unsure;
    }
    Probe::HungUp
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
/// `None` when a probe cannot tell ([`Probe::Unsure`]).
pub fn hang_up(fd: i32) -> Option<bool> {
    if crate::pty::is_master(fd) {
        return Some(crate::pty::hung_up(fd));
    }
    match probe(fd) {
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
        let path = CString::new(dir.join("f").to_str().unwrap()).unwrap();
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

    /// The host's `select` says what Linux's `poll` would: nothing before a
    /// writer has been there or while one is, data once written, end of
    /// file once the writers have gone; and the look takes nothing. (Alone:
    /// another test's read of a FIFO of the same slot would leave the probe
    /// unsure.)
    #[test]
    fn probe_sees_writers_go() {
        if !crate::alone::in_own_process(module_path!(), "probe_sees_writers_go") {
            return;
        }
        let (dir, r, w) = fifo("fifo");
        assert_eq!(probe(r), Probe::Nothing, "a writer, nothing written");
        // SAFETY: [ffi] plain host calls on the test's own FIFO.
        unsafe {
            assert_eq!(libc::write(w, b"ab".as_ptr().cast(), 2), 2);
            assert_eq!(probe(r), Probe::Data);
            libc::close(w);
            assert_eq!(probe(r), Probe::Data, "gone, data left");
            let mut b = [0u8; 4];
            assert_eq!(libc::read(r, b.as_mut_ptr().cast(), 4), 2, "the look took nothing");
            assert_eq!(probe(r), Probe::HungUp);
            libc::close(r);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A read of the FIFO under way leaves the probe unsure, even of a
    /// reader whose writers have gone, whether it is this process's or
    /// another's that lives; once it is done, or its process has ended, the
    /// probe tells, and the ended one's entry is free.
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
        // Another process's, one that lives (this one's parent) and one
        // that has ended (a pid no process has).
        let slot = slot_of(r).unwrap();
        let parent = crate::host::sys::getppid();
        let other = enter(slot);
        other.store(entry_of(parent, slot), SeqCst);
        assert_eq!(probe(r), Probe::Unsure, "another's read under way");
        other.store(entry_of(i32::MAX, slot), SeqCst);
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

    /// The entries an earlier program of this process's pid left are
    /// freed as it starts anew; another pid's stay.
    #[test]
    fn a_pid_starting_anew_leaves_no_read_under_way() {
        if !crate::alone::in_own_process(
            module_path!(),
            "a_pid_starting_anew_leaves_no_read_under_way",
        ) {
            return;
        }
        let me = crate::host::pid();
        let mine = enter(3);
        let parent = crate::host::sys::getppid();
        let other = enter(3);
        other.store(entry_of(parent, 3), SeqCst);
        left_by(me);
        assert_eq!(mine.load(SeqCst), 0);
        assert_eq!(other.load(SeqCst), entry_of(parent, 3));
        other.store(0, SeqCst);
    }
}
