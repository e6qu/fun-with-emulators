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
//! writers still there. A read through the descriptor the probe looks at,
//! by any thread of this process, is counted as it starts and as it ends
//! ([`reading`]), and a probe that one overlapped is unsure
//! ([`Probe::Unsure`]): it reports no hang-up, and the next looks again
//! (verify/tla/FifoHangUp.tla). A read through another descriptor of the
//! FIFO (another process's) is not counted: the probe can take its look
//! for a hang-up. A read that then finds nothing and does not end
//! (`EAGAIN`) shows the writers there, and an edge-triggered set takes a
//! hang-up after it as news ([`crate::epoll::read_found_nothing`]).
//!
//! Anonymous pipes need none of this: the host reports their writer's end.

use std::sync::atomic::{AtomicU64, Ordering};

/// What a probe found: the writers have gone, data is waiting, neither, or
/// it cannot tell (a read through the descriptor overlapped it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    HungUp,
    Data,
    Nothing,
    Unsure,
}

/// Reads through each guest descriptor, by this process's threads: the
/// reads under way (the low bits) and, above them, those done.
static READS: [AtomicU64; crate::fdtable::GUEST_CAP as usize] =
    [const { AtomicU64::new(0) }; crate::fdtable::GUEST_CAP as usize];

/// One read done, in a word of [`READS`]; below it, the reads under way.
const DONE: u64 = 1 << 20;

/// A read through a guest descriptor under way, counted in [`READS`] from
/// its start to its end ([`reading`]).
#[must_use = "the read is counted until this is dropped"]
pub struct Reading(Option<&'static AtomicU64>);

/// Call `nr` with arguments `a` is about to run: if it reads through a
/// descriptor (`read`, `readv`, `preadv2`, `splice` and `vmsplice` out of
/// a pipe), it is counted as under way until what this returns is dropped,
/// after the host's call.
pub fn reading(nr: u64, a: &[u64; 6]) -> Reading {
    use fwe_abi::nr::{PREADV2, READ, READV, SPLICE, VMSPLICE};
    if cfg!(target_os = "linux") || !matches!(nr, READ | READV | PREADV2 | SPLICE | VMSPLICE) {
        return Reading(None);
    }
    let word = usize::try_from(a[0] as i32).ok().and_then(|fd| READS.get(fd));
    if let Some(w) = word {
        w.fetch_add(1, Ordering::SeqCst);
    }
    Reading(word)
}

impl Drop for Reading {
    fn drop(&mut self) {
        if let Some(w) = self.0 {
            // One fewer under way, one more done, at once.
            w.fetch_add(DONE - 1, Ordering::SeqCst);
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
    // The reads through `fd` under way and done before the looks: one under
    // way could take what makes it readable between them.
    let reads = usize::try_from(fd).ok().and_then(|i| READS.get(i));
    let before = reads.map(|w| w.load(Ordering::SeqCst));
    if before.is_some_and(|b| b % DONE != 0) {
        return Probe::Unsure;
    }
    if !readable(fd) {
        return Probe::Nothing;
    }
    let mut waiting: libc::c_int = 0;
    // SAFETY: [ffi] a valid out-parameter.
    if unsafe { libc::ioctl(fd, libc::FIONREAD, &mut waiting) } == 0 && waiting > 0 {
        return Probe::Data;
    }
    // Readable with nothing to read: end-of-file, the writers gone, unless a
    // read through `fd` started since the first look and took the data
    // `select` found.
    if reads.map(|w| w.load(Ordering::SeqCst)) != before {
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

    /// The host's `select` says what Linux's `poll` would: nothing before a
    /// writer has been there or while one is, data once written, end of
    /// file once the writers have gone; and the look takes nothing.
    #[test]
    fn probe_sees_writers_go() {
        let dir = std::env::temp_dir().join(format!("fwe-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = CString::new(dir.join("f").to_str().unwrap()).unwrap();
        // Both ends close on exec: a child another test spawns meanwhile
        // would hold the writer open, and the reader would not hang up.
        // SAFETY: [ffi] plain host calls on a FIFO of this test's own.
        unsafe {
            assert_eq!(libc::mkfifo(path.as_ptr(), 0o600), 0);
            let r = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC);
            assert!(r >= 0);
            assert_eq!(probe(r), Probe::Nothing, "no writer yet");
            let w = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC);
            assert!(w >= 0);
            assert_eq!(probe(r), Probe::Nothing, "a writer, nothing written");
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

    /// A read through the reader under way leaves the probe unsure, even of
    /// a reader whose writers have gone; once it is done, the probe tells.
    #[test]
    fn a_read_under_way_leaves_the_probe_unsure() {
        let dir = std::env::temp_dir().join(format!("fwe-fifo-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = CString::new(dir.join("f").to_str().unwrap()).unwrap();
        // SAFETY: [ffi] plain host calls on a FIFO of this test's own.
        unsafe {
            assert_eq!(libc::mkfifo(path.as_ptr(), 0o600), 0);
            let r = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC);
            assert!(r >= 0);
            let w = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC);
            assert!(w >= 0);
            libc::close(w);
            let read = reading(fwe_abi::nr::READ, &[r as u64, 0, 0, 0, 0, 0]);
            assert_eq!(probe(r), Probe::Unsure, "a read under way");
            assert_eq!(hang_up(r), None);
            drop(read);
            assert_eq!(probe(r), Probe::HungUp, "the read done");
            assert_eq!(hang_up(r), Some(true));
            libc::close(r);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
