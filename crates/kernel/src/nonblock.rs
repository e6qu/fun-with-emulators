//! Descriptors fwe holds non-blocking for itself, the guest not asking.
//!
//! A read-only open fwe makes before the kernel lock is taken opens
//! non-blocking, as a FIFO's open would wait for its other end
//! ([`crate::fs::open_fifo_unlocked`]). A regular file's or a directory's
//! description is left so: reading or listing one never waits, blocking
//! or not, and making it blocking again would take another host call
//! (`FIONBIO`) on every such open. What the guest sees of the flag
//! (`F_GETFL`, `/proc/<pid>/fdinfo`) is what it asked for
//! ([`crate::fdmarks::status_flags`]).
//!
//! The description is held so only while one descriptor names it: before
//! another can (a duplicate, a fork child's, one sent as `SCM_RIGHTS` or
//! taken by `pidfd_getfd`) or a fresh fwe takes the process on
//! (`execve`), it is made blocking for real ([`settle`], [`settle_all`]),
//! and the guest's own `F_SETFL` or `FIONBIO` sets the flag for real.
//!
//! One bit per descriptor number, changed without a lock: [`settle`] runs
//! in the wake handler that answers `pidfd_getfd` too.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};

/// One bit per guest descriptor number ([`crate::fdtable::GUEST_CAP`]).
static HELD: [AtomicU64; (crate::fdtable::GUEST_CAP as usize).div_ceil(64)] =
    [const { AtomicU64::new(0) }; (crate::fdtable::GUEST_CAP as usize).div_ceil(64)];

/// How many bits are set, so that [`settle_all`] costs nothing while none
/// is.
static COUNT: AtomicUsize = AtomicUsize::new(0);

fn slot(fd: i32) -> Option<(&'static AtomicU64, u64)> {
    let fd = usize::try_from(fd).ok()?;
    Some((HELD.get(fd / 64)?, 1 << (fd % 64)))
}

/// Descriptor `fd`, just opened non-blocking for fwe's own sake (its
/// guest asked for no `O_NONBLOCK`), on a regular file or a directory:
/// held so. `false` if it cannot be (a number past the guest's range):
/// the caller makes it blocking itself.
pub fn hold(fd: i32) -> bool {
    let Some((word, bit)) = slot(fd) else { return false };
    if word.fetch_or(bit, SeqCst) & bit == 0 {
        COUNT.fetch_add(1, SeqCst);
    }
    true
}

/// Whether `fd` is held non-blocking for fwe's sake.
pub fn held(fd: i32) -> bool {
    slot(fd).is_some_and(|(word, bit)| word.load(SeqCst) & bit != 0)
}

/// Clear `fd`'s bit; whether it was set.
fn take(fd: i32) -> bool {
    let Some((word, bit)) = slot(fd) else { return false };
    let was = word.fetch_and(!bit, SeqCst) & bit != 0;
    if was {
        COUNT.fetch_sub(1, SeqCst);
    }
    was
}

/// `fd` is closed, or names another description now (a duplicate put at
/// its number), or the guest set its flags itself (`F_SETFL`): it is no
/// longer held.
pub fn forget(fd: i32) {
    take(fd);
}

/// Make `fd`'s description blocking for real if it is held non-blocking
/// for fwe's sake, as another descriptor is about to name it.
/// Async-signal-safe.
pub fn settle(fd: i32) {
    if take(fd) {
        let off: libc::c_int = 0;
        // SAFETY: plain host call on a descriptor of this process, with
        // `FIONBIO`'s `int`.
        unsafe { libc::ioctl(fd, libc::FIONBIO, &off) };
    }
}

/// [`settle`] every descriptor held: before a fork, whose child names the
/// same descriptions, and before a fresh fwe takes the process on.
pub fn settle_all() {
    if COUNT.load(SeqCst) == 0 {
        return;
    }
    for (i, word) in HELD.iter().enumerate() {
        let mut bits = word.load(SeqCst);
        while bits != 0 {
            let at = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            settle((i * 64 + at) as i32);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    /// A regular file opened non-blocking, as fwe opens one ahead, named
    /// `name` while it is made.
    fn opened_non_blocking(name: &str) -> std::fs::File {
        use std::os::unix::fs::OpenOptionsExt;
        let path = std::env::temp_dir().join(format!("fwe-nonblock-{name}-{}", std::process::id()));
        std::fs::write(&path, b"x").unwrap();
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        f
    }

    fn non_blocking(fd: i32) -> bool {
        // SAFETY: F_GETFL only queries the descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        flags & libc::O_NONBLOCK != 0
    }

    // Each runs in a process of its own: the bits are the whole process's,
    // and a fork or an `execve` of another test settles them all.
    #[test]
    fn a_held_descriptor_is_made_blocking_once_settled() {
        if !crate::alone::in_own_process(
            module_path!(),
            "a_held_descriptor_is_made_blocking_once_settled",
        ) {
            return;
        }
        let f = opened_non_blocking("settled");
        let fd = f.as_raw_fd();
        assert!(hold(fd));
        assert!(held(fd));
        assert!(non_blocking(fd));
        settle(fd);
        assert!(!held(fd));
        assert!(!non_blocking(fd));
    }

    #[test]
    fn a_forgotten_descriptor_keeps_its_flag() {
        if !crate::alone::in_own_process(module_path!(), "a_forgotten_descriptor_keeps_its_flag") {
            return;
        }
        let f = opened_non_blocking("forgotten");
        let fd = f.as_raw_fd();
        assert!(hold(fd));
        forget(fd);
        assert!(!held(fd));
        // Its flag is the guest's own now: settling leaves it.
        settle(fd);
        assert!(non_blocking(fd));
    }

    #[test]
    fn a_number_past_the_range_is_not_held() {
        assert!(!hold(crate::fdtable::GUEST_CAP));
        assert!(!hold(-1));
    }
}
