//! Sync files: Linux's descriptors of GPU work, signaled once the work is
//! done (`sync_file`). A Vulkan driver hands one out for the work that
//! signals a semaphore and waits for one handed in
//! (`VK_KHR_external_semaphore_fd`'s `SYNC_FD` handles,
//! [`crate::vulkan::syncfile`]); a dma-buf hands one out for the work that
//! writes it and takes one to order its readers after
//! (`DMA_BUF_IOCTL_EXPORT_SYNC_FILE`, `DMA_BUF_IOCTL_IMPORT_SYNC_FILE`,
//! [`crate::dmabuf`]).
//!
//! fwe's is a pipe: the guest holds its reading end, which polls readable
//! (`POLLIN`) once the work is done, as a sync file does, and passes
//! between processes as any descriptor does, a sync file still
//! ([`crate::fdmarks`] carries its mark); fwe holds the writing end
//! ([`Signal`]) and writes a byte to it then. Marked as a sync file
//! ([`crate::fdmarks::Mark::SyncFile`]), it is named
//! `anon_inode:sync_file`, and a read or write of it is refused (`EINVAL`),
//! as Linux's has neither. A sync file whose signal
//! went unwritten (the process that held it ended) reads as signaled too,
//! so that nothing waits for work no process will report.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// The writing end of a sync file: [`Signal::signal`] signals it.
#[derive(Debug)]
pub struct Signal(OwnedFd);

impl Signal {
    /// The work is done: the sync file polls readable from now on.
    pub fn signal(self) {
        // SAFETY: one byte from a local, to the pipe fwe holds.
        unsafe { libc::write(self.0.as_raw_fd(), [1u8].as_ptr().cast(), 1) };
    }
}

/// A new sync file: the guest's descriptor of it (the lowest number free,
/// closed on exec, as Linux's are) and its signal.
pub fn create() -> Result<(i32, Signal), i32> {
    let _numbers = crate::fdtable::numbers_held();
    let mut ends = [0i32; 2];
    // SAFETY: an array of two descriptors for the host to fill.
    if unsafe { libc::pipe(ends.as_mut_ptr()) } != 0 {
        return Err(crate::host::errno_to_linux(crate::host::last_errno()));
    }
    let [read, write] = ends;
    // The writing end is fwe's, out of the guest's numbers.
    let write = match crate::fdtable::reserve(write) {
        Ok(w) => w,
        Err(e) => {
            // SAFETY: the pipe's reading end, just made, not yet the guest's.
            unsafe { libc::close(read) };
            return Err(e);
        }
    };
    // SAFETY: the reserved descriptor just made, owned here from now on.
    let signal = Signal(unsafe { OwnedFd::from_raw_fd(write) });
    if !crate::fdtable::guest_visible(read) || crate::fdtable::over_limit(&[read]) {
        // SAFETY: as above.
        unsafe { libc::close(read) };
        return Err(fwe_abi::errno::EMFILE);
    }
    // SAFETY: plain host calls on the descriptor just made.
    unsafe {
        libc::fcntl(read, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(write, libc::F_SETFL, libc::O_NONBLOCK);
    }
    crate::fdmarks::mark(read, crate::fdmarks::Mark::SyncFile);
    Ok((read, signal))
}

/// Whether `fd` is a sync file.
pub fn is(fd: i32) -> bool {
    crate::fdmarks::marked_if(fd, |m| *m == crate::fdmarks::Mark::SyncFile).is_some()
}

/// A read, write or copy of a sync file: refused (`EINVAL`). `None` for
/// another descriptor.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn io(nr: u64, a: &[u64; 6]) -> Option<i64> {
    crate::anonfd::refuse_io(nr, a, is)
}

/// A sync file signaled already: for work done before it was asked for.
pub fn signaled() -> Result<i32, i32> {
    let (fd, signal) = create()?;
    signal.signal();
    Ok(fd)
}

/// What names sync file `fd` across its descriptors: its pipe's device and
/// inode (`None` if the host tells neither).
pub fn id(fd: i32) -> Option<(u64, u64)> {
    // SAFETY: a `stat` of a local for the host to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    (unsafe { libc::fstat(fd, &mut st) } == 0).then_some((st.st_dev as u64, st.st_ino))
}

/// Whether sync file `fd` (any descriptor of one) is signaled, waiting for
/// at most `timeout_ms` (-1: until it is). `EINVAL` for a descriptor no
/// poll can tell of.
pub fn wait(fd: i32, timeout_ms: i32) -> Result<bool, i32> {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    loop {
        // SAFETY: one `pollfd` of a local.
        let n = unsafe { libc::poll(&mut p, 1, timeout_ms) };
        if n < 0 {
            if crate::host::last_errno().is(libc::EINTR) {
                continue;
            }
            return Err(crate::host::errno_to_linux(crate::host::last_errno()));
        }
        if n == 0 {
            return Ok(false);
        }
        if p.revents & libc::POLLNVAL != 0 {
            return Err(fwe_abi::errno::EINVAL);
        }
        return Ok(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sync file polls readable once signaled, or once its signal is
    /// gone unwritten, and not before.
    #[test]
    fn a_sync_file_is_signaled_once_its_work_is_done() {
        let (fd, signal) = create().unwrap();
        assert!(crate::fdtable::guest_visible(fd));
        assert!(is(fd));
        let mut byte = 0u8;
        let read = [fd as u64, &mut byte as *mut u8 as u64, 1, 0, 0, 0];
        assert_eq!(io(fwe_abi::nr::READ, &read), Some(-i64::from(fwe_abi::errno::EINVAL)));
        // SAFETY: plain host call.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, libc::FD_CLOEXEC);
        assert_eq!(wait(fd, 0), Ok(false));
        signal.signal();
        assert_eq!(wait(fd, 0), Ok(true));
        assert_eq!(wait(fd, -1), Ok(true));
        crate::syscalls::close_fd(fd, &crate::creds::Creds::default());

        let (fd, signal) = create().unwrap();
        drop(signal);
        assert_eq!(wait(fd, -1), Ok(true));
        crate::syscalls::close_fd(fd, &crate::creds::Creds::default());

        let fd = signaled().unwrap();
        assert_eq!(wait(fd, 0), Ok(true));
        crate::syscalls::close_fd(fd, &crate::creds::Creds::default());
    }
}
