//! Safe wrappers of the host calls that are memory-safe given only
//! integers and the caller's own references and slices.
//!
//! Each wrapper returns what the `libc` function returns (`c_int`,
//! `isize`, `off_t`...), with `errno` set as the call sets it, so a call
//! site reads as the host call it is, without an `unsafe` block. The
//! wrappers are `#[inline]`: a wrapper costs nothing over the call.
//!
//! A descriptor is a number to these wrappers. Which descriptor means what
//! (I/O safety: closing one twice, or one another part of fwe still uses)
//! is fwe's descriptor table's to keep ([`crate::fdtable`]); the wrappers
//! keep memory safety only, which is what `unsafe` is about. A call that
//! takes a pointer the wrapper cannot vouch for (an `fcntl` command with a
//! pointer argument, a buffer and a length that are not one slice) stays
//! an `unsafe` host call at its call site.
//!
//! [`zeroed`] makes the plain C structures fwe fills in ([`Plain`]) without
//! `unsafe`: all-zero bytes are a valid value of each.

use libc::{c_int, c_long, off_t, pid_t};
use std::ffi::CStr;

/// A C structure for which all-zero bytes are a valid value: integers,
/// raw pointers, arrays and unions of them, and `Option`s of function
/// pointers (`None`), nothing else.
///
/// # Safety
///
/// An implementing type MUST be valid with every byte zero.
pub unsafe trait Plain: Sized {}

macro_rules! plain {
    ($($t:ty),* $(,)?) => {
        $(
            // SAFETY: [ptr] a `libc` C structure of integers, raw pointers
            // and arrays of them (and on Linux, `sigaction`'s
            // `Option<fn>` restorer, `None` when zero): all-zero bytes are
            // a valid value.
            unsafe impl Plain for $t {}
        )*
    };
}

plain!(
    libc::stat,
    libc::statfs,
    libc::timespec,
    libc::timeval,
    libc::itimerval,
    libc::pollfd,
    libc::iovec,
    libc::msghdr,
    libc::rusage,
    libc::rlimit,
    libc::termios,
    libc::winsize,
    libc::utsname,
    libc::sigaction,
    libc::siginfo_t,
    libc::flock,
    libc::passwd,
    libc::Dl_info,
    libc::sockaddr,
    libc::sockaddr_in,
    libc::sockaddr_in6,
    libc::sockaddr_un,
    libc::sockaddr_storage,
);

#[cfg(target_os = "macos")]
plain!(
    libc::kevent,
    libc::xucred,
    libc::attrlist,
    libc::proc_bsdinfo,
    libc::proc_taskinfo,
    libc::proc_threadinfo,
    libc::rusage_info_v2,
    libc::vm_statistics64,
    libc::xsw_usage,
);

#[cfg(target_os = "linux")]
plain!(libc::ucred);

// SAFETY: [ptr] an array of `Plain` values is all-zero when each is.
unsafe impl<T: Plain, const N: usize> Plain for [T; N] {}

/// A value of `T` with every byte zero.
#[inline]
pub fn zeroed<T: Plain>() -> T {
    // SAFETY: [ptr] all-zero bytes are a valid `T` (`Plain`'s contract).
    unsafe { std::mem::zeroed() }
}

/// `close(2)`.
#[inline]
pub fn close(fd: c_int) -> c_int {
    // SAFETY: [ffi] integers only.
    unsafe { libc::close(fd) }
}

/// Whether `fcntl` command `cmd` takes an integer argument (or none), so
/// that an integer passed for it is never read as a pointer.
#[inline]
const fn int_command(cmd: c_int) -> bool {
    match cmd {
        libc::F_DUPFD
        | libc::F_DUPFD_CLOEXEC
        | libc::F_GETFD
        | libc::F_SETFD
        | libc::F_GETFL
        | libc::F_SETFL
        | libc::F_GETOWN
        | libc::F_SETOWN => true,
        #[cfg(target_os = "macos")]
        libc::F_NOCACHE
        | libc::F_RDAHEAD
        | libc::F_FULLFSYNC
        | libc::F_BARRIERFSYNC
        | libc::F_GETNOSIGPIPE
        | libc::F_SETNOSIGPIPE => true,
        #[cfg(target_os = "linux")]
        libc::F_ADD_SEALS | libc::F_GET_SEALS => true,
        _ => false,
    }
}

/// `fcntl(2)` with a command whose argument is an integer (or that has
/// none: `arg` is then ignored, pass 0).
///
/// # Panics
///
/// On a command with a pointer argument (`F_GETPATH`, `F_GETLK`,
/// `F_SETLK`, `F_PREALLOCATE`...), which a call site MUST make with
/// `libc::fcntl` and the pointer's contract.
#[inline]
pub fn fcntl(fd: c_int, cmd: c_int, arg: c_int) -> c_int {
    assert!(int_command(cmd), "fcntl command {cmd} takes a pointer: call libc::fcntl");
    // SAFETY: [ffi] integers only: `cmd` reads `arg` as an integer, if at
    // all (checked above).
    unsafe { libc::fcntl(fd, cmd, arg) }
}

/// `fstat(2)` into `buf`.
#[inline]
pub fn fstat(fd: c_int, buf: &mut libc::stat) -> c_int {
    // SAFETY: [ffi] `buf` is a writable `stat`.
    unsafe { libc::fstat(fd, buf) }
}

/// `fpathconf(2)`: the configured value `name` (a `_PC_` constant) for
/// the file open as `fd`.
#[inline]
pub fn fpathconf(fd: c_int, name: c_int) -> libc::c_long {
    // SAFETY: [ffi] integers only.
    unsafe { libc::fpathconf(fd, name) }
}

/// `pathconf(2)`: the configured value `name` (a `_PC_` constant) for
/// the file at `path`.
#[inline]
pub fn pathconf(path: &CStr, name: c_int) -> libc::c_long {
    // SAFETY: [ffi] a C string, and an integer.
    unsafe { libc::pathconf(path.as_ptr(), name) }
}

/// `stat(2)` of `path` into `buf`.
#[inline]
pub fn stat(path: &CStr, buf: &mut libc::stat) -> c_int {
    // SAFETY: [ffi] a C string, and a writable `stat`.
    unsafe { libc::stat(path.as_ptr(), buf) }
}

/// `lstat(2)` of `path` into `buf`.
#[inline]
pub fn lstat(path: &CStr, buf: &mut libc::stat) -> c_int {
    // SAFETY: [ffi] a C string, and a writable `stat`.
    unsafe { libc::lstat(path.as_ptr(), buf) }
}

/// `fstatat(2)` of `path` under `dirfd` into `buf`.
#[inline]
pub fn fstatat(dirfd: c_int, path: &CStr, buf: &mut libc::stat, flags: c_int) -> c_int {
    // SAFETY: [ffi] a C string, and a writable `stat`.
    unsafe { libc::fstatat(dirfd, path.as_ptr(), buf, flags) }
}

/// `getpid(2)`.
#[inline]
pub fn getpid() -> pid_t {
    // SAFETY: [ffi] no arguments.
    unsafe { libc::getpid() }
}

/// `getppid(2)`.
#[inline]
pub fn getppid() -> pid_t {
    // SAFETY: [ffi] no arguments.
    unsafe { libc::getppid() }
}

/// `getuid(2)`.
#[inline]
pub fn getuid() -> libc::uid_t {
    // SAFETY: [ffi] no arguments.
    unsafe { libc::getuid() }
}

/// `geteuid(2)`.
#[inline]
pub fn geteuid() -> libc::uid_t {
    // SAFETY: [ffi] no arguments.
    unsafe { libc::geteuid() }
}

/// `getgid(2)`.
#[inline]
pub fn getgid() -> libc::gid_t {
    // SAFETY: [ffi] no arguments.
    unsafe { libc::getgid() }
}

/// `getegid(2)`.
#[inline]
pub fn getegid() -> libc::gid_t {
    // SAFETY: [ffi] no arguments.
    unsafe { libc::getegid() }
}

/// `getpgid(2)`.
#[inline]
pub fn getpgid(pid: pid_t) -> pid_t {
    // SAFETY: [ffi] integers only.
    unsafe { libc::getpgid(pid) }
}

/// `getpgrp(2)`.
#[inline]
pub fn getpgrp() -> pid_t {
    // SAFETY: [ffi] no arguments.
    unsafe { libc::getpgrp() }
}

/// `getsid(2)`.
#[inline]
pub fn getsid(pid: pid_t) -> pid_t {
    // SAFETY: [ffi] integers only.
    unsafe { libc::getsid(pid) }
}

/// `setsid(2)`.
#[inline]
pub fn setsid() -> pid_t {
    // SAFETY: [ffi] no arguments.
    unsafe { libc::setsid() }
}

/// `sysconf(3)`.
#[inline]
pub fn sysconf(name: c_int) -> c_long {
    // SAFETY: [ffi] integers only.
    unsafe { libc::sysconf(name) }
}

/// `lseek(2)`.
#[inline]
pub fn lseek(fd: c_int, offset: off_t, whence: c_int) -> off_t {
    // SAFETY: [ffi] integers only.
    unsafe { libc::lseek(fd, offset, whence) }
}

/// `ftruncate(2)`.
#[inline]
pub fn ftruncate(fd: c_int, length: off_t) -> c_int {
    // SAFETY: [ffi] integers only.
    unsafe { libc::ftruncate(fd, length) }
}

/// `fsync(2)`.
#[inline]
pub fn fsync(fd: c_int) -> c_int {
    // SAFETY: [ffi] integers only.
    unsafe { libc::fsync(fd) }
}

/// `dup(2)`.
#[inline]
pub fn dup(fd: c_int) -> c_int {
    // SAFETY: [ffi] integers only.
    unsafe { libc::dup(fd) }
}

/// `dup2(2)`.
#[inline]
pub fn dup2(fd: c_int, to: c_int) -> c_int {
    // SAFETY: [ffi] integers only.
    unsafe { libc::dup2(fd, to) }
}

/// `isatty(3)`.
#[inline]
pub fn isatty(fd: c_int) -> c_int {
    // SAFETY: [ffi] integers only.
    unsafe { libc::isatty(fd) }
}

/// `kqueue(2)`.
#[cfg(target_os = "macos")]
#[inline]
pub fn kqueue() -> c_int {
    // SAFETY: [ffi] no arguments.
    unsafe { libc::kqueue() }
}

/// `_exit(2)`: the process ends at once, nothing of it run on the way.
#[inline]
pub fn _exit(status: c_int) -> ! {
    // SAFETY: [ffi] integers only.
    unsafe { libc::_exit(status) }
}

/// `pthread_self(3)`.
#[inline]
pub fn pthread_self() -> libc::pthread_t {
    // SAFETY: [ffi] no arguments.
    unsafe { libc::pthread_self() }
}

/// `sched_yield(2)`.
#[inline]
pub fn sched_yield() -> c_int {
    // SAFETY: [ffi] no arguments.
    unsafe { libc::sched_yield() }
}

/// `clock_gettime(2)` of `clock` into `tp`.
#[inline]
pub fn clock_gettime(clock: libc::clockid_t, tp: &mut libc::timespec) -> c_int {
    // SAFETY: [ffi] `tp` is a writable `timespec`.
    unsafe { libc::clock_gettime(clock, tp) }
}

/// `pipe(2)` into `fds`.
#[inline]
pub fn pipe(fds: &mut [c_int; 2]) -> c_int {
    // SAFETY: [ffi] `fds` is the two writable descriptors' room.
    unsafe { libc::pipe(fds.as_mut_ptr()) }
}

/// `socket(2)`.
#[inline]
pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int {
    // SAFETY: [ffi] integers only.
    unsafe { libc::socket(domain, ty, protocol) }
}

/// `socketpair(2)` into `fds`.
#[inline]
pub fn socketpair(domain: c_int, ty: c_int, protocol: c_int, fds: &mut [c_int; 2]) -> c_int {
    // SAFETY: [ffi] `fds` is the two writable descriptors' room.
    unsafe { libc::socketpair(domain, ty, protocol, fds.as_mut_ptr()) }
}

/// `unlink(2)` of `path`.
#[inline]
pub fn unlink(path: &CStr) -> c_int {
    // SAFETY: [ffi] a C string.
    unsafe { libc::unlink(path.as_ptr()) }
}

/// `shm_unlink(3)` of `name`.
#[inline]
pub fn shm_unlink(name: &CStr) -> c_int {
    // SAFETY: [ffi] a C string.
    unsafe { libc::shm_unlink(name.as_ptr()) }
}

/// `read(2)` into `buf`, up to its length.
#[inline]
pub fn read(fd: c_int, buf: &mut [u8]) -> isize {
    // SAFETY: [ffi] `buf` is writable for its length.
    unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) }
}

/// `write(2)` of `buf`.
#[inline]
pub fn write(fd: c_int, buf: &[u8]) -> isize {
    // SAFETY: [ffi] `buf` is readable for its length.
    unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) }
}

/// `poll(2)` of `fds`.
#[inline]
pub fn poll(fds: &mut [libc::pollfd], timeout: c_int) -> c_int {
    // SAFETY: [ffi] `fds` is writable for its length, the count given.
    unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fcntl_takes_integer_commands() {
        let mut fds = [-1; 2];
        assert_eq!(pipe(&mut fds), 0);
        assert_eq!(fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC), 0);
        assert_eq!(fcntl(fds[0], libc::F_GETFD, 0) & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
        assert_eq!(write(fds[1], b"ab"), 2);
        let mut buf = [0u8; 4];
        assert_eq!(read(fds[0], &mut buf), 2);
        assert_eq!(&buf[..2], b"ab");
        close(fds[0]);
        close(fds[1]);
    }

    #[test]
    #[should_panic(expected = "takes a pointer")]
    fn fcntl_refuses_pointer_commands() {
        fcntl(0, libc::F_GETLK, 0);
    }

    #[test]
    fn zeroed_is_zero() {
        let st: libc::stat = zeroed();
        assert_eq!(st.st_size, 0);
    }
}
