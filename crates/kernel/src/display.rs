//! fwe's display for Linux programs: the Wayland socket of `fwe-display`,
//! fwe's display add-on, whose windows are the Mac's.
//!
//! A guest's Wayland client connects to `wayland-0` in its
//! `XDG_RUNTIME_DIR`, which fwe gives as `/run/user/UID` with the add-on
//! installed ([`GUEST_RUNTIME`], [`guest_runtime`]; with `DISPLAY` and
//! `WAYLAND_DISPLAY`, each unless fwe's environment names one): a Unix
//! socket the guest
//! connects by the name `/run/user/N/wayland-0` reaches the display's
//! socket, `display/wayland-0` in fwe's directory for the user
//! ([`host_socket`]), unless the guest has a socket of its own there (a
//! compositor it runs itself). A guest that binds the name binds its own.
//! The display's X server (Xwayland, which the display starts as an X
//! client first connects) is the guest's display `:0` the same way: a
//! connection to `/tmp/.X11-unix/X0` reaches `display/X0`, unless the
//! guest has a socket of its own there (an X server it runs itself); with
//! the add-on installed, fwe relays no host display ([`crate::x11`]).
//!
//! The display is one process for the user's session, which no guest
//! process ever has as a child (a guest's `wait` for any child is the
//! host's). A fresh fwe starts it ([`start`]) if the add-on is installed
//! beside fwe ([`addon`]) and it is not running, as [`crate::shared::collect`]
//! starts its collector: from a process of its own that ends at once,
//! before the guest runs, out of the program's session. It runs while the
//! display's lock is held, which the starting fwe takes first and hands
//! on, so that a connection made while it starts waits for its socket
//! ([`connect_waits`]) instead of failing. It ends once no client is
//! connected and its program file has been replaced (fwe upgraded); the
//! next fresh fwe starts the new one.
//!
//! Without the add-on, a connection by the display's name is refused, and
//! fwe says once what would serve it ([`refused`]).

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Once;

/// The start of the `XDG_RUNTIME_DIR` fwe gives a guest: `/run/user/UID`,
/// as `systemd-logind` makes it.
pub const GUEST_RUNTIME: &[u8] = b"/run/user/";

/// The display's socket's name in a runtime directory: `WAYLAND_DISPLAY`'s
/// default.
pub const SOCKET: &[u8] = b"wayland-0";

/// The X display's socket: its guest name (display `:0`), and its name in
/// the display's directory.
pub const X_GUEST: &[u8] = b"/tmp/.X11-unix/X0";
pub const X_SOCKET: &[u8] = b"X0";

/// The add-on's program, beside fwe's.
const PROGRAM: &str = "fwe-display";

/// The guest's `XDG_RUNTIME_DIR` for a process of user `uid`.
pub fn guest_runtime(uid: u32) -> Vec<u8> {
    [GUEST_RUNTIME, uid.to_string().as_bytes()].concat()
}

/// The display's directory: `display` in fwe's directory for the user,
/// private to the user.
fn dir() -> Option<Vec<u8>> {
    let mut d = crate::fs::shm::user_dir().ok()?;
    d.extend_from_slice(b"/display");
    let c = std::ffi::CString::new(d.clone()).ok()?;
    // SAFETY: a NUL-terminated path.
    unsafe { libc::mkdir(c.as_ptr(), 0o700) };
    Some(d)
}

/// The display's socket on the host.
pub fn socket() -> Option<Vec<u8>> {
    dir().map(|d| [&d[..], b"/", SOCKET].concat())
}

/// The file whose lock the display holds while it runs.
fn lock_file() -> Option<Vec<u8>> {
    dir().map(|d| [&d[..], b"/lock"].concat())
}

/// The add-on's program, if it is installed beside fwe's (the path fwe
/// was run by, as given: a link of Homebrew's to it is beside the add-on's
/// link).
pub fn addon() -> Option<std::path::PathBuf> {
    let program = own_path()?.parent()?.join(PROGRAM);
    program.is_file().then_some(program)
}

/// The path this process's program was run by.
#[cfg(target_os = "macos")]
fn own_path() -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    unsafe extern "C" {
        fn _NSGetExecutablePath(buf: *mut libc::c_char, size: *mut u32) -> libc::c_int;
    }
    let mut buf = [0u8; 1024];
    let mut size = buf.len() as u32;
    // SAFETY: a buffer of the size given; the host NUL-terminates the path.
    if unsafe { _NSGetExecutablePath(buf.as_mut_ptr().cast(), &mut size) } != 0 {
        return None;
    }
    let path = buf.split(|&b| b == 0).next()?;
    Some(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(path)))
}

#[cfg(not(target_os = "macos"))]
fn own_path() -> Option<std::path::PathBuf> {
    std::env::current_exe().ok()
}

/// Whether `name` (a guest Unix socket's path) is the display's Wayland
/// socket, `/run/user/N/wayland-0`.
pub fn is_guest_name(name: &[u8]) -> bool {
    let Some(rest) = name.strip_prefix(GUEST_RUNTIME) else { return false };
    let Some(slash) = rest.iter().position(|&b| b == b'/') else { return false };
    let (uid, file) = rest.split_at(slash);
    !uid.is_empty() && uid.iter().all(u8::is_ascii_digit) && &file[1..] == SOCKET
}

/// The host socket guest name `name` stands for when connecting, if it
/// is the display's and the guest has no socket of its own there
/// (`own_socket`, asked only then).
pub fn host_socket(name: &[u8], own_socket: impl FnOnce() -> bool) -> Option<Vec<u8>> {
    let file = if is_guest_name(name) {
        SOCKET
    } else if name == X_GUEST {
        X_SOCKET
    } else {
        return None;
    };
    if own_socket() {
        return None;
    }
    dir().map(|d| [&d[..], b"/", file].concat())
}

/// The display's X socket.
pub fn x_socket() -> Option<Vec<u8>> {
    dir().map(|d| [&d[..], b"/", X_SOCKET].concat())
}

/// Whether host path `path` is one of the display's sockets.
pub fn is_host_socket(path: &[u8]) -> bool {
    socket().is_some_and(|s| s == path) || x_socket().is_some_and(|s| s == path)
}

/// The display's lock, taken: a descriptor holding it, or `None` where the
/// display holds it (it runs) or there is no lock file.
fn take_lock() -> Option<OwnedFd> {
    let path = std::ffi::CString::new(lock_file()?).ok()?;
    // SAFETY: a NUL-terminated path. (Not close-on-exec: the display is
    // handed it.)
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CREAT, 0o600) };
    if fd < 0 {
        return None;
    }
    // SAFETY: the descriptor just opened, owned from here on.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: a plain host call on the descriptor.
    let taken = unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    taken.then_some(fd)
}

/// Whether the display runs (or is starting): its lock is held.
pub fn running() -> bool {
    // (A lock taken here goes as the descriptor closes.)
    lock_file().is_some() && take_lock().is_none()
}

/// Start the display if the add-on is installed and it is not running:
/// for a fresh fwe, before the guest runs (the process is single-threaded).
pub fn start() {
    let Some(program) = addon() else { return };
    let (Some(lock), Some(socket)) = (take_lock(), socket()) else { return };
    let Some(log) = dir().map(|d| [&d[..], b"/log"].concat()) else { return };
    use std::os::unix::ffi::OsStrExt;
    let (Ok(program), Ok(socket), Ok(log)) = (
        std::ffi::CString::new(program.as_os_str().as_bytes()),
        std::ffi::CString::new(socket),
        std::ffi::CString::new(log),
    ) else {
        return;
    };
    let lock_arg = std::ffi::CString::new(format!("--lock-fd={}", lock.as_raw_fd()))
        .expect("no NUL in a number");
    let argv = [program.as_ptr(), lock_arg.as_ptr(), socket.as_ptr(), std::ptr::null()];
    // SAFETY: a fork from the single-threaded fresh fwe; the first child
    // only forks and ends, and the second detaches and executes the
    // display, with everything it uses made before the fork.
    unsafe {
        match libc::fork() {
            0 => {
                if libc::fork() == 0 {
                    // Out of the program's session and process group, its
                    // signals at their defaults and none blocked.
                    libc::setsid();
                    crate::shared::detach_descriptors_keeping(lock.as_raw_fd());
                    let out = libc::open(
                        log.as_ptr(),
                        libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
                        0o600,
                    );
                    if out >= 0 {
                        libc::dup2(out, 1);
                        libc::dup2(out, 2);
                        libc::close(out);
                    }
                    let mut none: libc::sigset_t = std::mem::zeroed();
                    libc::sigemptyset(&mut none);
                    crate::host::set_signal_mask(&none);
                    for sig in 1..32 {
                        libc::signal(sig, libc::SIG_DFL);
                    }
                    libc::execv(program.as_ptr(), argv.as_ptr());
                }
                libc::_exit(0)
            }
            -1 => {}
            child => {
                let mut status = 0;
                while libc::waitpid(child, &mut status, 0) < 0
                    && crate::host::last_errno().is(libc::EINTR)
                {}
            }
        }
    }
    // The display holds the lock from here on; this descriptor closes.
    drop(lock);
}

/// How long a connection waits for a display that is starting.
const STARTING: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether a connection to the display's socket that failed with host
/// errno `e` is to be tried again: the display is starting (its lock is
/// held, its socket not yet bound), for up to [`STARTING`] since `since`.
pub fn connect_waits(e: i32, since: std::time::Instant) -> bool {
    matches!(e, libc::ENOENT | libc::ECONNREFUSED) && since.elapsed() < STARTING && running()
}

/// A connection by the display's name was refused (no display runs): say
/// once what would serve it.
pub fn refused() {
    static SAID: Once = Once::new();
    SAID.call_once(|| {
        if addon().is_some() {
            eprintln!(
                "fwe: fwe's display is not running; the next program fwe starts afresh starts it"
            );
        } else {
            eprintln!(
                "fwe: a program asked for a display (Wayland or X); fwe's display add-on ({PROGRAM}) is not installed beside fwe"
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `/run/user/N/wayland-0` is the display's, for any user; other
    /// names, and other sockets of the runtime directory, are not.
    #[test]
    fn the_displays_guest_name() {
        assert!(is_guest_name(b"/run/user/0/wayland-0"));
        assert!(is_guest_name(b"/run/user/501/wayland-0"));
        assert!(!is_guest_name(b"/run/user/501/wayland-1"));
        assert!(!is_guest_name(b"/run/user//wayland-0"));
        assert!(!is_guest_name(b"/run/user/x/wayland-0"));
        assert!(!is_guest_name(b"/run/user/501/pulse/native"));
        assert!(!is_guest_name(b"/tmp/wayland-0"));
        assert_eq!(guest_runtime(501), b"/run/user/501");
    }

    /// A guest's own socket at the name is its own; otherwise the name is
    /// the display's socket.
    #[test]
    fn a_guests_own_socket_is_its_own() {
        assert_eq!(host_socket(b"/run/user/0/wayland-0", || true), None);
        assert_eq!(host_socket(b"/run/user/0/wayland-0", || false), socket());
        assert_eq!(host_socket(b"/tmp/x", || panic!("not asked")), None);
        assert_eq!(host_socket(b"/tmp/.X11-unix/X0", || true), None);
        assert_eq!(host_socket(b"/tmp/.X11-unix/X0", || false), x_socket());
        assert_eq!(host_socket(b"/tmp/.X11-unix/X1", || panic!("not asked")), None);
        assert!(x_socket().is_none_or(|x| is_host_socket(&x)));
    }
}
