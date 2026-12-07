//! fwe's add-ons: programs installed beside fwe's own that serve a Linux
//! session what macOS has in no Linux form, each one process for the
//! user's session: the display (`fwe-display`, [`crate::display`]) and the
//! sound server (`fwe-sound`, [`crate::pulse`]).
//!
//! An add-on is a process no guest process ever has as a child (a guest's
//! `wait` for any child is the host's). A fresh fwe starts each one
//! installed beside fwe ([`Addon::installed`]) that is not running
//! ([`start_all`]), as [`crate::shared::collect`] starts its collector:
//! from a process of its own that ends at once, before the guest runs,
//! out of the program's session. An add-on runs while its lock is held,
//! which the starting fwe takes first and hands on (`--lock-fd=N`), so
//! that a connection made while it starts waits for its socket
//! ([`Addon::connect_waits`]) instead of failing. Once no client is
//! connected and its program file has been replaced (fwe upgraded), an
//! add-on runs the new program in its place, holding the lock throughout:
//! a fresh fwe that found it running, and so started none, is served by
//! the new one (a connection meanwhile waits, as for one starting).
//!
//! Each add-on's sockets, lock and log are in a directory of its own in
//! fwe's directory for the user ([`crate::fs::shm::user_dir`]), private to
//! the user.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Once;

/// An add-on: its program, the directory of its files in fwe's directory
/// for the user, the socket it serves there (the one fwe names it on its
/// command line), and what a guest asks of it, for [`Addon::refused`].
pub struct Addon {
    pub program: &'static str,
    dir: &'static [u8],
    socket: &'static [u8],
    asked: &'static str,
    said: Once,
}

/// fwe's display.
pub static DISPLAY: Addon = Addon {
    program: "fwe-display",
    dir: b"display",
    socket: crate::display::SOCKET,
    asked: "a display (Wayland or X)",
    said: Once::new(),
};

/// fwe's sound server.
pub static SOUND: Addon = Addon {
    program: "fwe-sound",
    dir: b"sound",
    socket: crate::pulse::OWN_SOCKET,
    asked: "a sound server",
    said: Once::new(),
};

/// The add-ons fwe knows.
const ALL: [&Addon; 2] = [&DISPLAY, &SOUND];

impl Addon {
    /// The add-on's directory, made if missing.
    pub fn dir(&self) -> Option<Vec<u8>> {
        let mut d = crate::fs::shm::user_dir().ok()?;
        d.push(b'/');
        d.extend_from_slice(self.dir);
        let c = std::ffi::CString::new(d.clone()).ok()?;
        // SAFETY: a NUL-terminated path.
        unsafe { libc::mkdir(c.as_ptr(), 0o700) };
        Some(d)
    }

    /// File `name` of the add-on's directory.
    pub fn file(&self, name: &[u8]) -> Option<Vec<u8>> {
        self.dir().map(|d| [&d[..], b"/", name].concat())
    }

    /// The socket it serves.
    pub fn socket(&self) -> Option<Vec<u8>> {
        self.file(self.socket)
    }

    /// The add-on's program, if it is installed beside fwe's (the path fwe
    /// was run by, as given: a link of Homebrew's to it is beside the
    /// add-on's link).
    pub fn installed(&self) -> Option<std::path::PathBuf> {
        let program = own_path()?.parent()?.join(self.program);
        program.is_file().then_some(program)
    }

    /// The add-on's lock, taken: a descriptor holding it, or `None` where
    /// the add-on holds it (it runs) or there is no lock file.
    fn take_lock(&self) -> Option<OwnedFd> {
        let path = std::ffi::CString::new(self.file(b"lock")?).ok()?;
        // SAFETY: a NUL-terminated path. (Not close-on-exec: the add-on is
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

    /// Whether the add-on runs (or is starting): its lock is held.
    pub fn running(&self) -> bool {
        // (A lock taken here goes as the descriptor closes.)
        self.file(b"lock").is_some() && self.take_lock().is_none()
    }

    /// Start the add-on if it is installed and not running: for a fresh
    /// fwe, before the guest runs (the process is single-threaded).
    fn start(&self) {
        let Some(program) = self.installed() else { return };
        let (Some(lock), Some(socket)) = (self.take_lock(), self.socket()) else { return };
        let Some(log) = self.file(b"log") else { return };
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
        // SAFETY: a fork from the single-threaded fresh fwe; the first
        // child only forks and ends, and the second detaches and executes
        // the add-on, with everything it uses made before the fork.
        unsafe {
            match libc::fork() {
                0 => {
                    if libc::fork() == 0 {
                        // Out of the program's session and process group,
                        // its signals at their defaults and none blocked.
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
        // The add-on holds the lock from here on; this descriptor closes.
        drop(lock);
    }

    /// Whether a connection to the add-on's socket that failed with host
    /// errno `e` is to be tried again: the add-on is starting (its lock is
    /// held, its socket not yet bound), for up to [`STARTING`] since
    /// `since`.
    pub fn connect_waits(&self, e: i32, since: std::time::Instant) -> bool {
        matches!(e, libc::ENOENT | libc::ECONNREFUSED)
            && since.elapsed() < STARTING
            && self.running()
    }

    /// A connection to the add-on was refused (it does not run): say once
    /// what would serve it.
    pub fn refused(&self) {
        self.said.call_once(|| {
            let program = self.program;
            if self.installed().is_some() {
                eprintln!(
                    "fwe: {program} is not running; the next program fwe starts afresh starts it"
                );
            } else {
                eprintln!(
                    "fwe: a program asked for {}; fwe's add-on {program} is not installed beside fwe",
                    self.asked
                );
            }
        });
    }
}

/// How long a connection waits for an add-on that is starting.
const STARTING: std::time::Duration = std::time::Duration::from_secs(10);

/// Start each add-on that is installed and not running: for a fresh fwe,
/// before the guest runs (the process is single-threaded).
pub fn start_all() {
    for addon in ALL {
        addon.start();
    }
}

/// The add-on host path `path` is a socket of, if any.
pub fn of_socket(path: &[u8]) -> Option<&'static Addon> {
    if crate::display::is_host_socket(path) {
        Some(&DISPLAY)
    } else if crate::pulse::is_own_socket(path) {
        Some(&SOUND)
    } else {
        None
    }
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
