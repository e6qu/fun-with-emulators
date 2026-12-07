//! `fwe-display`'s process: the compositor on a thread of its own, and
//! the windows on the main thread.
//!
//! `fwe-display [--lock-fd=N] SOCKET`: serve Wayland at `SOCKET`. fwe
//! starts it ([`fwe_kernel::addon`]) holding the display's lock in
//! descriptor `N`, which it keeps for its life. Once no client is
//! connected and its program file is no longer the one it runs (fwe was
//! upgraded), it runs the new program in its place ([`run_anew`]), the
//! lock held throughout: a fresh fwe that found it running, and so started
//! none, is served by the new one. It ends where its program file is gone,
//! and on a panic on either thread.

use fwe_display::wayland;
#[cfg(target_os = "macos")]
use fwe_display::window;
use fwe_kernel::display;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;

const USAGE: &str = "usage: fwe-display [--lock-fd=N] SOCKET";

/// What names a program file: its device, inode and change time.
fn identity(path: &std::path::Path) -> Option<(u64, u64, i64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.ctime()))
}

/// The program now installed at `program`, the path this one was run
/// from (read as it started: Linux's `/proc/self/exe` names the replaced
/// file once it is), run in this process's place with its arguments: the
/// lock's descriptor, which is not closed on exec, stays held across.
/// Returns only where that fails.
fn run_anew(program: Option<std::path::PathBuf>) -> std::io::Error {
    let Some(program) = program else {
        return std::io::Error::other("its path is unknown");
    };
    let args: Vec<std::ffi::CString> = std::iter::once(program.into_os_string())
        .chain(std::env::args_os().skip(1))
        .filter_map(|a| std::ffi::CString::new(a.as_bytes()).ok())
        .collect();
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    // SAFETY: a NUL-terminated array of NUL-terminated strings that outlive
    // the call.
    unsafe { libc::execv(argv[0], argv.as_ptr()) };
    std::io::Error::last_os_error()
}

fn main() {
    let mut socket = None;
    let mut lock: Option<OwnedFd> = None;
    for arg in std::env::args_os().skip(1) {
        match arg.to_str().and_then(|a| a.strip_prefix("--lock-fd=")) {
            Some(n) => match n.parse::<i32>() {
                // SAFETY: the descriptor fwe handed over, held from here on.
                Ok(fd) if fd > 2 => lock = Some(unsafe { OwnedFd::from_raw_fd(fd) }),
                _ => {
                    eprintln!("{USAGE}");
                    std::process::exit(2);
                }
            },
            None if socket.is_none() => socket = Some(std::path::PathBuf::from(arg)),
            None => {
                eprintln!("{USAGE}");
                std::process::exit(2);
            }
        }
    }
    let Some(socket) = socket else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    // A panic on either thread ends the process, said on its error output:
    // half a display (windows with no compositor, or a compositor with no
    // windows) serves nobody, and the next fwe starts a whole one.
    let said = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        said(info);
        std::process::abort();
    }));
    let program = std::env::current_exe().ok();
    let anew = program.clone();
    let ran = program.as_deref().and_then(identity);
    let (to_ui, ui_rx) = std::sync::mpsc::channel();
    let (from_ui, from_rx) = std::sync::mpsc::channel();
    let mut ends = [0; 2];
    // SAFETY: pipe writes the two descriptors it makes.
    if unsafe { libc::pipe(ends.as_mut_ptr()) } != 0 {
        eprintln!("fwe-display: pipe: {}", std::io::Error::last_os_error());
        std::process::exit(1);
    }
    // SAFETY: the pipe's ends, just made, owned from here on.
    let (read_end, write_end) =
        unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    let link = wayland::UiLink {
        to_ui,
        wake_ui: Box::new(wake_ui),
        from_ui: from_rx,
        wake: read_end,
        ends_when_idle: Box::new(move || program.as_deref().and_then(identity) != ran),
    };
    std::thread::Builder::new()
        .name("wayland".into())
        .spawn(move || {
            let control = socket.with_file_name("control");
            let x_socket = socket.with_file_name(std::ffi::OsStr::from_bytes(display::X_SOCKET));
            let code = match wayland::run(&socket, &x_socket, &control, link) {
                Ok(()) => {
                    let e = run_anew(anew);
                    eprintln!("fwe-display: its new program: {e}");
                    0
                }
                Err(e) => {
                    eprintln!("fwe-display: {e}");
                    1
                }
            };
            // The lock goes with the process.
            drop(lock);
            std::process::exit(code);
        })
        .expect("the compositor's thread");
    #[cfg(target_os = "macos")]
    {
        window::run(ui_rx, from_ui, write_end);
        // The compositor's thread ends the process; the windowing side
        // returns only if the compositor's channel went first.
        loop {
            std::thread::park();
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (ui_rx, from_ui, write_end);
        eprintln!("fwe-display: windows are macOS's");
        std::process::exit(1);
    }
}

fn wake_ui() {
    #[cfg(target_os = "macos")]
    window::wake();
}
