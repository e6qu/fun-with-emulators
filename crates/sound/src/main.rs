//! `fwe-sound`'s process.
//!
//! `fwe-sound [--lock-fd=N] [--no-devices] SOCKET`: serve PulseAudio's
//! native protocol at `SOCKET`, and the test interface at `control` beside
//! it ([`fwe_sound::server::run`]). fwe starts it holding the sound
//! server's lock in descriptor `N`, which it keeps for its life. With
//! `--no-devices` it opens none of the Mac's devices and keeps time by the
//! host's clock. Once no client is connected and its program file is no
//! longer the one it runs (fwe was upgraded), it runs the new program in
//! its place ([`run_anew`]), the lock held throughout: a fresh fwe that
//! found it running, and so started none, is served by the new one. It
//! ends only where its program file is gone.

use fwe_sound::server::{self, Options};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

const USAGE: &str = "usage: fwe-sound [--lock-fd=N] [--no-devices] SOCKET";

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
    use std::os::unix::ffi::OsStrExt;
    let Some(program) = program else {
        return std::io::Error::other("its path is unknown");
    };
    let args: Vec<std::ffi::CString> = std::iter::once(program.into_os_string())
        .chain(std::env::args_os().skip(1))
        .filter_map(|a| std::ffi::CString::new(a.as_bytes()).ok())
        .collect();
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    // SAFETY: [ffi] a NUL-terminated array of NUL-terminated strings that
    // outlive the call.
    unsafe { libc::execv(argv[0], argv.as_ptr()) };
    std::io::Error::last_os_error()
}

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn main() {
    let mut socket = None;
    let mut lock: Option<OwnedFd> = None;
    let mut devices = true;
    for arg in std::env::args_os().skip(1) {
        match arg.to_str() {
            Some("--no-devices") => devices = false,
            Some(a) if a.starts_with("--lock-fd=") => {
                match a["--lock-fd=".len()..].parse::<i32>() {
                    // SAFETY: [ffi] the descriptor fwe handed over, held from
                    // here on.
                    Ok(fd) if fd > 2 => lock = Some(unsafe { OwnedFd::from_raw_fd(fd) }),
                    _ => usage(),
                }
            }
            _ if socket.is_none() => socket = Some(std::path::PathBuf::from(arg)),
            _ => usage(),
        }
    }
    let Some(socket) = socket else { usage() };
    let program = std::env::current_exe().ok();
    let anew = program.clone();
    let ran = program.as_deref().and_then(identity);
    let ends = move || program.as_deref().and_then(identity) != ran;
    let control = socket.with_file_name("control");
    let code = match server::run(&socket, &control, Options { devices }, &ends) {
        Ok(()) => {
            let e = run_anew(anew);
            eprintln!("fwe-sound: its new program: {e}");
            0
        }
        Err(e) => {
            eprintln!("fwe-sound: {e}");
            1
        }
    };
    // The lock goes with the process.
    drop(lock);
    std::process::exit(code);
}
