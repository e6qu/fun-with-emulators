//! The `fwe-sound` program as fwe runs it: holding the sound server's lock
//! for its life, and, once fwe is upgraded and no client is connected,
//! running the new program in its place with the lock held throughout.
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this file's comments are to be interpreted as described
//! in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all
//! capitals, as shown here.

#![allow(clippy::disallowed_methods)] // tests sleep as they like

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The answer to `line` on the test interface at `control`.
fn command(control: &Path, line: &str) -> String {
    let mut s = UnixStream::connect(control).unwrap();
    s.write_all(format!("{line}\n").as_bytes()).unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    answer
}

/// Whether another holder has the lock at `path`: taking it fails.
fn held(path: &Path) -> bool {
    let f = std::fs::File::open(path).unwrap();
    // SAFETY: [ffi] a plain host call on a descriptor this function owns.
    let taken = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    !taken
}

/// Which file is at `path`, if one is: its inode and when it was made.
/// The inode alone does not tell: a file system can give a removed file's
/// number to the next it makes (Linux's ext4 does), as the server's
/// sockets made anew are.
fn identity(path: &Path) -> Option<(u64, i64, i64)> {
    std::fs::metadata(path).ok().map(|m| (m.ino(), m.ctime(), m.ctime_nsec()))
}

/// `program` copied to `to` as a new file (another inode), put in place
/// by a rename, as an upgrade replaces it.
fn install(program: &Path, to: &Path) {
    let new = to.with_extension("new");
    std::fs::copy(program, &new).unwrap();
    std::fs::rename(&new, to).unwrap();
}

/// The server's process, ended and reaped as the test ends, passed or not.
struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn an_upgraded_server_runs_the_new_program_holding_its_lock() {
    let dir = std::env::temp_dir().join(format!("fwe-sound-program-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let program = dir.join("fwe-sound");
    install(Path::new(env!("CARGO_BIN_EXE_fwe-sound")), &program);
    let (socket, control, lock_path) = (dir.join("native"), dir.join("control"), dir.join("lock"));
    let lock = std::fs::File::create(&lock_path).unwrap();
    // SAFETY: [ffi] a plain host call on a descriptor the test owns.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    let fd = lock.as_raw_fd();
    let mut cmd = Command::new(&program);
    cmd.arg(format!("--lock-fd={fd}")).arg("--no-devices").arg(&socket).stdin(Stdio::null());
    // SAFETY: [ffi] in the child, between fork and exec: one async-signal-safe
    // call, keeping the lock's descriptor open across the exec, as fwe
    // hands it.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    let mut server = Server(cmd.spawn().unwrap());
    let child = &mut server.0;
    // The server holds the lock from here on, as an add-on fwe starts does.
    drop(lock);
    let began = Instant::now();
    while !control.exists() {
        assert!(began.elapsed() < Duration::from_secs(10), "the server did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(command(&control, "status").starts_with("output clock "));
    let first = identity(&control).unwrap();

    // Upgraded: the same process serves again, from sockets bound anew,
    // and the lock is never free meanwhile.
    install(Path::new(env!("CARGO_BIN_EXE_fwe-sound")), &program);
    let began = Instant::now();
    loop {
        assert!(held(&lock_path), "the lock was free while the server renewed itself");
        assert!(child.try_wait().unwrap().is_none(), "the server ended");
        if identity(&control).is_some_and(|now| now != first) {
            break;
        }
        assert!(began.elapsed() < Duration::from_secs(20), "the server did not renew itself");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(command(&control, "status").starts_with("output clock "));

    // Its program gone (fwe uninstalled): it ends, and the lock is free.
    std::fs::remove_file(&program).unwrap();
    let began = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(began.elapsed() < Duration::from_secs(20), "the server outlived its program");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "{status}");
    assert!(!held(&lock_path));
    assert!(!socket.exists() && !control.exists());
    let _ = std::fs::remove_dir_all(&dir);
}
