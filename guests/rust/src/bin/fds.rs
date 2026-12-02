//! The guest's descriptor table: fwe's own descriptors stay out of reach of
//! a guest that closes everything, and `/proc/self/fd` lists what is open.
use std::os::fd::AsRawFd;

const SIGUSR1: i32 = 10;
const SIG_BLOCK: i32 = 0;
const RLIMIT_NOFILE: i32 = 7;
const EBADF: i32 = 9;
const EPERM: i32 = 1;
const EINVAL: i32 = 22;
const EMFILE: i32 = 24;
const F_DUPFD: i32 = 0;
const F_GETFD: i32 = 1;
const SYS_CLOSE_RANGE: i64 = 436;

#[repr(C)]
struct Rlimit {
    cur: u64,
    max: u64,
}

unsafe extern "C" {
    fn eventfd(initval: u32, flags: i32) -> i32;
    fn signalfd(fd: i32, mask: *const [u64; 16], flags: i32) -> i32;
    fn sigprocmask(how: i32, set: *const [u64; 16], old: *mut [u64; 16]) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn getpid() -> i32;
    fn getrlimit(res: i32, lim: *mut Rlimit) -> i32;
    fn setrlimit(res: i32, lim: *const Rlimit) -> i32;
    fn close(fd: i32) -> i32;
    fn dup2(old: i32, new: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn read(fd: i32, buf: *mut std::ffi::c_void, len: usize) -> isize;
    fn write(fd: i32, buf: *const std::ffi::c_void, len: usize) -> isize;
    fn syscall(n: i64, ...) -> i64;
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn __errno_location() -> *mut i32;
}

fn errno() -> i32 {
    // SAFETY: musl's errno location for this thread.
    unsafe { *__errno_location() }
}

fn name(e: i32) -> &'static str {
    match e {
        EBADF => "EBADF",
        EPERM => "EPERM",
        EINVAL => "EINVAL",
        EMFILE => "EMFILE",
        _ => "?",
    }
}

fn nofile() -> Rlimit {
    let mut lim = Rlimit { cur: 0, max: 0 };
    // SAFETY: a valid out-parameter.
    unsafe { getrlimit(RLIMIT_NOFILE, &mut lim) };
    lim
}

fn main() {
    let exe = std::env::current_exe().unwrap();
    match std::env::args().nth(1).as_deref() {
        // Close every descriptor from 3 to the limit, as daemons and spawn
        // helpers do, keeping only an eventfd and a signalfd: paths still
        // resolve, and both descriptors still work.
        // The same after raising the soft limit to the hard one, so the
        // closing reaches every descriptor the guest could ever have.
        Some(mode @ ("close-all" | "close-all-hard")) => {
            if mode == "close-all-hard" {
                let lim = nofile();
                // SAFETY: a valid in-parameter.
                unsafe { setrlimit(RLIMIT_NOFILE, &Rlimit { cur: lim.max, max: lim.max }) };
            }
            let mut mask = [0u64; 16];
            mask[0] = 1 << (SIGUSR1 - 1);
            // SAFETY: valid sets; plain calls.
            let (efd, sfd) = unsafe {
                sigprocmask(SIG_BLOCK, &mask, std::ptr::null_mut());
                (eventfd(0, 0), signalfd(-1, &mask, 0))
            };
            let lim = nofile();
            println!("soft limit {}", lim.cur);
            for fd in 3..lim.cur as i32 {
                if fd != efd && fd != sfd {
                    // SAFETY: closing descriptors this process may hold.
                    unsafe { close(fd) };
                }
            }
            println!("read own binary: {}", std::fs::read(&exe).is_ok());
            let mut v = 3u64.to_ne_bytes();
            // SAFETY: 8-byte buffers.
            let n = unsafe {
                write(efd, v.as_ptr().cast(), 8);
                read(efd, v.as_mut_ptr().cast(), 8)
            };
            println!("eventfd: {n} bytes, value {}", u64::from_ne_bytes(v));
            let mut info = [0u8; 128];
            // SAFETY: plain calls; a 128-byte buffer.
            let n = unsafe {
                kill(getpid(), SIGUSR1);
                read(sfd, info.as_mut_ptr().cast(), 128)
            };
            println!("signalfd: {n} bytes, signal {}", info[0]);
        }
        // close_range over everything from 3 up.
        Some("close-range") => {
            let file = std::fs::File::open(&exe).unwrap();
            let fd = file.as_raw_fd();
            // SAFETY: plain system call.
            let r = unsafe { syscall(SYS_CLOSE_RANGE, 3i64, u32::MAX as i64, 0i64) };
            // SAFETY: F_GETFD only queries the descriptor.
            let gone = unsafe { fcntl(fd, 1) } < 0 && errno() == EBADF;
            std::mem::forget(file);
            println!("close_range {r}, file closed: {gone}");
            println!("read own binary: {}", std::fs::read(&exe).is_ok());
        }
        // /proc/self/fd lists the open descriptors and links each to what
        // it refers to.
        Some("proc-fd") => {
            let file = std::fs::File::open(&exe).unwrap();
            let mut p = [0; 2];
            // SAFETY: a 2-element array.
            unsafe { pipe(p.as_mut_ptr()) };
            let mut listed: Vec<i32> = std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .map(|e| e.unwrap().file_name().to_str().unwrap().parse().unwrap())
                .collect();
            listed.sort();
            let fd = file.as_raw_fd();
            let expect = [0, 1, 2, fd, p[0], p[1]];
            println!("lists the open ones: {}", expect.iter().all(|f| listed.contains(f)));
            // Exactly what fcntl says is open (inherited descriptors
            // included), plus the listing's own directory descriptor, which
            // is closed again by now.
            let open: Vec<i32> = (0..nofile().max as i32)
                // SAFETY: F_GETFD only queries the descriptor.
                .filter(|&f| unsafe { fcntl(f, 1) } >= 0)
                .collect();
            let extra: Vec<&i32> = listed.iter().filter(|f| !open.contains(f)).collect();
            println!(
                "and nothing else: {}",
                open.iter().all(|f| listed.contains(f)) && extra.len() == 1
            );
            let link = std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
            println!("file link is its path: {}", link == exe);
            let link = std::fs::read_link(format!("/proc/self/fd/{}", p[0])).unwrap();
            println!("pipe link: {}", link.to_str().unwrap().starts_with("pipe:["));
            // Opening the entry gives a working descriptor for the same pipe.
            let reopened = std::fs::File::open(format!("/proc/self/fd/{}", p[0])).unwrap();
            // SAFETY: a 1-byte buffer.
            unsafe { write(p[1], b"z".as_ptr().cast(), 1) };
            let mut b = 0u8;
            // SAFETY: a 1-byte buffer.
            let n = unsafe { read(reopened.as_raw_fd(), (&raw mut b).cast(), 1) };
            println!("reopened pipe reads: {n} {}", b as char);
        }
        // The limit is virtual and bounds what the guest can name, as
        // Linux's soft limit does.
        Some("limits") => {
            let lim = nofile();
            println!("hard limit above soft: {}", lim.max >= lim.cur);
            // SAFETY: plain calls.
            let (r, e) = unsafe { (dup2(1, lim.cur as i32), errno()) };
            println!("dup2 at the soft limit: {r} {}", name(e));
            // SAFETY: plain call.
            let r = unsafe { dup2(1, lim.cur as i32 - 1) };
            println!("dup2 just below it: {}", r == lim.cur as i32 - 1);
            // SAFETY: plain call.
            unsafe { close(lim.cur as i32 - 1) };
            // SAFETY: plain calls.
            let (r, e) = unsafe { (fcntl(1, F_DUPFD, lim.cur as i32), errno()) };
            println!("F_DUPFD from it: {r} {}", name(e));
            // Root may raise it as far as `fs.nr_open`, not past it.
            let nr_open: u64 = std::fs::read_to_string("/proc/sys/fs/nr_open")
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(1 << 20);
            let above = Rlimit { cur: nr_open + 1, max: nr_open + 1 };
            // SAFETY: a valid in-parameter.
            let (r, e) = unsafe { (setrlimit(RLIMIT_NOFILE, &above), errno()) };
            println!("raising past fs.nr_open: {r} {}", name(e));
            let most = Rlimit { cur: lim.max, max: nr_open };
            // SAFETY: a valid in-parameter.
            let r = unsafe { setrlimit(RLIMIT_NOFILE, &most) };
            println!("raising to it: {r}, hard limit now fs.nr_open {}", nofile().max == nr_open);

            // With the soft limit lowered and every descriptor below it
            // taken, a new one fails with EMFILE, whatever makes it.
            let lower = Rlimit { cur: 32, max: lim.max };
            // SAFETY: a valid in-parameter.
            unsafe { setrlimit(RLIMIT_NOFILE, &lower) };
            println!("soft limit now {}", nofile().cur);
            let mut held = Vec::new();
            loop {
                // SAFETY: plain call.
                let fd = unsafe { fcntl(1, F_DUPFD, 0) };
                if fd < 0 {
                    let next = held.last().map_or(0, |&l| l + 1);
                    println!("dup stopped at {next}: {}", name(errno()));
                    break;
                }
                held.push(fd);
            }
            // SAFETY: plain calls.
            let (r, e) = unsafe { (eventfd(0, 0), errno()) };
            println!("eventfd: {r} {}", name(e));
            // One free: a pipe needs two.
            let last = held.pop().unwrap();
            // SAFETY: plain call.
            unsafe { close(last) };
            let mut p = [0i32; 2];
            // SAFETY: a 2-element array.
            let (r, e) = unsafe { (pipe(p.as_mut_ptr()), errno()) };
            println!("pipe with one free: {r} {}", name(e));
            // SAFETY: plain call; the free one is still free.
            let fd = unsafe { eventfd(0, 0) };
            println!("eventfd with one free: {}", fd == last);
            // The eventfd works, so fwe's record of the one refused above
            // did not linger.
            // SAFETY: an 8-byte value.
            let w = unsafe { write(fd, 7u64.to_ne_bytes().as_ptr().cast(), 8) };
            let mut v = [0u8; 8];
            // SAFETY: an 8-byte buffer.
            let n = unsafe { read(fd, v.as_mut_ptr().cast(), 8) };
            println!("and counts: {w} {n} {}", u64::from_ne_bytes(v));
        }
        // Another process's descriptors, as `/proc/<pid>/fd` lists them:
        // its own, none of fwe's, whatever limit it set itself.
        Some("others") => {
            let (mut p, mut ready) = ([0i32; 2], [0i32; 2]);
            // SAFETY: valid out-arrays.
            unsafe {
                pipe(p.as_mut_ptr());
                pipe(ready.as_mut_ptr());
            }
            // SAFETY: the child only raises its limit, reads and ends.
            let child = unsafe { fork() };
            if child == 0 {
                let lim = nofile();
                let raised = Rlimit { cur: lim.cur + 64, max: lim.max };
                let mut b = 0u8;
                // SAFETY: a valid in-parameter; valid buffers of one byte.
                unsafe {
                    setrlimit(RLIMIT_NOFILE, &raised);
                    write(ready[1], b"r".as_ptr().cast(), 1);
                    read(p[0], (&raw mut b).cast(), 1);
                    _exit(0)
                };
            }
            let mut b = 0u8;
            // SAFETY: a valid buffer of one byte.
            unsafe { read(ready[0], (&raw mut b).cast(), 1) };
            let list = |pid: &str| -> Vec<i32> {
                let mut l: Vec<i32> = std::fs::read_dir(format!("/proc/{pid}/fd"))
                    .unwrap()
                    .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                    .collect();
                l.sort_unstable();
                l
            };
            // A fork's table is its parent's (with whatever both were
            // given by those that started them): the child's listing holds
            // nothing the parent's own does not.
            let own = list("self");
            let beyond: Vec<i32> =
                list(&child.to_string()).into_iter().filter(|fd| !own.contains(fd)).collect();
            println!("the child's descriptors beyond the parent's: {beyond:?}");
            for fd in &beyond {
                let to = std::fs::read_link(format!("/proc/{child}/fd/{fd}"));
                println!("  {fd}: {to:?}");
            }
            let mut status = 0;
            // SAFETY: the pipe's write end; a valid out-parameter.
            unsafe {
                write(p[1], b"x".as_ptr().cast(), 1);
                waitpid(child, &mut status, 0);
            }
        }
        Some("raised") => {
            // Nothing is open at the soft limit, whatever fwe holds.
            let lim = nofile();
            let at = lim.cur as i32;
            // SAFETY: plain calls.
            let (r, e) = unsafe { (close(at), errno()) };
            println!("close at the soft limit: {r} {}", name(e));
            // SAFETY: plain calls.
            let (r, e) = unsafe { (fcntl(at, F_GETFD), errno()) };
            println!("F_GETFD there: {r} {}", name(e));
            // Raised past it, the numbers above it are the guest's, given
            // in turn, and the root is still fwe's.
            let raised = Rlimit { cur: lim.cur + 64, max: lim.max };
            // SAFETY: a valid in-parameter.
            let r = unsafe { setrlimit(RLIMIT_NOFILE, &raised) };
            println!("raised by 64: {r}");
            let mut held = Vec::new();
            loop {
                // SAFETY: plain call.
                let fd = unsafe { fcntl(1, F_DUPFD, 0) };
                if fd < 0 {
                    println!("dup stopped at the new limit: {} {}", fd, name(errno()));
                    break;
                }
                held.push(fd);
            }
            let past: Vec<i32> = held.iter().copied().filter(|&fd| fd >= at).collect();
            let each = past.windows(2).all(|w| w[1] == w[0] + 1);
            println!("past the old limit: {} in turn {each}", past.len());
            for fd in held.into_iter().filter(|&fd| fd > 2) {
                // SAFETY: closing what this scenario opened.
                unsafe { close(fd) };
            }
            let own = std::fs::read("/fds").is_ok_and(|b| b.starts_with(b"\x7fELF"));
            println!("own binary read through the root: {own}");
            // SAFETY: a fork; the child only reads a file and leaves.
            let pid = unsafe { fork() };
            if pid == 0 {
                let ok = std::fs::read("/fds").is_ok_and(|b| b.starts_with(b"\x7fELF"));
                // SAFETY: leaving the child at once.
                unsafe { _exit(if ok { 0 } else { 1 }) };
            }
            let mut status = 0;
            // SAFETY: a valid out-parameter.
            unsafe { waitpid(pid, &mut status, 0) };
            println!("and by a child: {}", status == 0);
        }
        other => {
            eprintln!("unknown scenario {other:?}");
            std::process::exit(2);
        }
    }
}
