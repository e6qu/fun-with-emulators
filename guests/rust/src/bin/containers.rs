//! What container tools ask of the kernel beyond namespaces, one scenario
//! per argument, each printing what it observed. Runs as (virtual) root in
//! a root filesystem with `/tmp` and `/etc`.
//!
//! The C library calls go straight to the statically linked musl, declared
//! here, so the guest needs no crates.

use std::ffi::CString;

const EPERM: i32 = 1;
const EINTR: i32 = 4;
const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const EEXIST: i32 = 17;
const ENODATA: i32 = 61;
const EOPNOTSUPP: i32 = 95;
const EFAULT: i32 = 14;
const EXDEV: i32 = 18;
const EINVAL: i32 = 22;
const EROFS: i32 = 30;
const ENOTEMPTY: i32 = 39;
const ESTALE: i32 = 116;
const ENXIO: i32 = 6;
const EAFNOSUPPORT: i32 = 97;
const MSG_PEEK: i32 = 2;
const MSG_DONTWAIT: i32 = 0x40;
const O_NONBLOCK: i32 = 0o4000;
const F_SETFL: i32 = 4;
const SOL_SOCKET: i32 = 1;
const SO_TYPE: i32 = 3;
const SCM_RIGHTS: i32 = 1;
const XATTR_CREATE: i32 = 1;
const AF_UNIX: i32 = 1;
const SOCK_STREAM: i32 = 1;
const SOCK_SEQPACKET: i32 = 5;
const MSG_TRUNC: i32 = 0x20;
const O_RDONLY: i32 = 0;
const O_WRONLY: i32 = 1;
const O_CREAT: i32 = 0o100;
const O_DIRECTORY: i32 = 0o40000;
const O_PATH: i32 = 0o10000000;
const EPOLLIN: u32 = 1;
const EPOLLHUP: u32 = 0x10;
const EPOLLRDHUP: u32 = 0x2000;
const EPOLL_CTL_ADD: i32 = 1;
const EPOLL_CTL_MOD: i32 = 3;
const EPOLLOUT: u32 = 4;
const EPOLLET: u32 = 1 << 31;
const EPOLLONESHOT: u32 = 1 << 30;
const O_RDWR: i32 = 2;
const O_NOFOLLOW: i32 = 0o100000;
const O_CLOEXEC: i32 = 0o2000000;
const CLONE_NEWNET: i32 = 0x4000_0000;

#[repr(C)]
struct SockaddrUn {
    family: u16,
    path: [u8; 108],
}

#[repr(C)]
struct EpollEvent {
    events: u32,
    data: u64,
}

#[repr(C)]
struct Iovec {
    base: *mut u8,
    len: usize,
}

#[repr(C)]
struct Msghdr {
    name: *mut u8,
    namelen: u32,
    iov: *mut Iovec,
    iovlen: usize,
    control: *mut u8,
    controllen: usize,
    flags: i32,
}

unsafe extern "C" {
    fn setxattr(
        p: *const std::ffi::c_char,
        n: *const std::ffi::c_char,
        v: *const u8,
        s: usize,
        f: i32,
    ) -> i32;
    fn lsetxattr(
        p: *const std::ffi::c_char,
        n: *const std::ffi::c_char,
        v: *const u8,
        s: usize,
        f: i32,
    ) -> i32;
    fn getxattr(
        p: *const std::ffi::c_char,
        n: *const std::ffi::c_char,
        v: *mut u8,
        s: usize,
    ) -> isize;
    fn listxattr(p: *const std::ffi::c_char, l: *mut u8, s: usize) -> isize;
    fn removexattr(p: *const std::ffi::c_char, n: *const std::ffi::c_char) -> i32;
    fn symlink(t: *const std::ffi::c_char, p: *const std::ffi::c_char) -> i32;
    fn mkdir(p: *const std::ffi::c_char, m: u32) -> i32;
    fn chmod(p: *const std::ffi::c_char, m: u32) -> i32;
    fn fchmod(fd: i32, m: u32) -> i32;
    fn open(p: *const std::ffi::c_char, f: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn read(fd: i32, b: *mut std::ffi::c_void, n: usize) -> isize;
    fn write(fd: i32, b: *const std::ffi::c_void, n: usize) -> isize;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, o: i32) -> i32;
    fn setuid(u: u32) -> i32;
    fn geteuid() -> u32;
    fn setns(fd: i32, t: i32) -> i32;
    fn prctl(op: i32, a: u64, b: u64, c: u64, d: u64) -> i32;
    fn execv(p: *const std::ffi::c_char, argv: *const *const std::ffi::c_char) -> i32;
    fn execve(
        p: *const std::ffi::c_char,
        argv: *const *const std::ffi::c_char,
        envp: *const *const std::ffi::c_char,
    ) -> i32;
    fn umask(m: u32) -> u32;
    fn chdir(p: *const std::ffi::c_char) -> i32;
    fn readlink(p: *const std::ffi::c_char, b: *mut u8, n: usize) -> isize;
    fn unshare(f: i32) -> i32;
    fn socket(d: i32, t: i32, p: i32) -> i32;
    fn bind(fd: i32, a: *const SockaddrUn, l: u32) -> i32;
    fn listen(fd: i32, n: i32) -> i32;
    fn connect(fd: i32, a: *const SockaddrUn, l: u32) -> i32;
    fn accept(fd: i32, a: *mut u8, l: *mut u32) -> i32;
    fn send(fd: i32, b: *const u8, n: usize, f: i32) -> isize;
    fn recvmsg(fd: i32, m: *mut Msghdr, f: i32) -> isize;
    fn epoll_create1(f: i32) -> i32;
    fn socketpair(d: i32, t: i32, p: i32, sv: *mut i32) -> i32;
    fn recv(fd: i32, b: *mut u8, n: usize, f: i32) -> isize;
    fn sendmsg(fd: i32, m: *const Msghdr, f: i32) -> isize;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn getsockopt(fd: i32, l: i32, o: i32, v: *mut i32, len: *mut u32) -> i32;
    fn epoll_ctl(ep: i32, op: i32, fd: i32, ev: *mut EpollEvent) -> i32;
    fn epoll_wait(ep: i32, ev: *mut EpollEvent, n: i32, t: i32) -> i32;
    fn mount(
        s: *const std::ffi::c_char,
        t: *const std::ffi::c_char,
        f: *const std::ffi::c_char,
        fl: u64,
        d: *const u8,
    ) -> i32;
    fn umount2(t: *const std::ffi::c_char, f: i32) -> i32;
    fn statfs(p: *const std::ffi::c_char, b: *mut u64) -> i32;
    fn rmdir(p: *const std::ffi::c_char) -> i32;
    fn alarm(s: u32) -> u32;
    fn openat(d: i32, p: *const std::ffi::c_char, f: i32, ...) -> i32;
    fn pread(fd: i32, b: *mut u8, n: usize, off: i64) -> isize;
    fn lseek(fd: i32, off: i64, wh: i32) -> i64;
    fn mknod(p: *const std::ffi::c_char, m: u32, d: u64) -> i32;
    fn syscall(n: i64, ...) -> i64;
    fn mkfifo(p: *const std::ffi::c_char, m: u32) -> i32;
    fn getpid() -> i32;
    fn getppid() -> i32;
    fn usleep(us: u32) -> i32;
    fn pipe2(fds: *mut i32, f: i32) -> i32;
    fn dup2(a: i32, b: i32) -> i32;
    fn shutdown(fd: i32, how: i32) -> i32;
    fn poll(fds: *mut [i32; 2], n: u64, t: i32) -> i32;
    fn fstatfs(fd: i32, b: *mut u64) -> i32;
    fn stat(p: *const std::ffi::c_char, b: *mut u64) -> i32;
    fn linkat(
        a: i32,
        p: *const std::ffi::c_char,
        b: i32,
        q: *const std::ffi::c_char,
        f: i32,
    ) -> i32;
    fn fchownat(d: i32, p: *const std::ffi::c_char, u: u32, g: u32, f: i32) -> i32;
    fn prlimit(pid: i32, r: i32, n: *const [u64; 2], o: *mut [u64; 2]) -> i32;
    fn getrlimit(r: i32, o: *mut [u64; 2]) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn _exit(code: i32) -> !;
    fn signal(sig: i32, h: usize) -> usize;
    fn __errno_location() -> *mut i32;
}

fn errno() -> i32 {
    // SAFETY: musl's errno location for this thread.
    unsafe { *__errno_location() }
}

fn name(e: i32) -> &'static str {
    match e {
        EPERM => "EPERM",
        EINTR => "EINTR",
        ENOENT => "ENOENT",
        EACCES => "EACCES",
        EEXIST => "EEXIST",
        ENODATA => "ENODATA",
        EOPNOTSUPP => "EOPNOTSUPP",
        EFAULT => "EFAULT",
        EXDEV => "EXDEV",
        ENOTEMPTY => "ENOTEMPTY",
        EROFS => "EROFS",
        EINVAL => "EINVAL",
        ESTALE => "ESTALE",
        ENXIO => "ENXIO",
        EAFNOSUPPORT => "EAFNOSUPPORT",
        8 => "ENOEXEC",
        38 => "ENOSYS",
        7 => "E2BIG",
        77 => "EBADFD",
        _ => "?",
    }
}

/// `r` as the scenario prints it: `ok`, or the errno's name.
fn res(r: i64) -> &'static str {
    if r >= 0 { "ok" } else { name(errno()) }
}

extern "C" fn on_alarm(_: i32) {}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn mode(p: &str) -> String {
    use std::os::unix::fs::MetadataExt;
    format!("{:o}", std::fs::symlink_metadata(p).unwrap().mode() & 0o7777)
}

fn unix_addr(path: &str) -> (SockaddrUn, u32) {
    let mut a = SockaddrUn { family: AF_UNIX as u16, path: [0; 108] };
    a.path[..path.len()].copy_from_slice(path.as_bytes());
    (a, (2 + path.len() + 1) as u32)
}

/// One message from `fd` into a buffer of `cap` bytes: what it held, and
/// whether it was cut short.
fn recv_one(fd: i32, cap: usize) -> (isize, String, bool) {
    let mut buf = vec![0u8; cap];
    let mut iov = Iovec { base: buf.as_mut_ptr(), len: cap };
    let mut m = Msghdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: std::ptr::null_mut(),
        controllen: 0,
        flags: 0,
    };
    // SAFETY: a valid message header and buffer.
    let n = unsafe { recvmsg(fd, &mut m, 0) };
    let text = String::from_utf8_lossy(&buf[..n.max(0) as usize]).into_owned();
    (n, text, m.flags & MSG_TRUNC != 0)
}

/// The sorted names in directory `p`.
fn names(p: &str) -> String {
    let mut v: Vec<String> = std::fs::read_dir(p)
        .map(|d| d.map(|e| e.unwrap().file_name().into_string().unwrap()).collect())
        .unwrap_or_default();
    v.sort();
    v.join(" ")
}

/// What an `std::fs` call came to.
fn io<T>(r: std::io::Result<T>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(e) => name(e.raw_os_error().unwrap_or(0)),
    }
}

fn text(p: &str) -> String {
    std::fs::read_to_string(p)
        .unwrap_or_else(|e| format!("<{}>", name(e.raw_os_error().unwrap_or(0))))
}

/// Wait until thread `tid` of this process sleeps in a blocking call, as
/// its `/proc/self/task/<tid>/stat` shows (state `S`), for up to 10 s;
/// then fail with what it showed.
fn thread_asleep(tid: i32) {
    let at = format!("/proc/self/task/{tid}/stat");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let stat = text(&at);
        // The state follows the name, in parentheses.
        if stat.rsplit_once(") ").and_then(|(_, rest)| rest.get(..1)) == Some("S") {
            return;
        }
        assert!(std::time::Instant::now() < deadline, "thread {tid} never waits: {stat:?}");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// The names `getdents64` gives for `fd`, `size` bytes at a time, until
/// there are `max` or more.
fn dents(fd: i32, size: usize, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; size];
    while out.len() < max {
        // SAFETY: a valid buffer of `size` bytes.
        let n = unsafe { syscall(61, fd, buf.as_mut_ptr(), size) };
        if n <= 0 {
            break;
        }
        let mut i = 0usize;
        while i < n as usize {
            let reclen = u16::from_ne_bytes([buf[i + 16], buf[i + 17]]) as usize;
            let name = &buf[i + 19..i + reclen];
            let end = name.iter().position(|&b| b == 0).unwrap();
            out.push(String::from_utf8_lossy(&name[..end]).into_owned());
            i += reclen;
        }
    }
    out
}

/// An overlay: layers merged, changes copied up, removals covered by
/// whiteouts, the lower layers untouched. Its lower layers are made in
/// `lower`, its upper and work directories in `upper` (host directories,
/// or a tmpfs's of fwe's store).
unsafe fn overlay_scenario(lower: &str, upper: &str) {
    // SAFETY: the calls take valid strings and buffers.
    unsafe {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        for d in ["l1/d", "l1/sub", "l2/d", "l2/deep"] {
            std::fs::create_dir_all(format!("{lower}/{d}")).unwrap();
        }
        for d in ["u", "w"] {
            std::fs::create_dir_all(format!("{upper}/{d}")).unwrap();
        }
        for d in ["m", "ro"] {
            std::fs::create_dir_all(format!("/tmp/{d}")).unwrap();
        }
        for (f, text) in [
            ("l1/a", "lower1"),
            ("l2/a", "lower2"),
            ("l1/d/x", "x"),
            ("l1/d/y", "y"),
            ("l2/d/z", "z"),
            ("l1/gone", "g"),
            ("l1/sub/f", "f"),
            ("l2/deep/e", "e"),
        ] {
            std::fs::write(format!("{lower}/{f}"), text).unwrap();
        }
        let opts = format!("lowerdir={lower}/l1:{lower}/l2,upperdir={upper}/u,workdir={upper}/w\0");
        let r = mount(
            c("overlay").as_ptr(),
            c("/tmp/m").as_ptr(),
            c("overlay").as_ptr(),
            0,
            opts.as_ptr(),
        );
        println!("mount: {}", res(r as i64));
        println!("a: {}", text("/tmp/m/a"));
        println!("d: {}", names("/tmp/m/d"));
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open("/tmp/m/a").unwrap();
        f.write_all(b"+").unwrap();
        drop(f);
        println!(
            "a written: {} lower: {} upper: {}",
            text("/tmp/m/a"),
            text(&format!("{lower}/l1/a")),
            text(&format!("{upper}/u/a"))
        );
        println!("unlink: {}", io(std::fs::remove_file("/tmp/m/gone")));
        let w = std::fs::symlink_metadata(format!("{upper}/u/gone")).unwrap();
        println!(
            "gone: {} lower: {} whiteout: {} {}",
            io(std::fs::metadata("/tmp/m/gone")),
            text(&format!("{lower}/l1/gone")),
            w.file_type().is_char_device(),
            w.rdev()
        );
        println!("rename a lower dir: {}", io(std::fs::rename("/tmp/m/d", "/tmp/m/e")));
        println!("rename a file: {}", io(std::fs::rename("/tmp/m/d/x", "/tmp/m/d/x2")));
        println!("d: {} lower: {}", names("/tmp/m/d"), names(&format!("{lower}/l1/d")));
        println!(
            "rmdir full: {}",
            name(if rmdir(c("/tmp/m/sub").as_ptr()) == 0 { 0 } else { errno() })
        );
        std::fs::remove_file("/tmp/m/sub/f").unwrap();
        println!("rmdir: {}", res(rmdir(c("/tmp/m/sub").as_ptr()) as i64));
        println!(
            "made again: {} holds: [{}]",
            io(std::fs::create_dir("/tmp/m/sub")),
            names("/tmp/m/sub")
        );
        let mut buf = [0u8; 8];
        let n = getxattr(
            c(&format!("{upper}/u/sub")).as_ptr(),
            c("trusted.overlay.opaque").as_ptr(),
            buf.as_mut_ptr(),
            8,
        );
        println!("opaque in upper: {}", String::from_utf8_lossy(&buf[..n.max(0) as usize]));
        let n = getxattr(
            c("/tmp/m/sub").as_ptr(),
            c("trusted.overlay.opaque").as_ptr(),
            buf.as_mut_ptr(),
            8,
        );
        println!("opaque through the overlay: {}", res(n as i64));
        // A file opened in a lower layer, then changed through it.
        let fd = open(c("/tmp/m/deep/e").as_ptr(), O_RDONLY);
        println!("fchmod: {}", res(fchmod(fd, 0o600) as i64));
        close(fd);
        let mode = |p: &str| {
            std::fs::metadata(p)
                .map(|m| format!("{:o}", m.permissions().mode() & 0o777))
                .unwrap_or_default()
        };
        println!(
            "e: {} lower: {} upper: {}",
            mode("/tmp/m/deep/e"),
            mode(&format!("{lower}/l2/deep/e")),
            mode(&format!("{upper}/u/deep/e"))
        );
        let mut sf = [0u64; 15];
        statfs(c("/tmp/m").as_ptr(), sf.as_mut_ptr());
        println!("f_type: {:#x}", sf[0]);
        let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        println!(
            "mountinfo: {}",
            info.lines().any(|l| l.contains(" /tmp/m ") && l.contains(" - overlay "))
        );
        let fs = std::fs::read_to_string("/proc/filesystems").unwrap();
        println!("filesystems: {}", fs.lines().any(|l| l == "nodev\toverlay"));
        // A socket bound where a whiteout is takes its place.
        let s = socket(1, 1, 0);
        let (addr, len) = unix_addr("/tmp/m/gone");
        let r = bind(s, &addr, len);
        let socket_there =
            std::fs::symlink_metadata("/tmp/m/gone").is_ok_and(|m| m.file_type().is_socket());
        println!("bind over a whiteout: {} a socket: {}", res(r as i64), socket_there);
        close(s);
        std::fs::remove_file("/tmp/m/gone").unwrap();
        println!("root: {}", names("/tmp/m"));
        println!("upper: {}", names(&format!("{upper}/u")));
        println!("umount: {}", res(umount2(c("/tmp/m").as_ptr(), 0) as i64));
        // Lower layers only: read-only.
        let opts = format!("lowerdir={upper}/u:{lower}/l1\0");
        let r = mount(
            c("overlay").as_ptr(),
            c("/tmp/ro").as_ptr(),
            c("overlay").as_ptr(),
            0,
            opts.as_ptr(),
        );
        println!("read-only mount: {} a: {}", res(r as i64), text("/tmp/ro/a"));
        println!("write: {}", io(std::fs::write("/tmp/ro/new", "x")));
        let bad = b"lowerdir=/tmp/l1,metacopy=on\0";
        let r = mount(
            c("overlay").as_ptr(),
            c("/tmp/m").as_ptr(),
            c("overlay").as_ptr(),
            0,
            bad.as_ptr(),
        );
        println!("metacopy: {}", res(r as i64));
    }
}

fn main() {
    // SAFETY: the scenarios' calls take valid strings and buffers.
    unsafe {
        match std::env::args().nth(1).as_deref() {
            // A user's own user namespace, its root the user: a program it
            // runs there is root's, with every capability, as on Linux.
            Some("userns-exec") => {
                if fork() == 0 {
                    setuid(1000);
                    unshare(0x1000_0000);
                    std::fs::write("/proc/self/setgroups", "deny").unwrap();
                    std::fs::write("/proc/self/uid_map", "0 1000 1").unwrap();
                    std::fs::write("/proc/self/gid_map", "0 0 1").unwrap();
                    let (p, r, l) = (c("/containers"), c("report"), c("root of its namespace"));
                    let argv = [p.as_ptr(), r.as_ptr(), l.as_ptr(), std::ptr::null()];
                    execv(p.as_ptr(), argv.as_ptr());
                    _exit(9);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
            }
            // Joining a user namespace a user made, as rootless podman joins
            // its pause process's: the user can, another user cannot.
            Some("userns-join") => {
                let (mut ready, mut go) = ([0i32; 2], [0i32; 2]);
                pipe2(ready.as_mut_ptr(), 0);
                pipe2(go.as_mut_ptr(), 0);
                let holder = fork();
                if holder == 0 {
                    setuid(1000);
                    unshare(0x1000_0000);
                    write(ready[1], b"r".as_ptr().cast(), 1);
                    let mut b = 0u8;
                    read(go[0], (&raw mut b).cast(), 1);
                    _exit(0);
                }
                let mut b = 0u8;
                read(ready[0], (&raw mut b).cast(), 1);
                for (uid, who) in [(1000, "its maker"), (2000, "another user")] {
                    std::io::Write::flush(&mut std::io::stdout()).unwrap();
                    if fork() == 0 {
                        setuid(uid);
                        let f = std::fs::File::open(format!("/proc/{holder}/ns/user")).unwrap();
                        use std::os::fd::AsRawFd;
                        let r = setns(f.as_raw_fd(), 0x1000_0000);
                        println!("{who} joins: {}", res(r as i64));
                        _exit(0);
                    }
                    waitpid(-1, std::ptr::null_mut(), 0);
                }
                write(go[1], b"g".as_ptr().cast(), 1);
                waitpid(holder, std::ptr::null_mut(), 0);
            }
            // A user's own user namespace holds every capability, over what
            // the namespace owns only: not root's private file, root's
            // process, the host name, a global sysctl, BPF; its own mount
            // namespace's mounts, but those it was given stay locked; a
            // UTS namespace of its own is its to name.
            Some("userns-scope") => {
                std::fs::write("/etc/secret", "s").unwrap();
                chmod(c("/etc/secret").as_ptr(), 0o600);
                let victim = fork();
                if victim == 0 {
                    loop {
                        usleep(100_000);
                    }
                }
                std::io::Write::flush(&mut std::io::stdout()).unwrap();
                if fork() == 0 {
                    setuid(1000);
                    let r = unshare(0x1000_0000 | 0x2_0000);
                    std::fs::write("/proc/self/setgroups", "deny").unwrap();
                    std::fs::write("/proc/self/uid_map", "0 1000 1").unwrap();
                    std::fs::write("/proc/self/gid_map", "0 0 1").unwrap();
                    println!("unshare: {} euid {}", res(r as i64), geteuid());
                    println!("root's file: {}", io(std::fs::read("/etc/secret")));
                    println!("root's process: {}", res(syscall(129, victim, 0)));
                    println!("host name: {}", res(syscall(161, b"x".as_ptr(), 1)));
                    // NS_GET_USERNS: the initial UTS namespace's owner is
                    // above the caller's, not its to see.
                    let uts = open(c("/proc/self/ns/uts").as_ptr(), O_RDONLY);
                    println!("owner of the host's UTS: {}", res(syscall(29, uts, 0xb701)));
                    close(uts);
                    let w = std::fs::write("/proc/sys/fs/protected_symlinks", "0");
                    println!("global sysctl: {}", io(w));
                    let attr = [2u32, 4, 4, 1, 0, 0, 0, 0];
                    println!("bpf: {}", res(syscall(280, 0, attr.as_ptr(), 32)));
                    let tmpfs = c("tmpfs");
                    let r = mount(
                        tmpfs.as_ptr(),
                        c("/tmp").as_ptr(),
                        tmpfs.as_ptr(),
                        0,
                        std::ptr::null(),
                    );
                    println!("mount: {}", res(r as i64));
                    let r = mount(
                        std::ptr::null(),
                        c("/proc").as_ptr(),
                        std::ptr::null(),
                        32,
                        std::ptr::null(),
                    );
                    println!("remount clearing nosuid: {}", res(r as i64));
                    println!(
                        "umount a given mount: {}",
                        res(umount2(c("/proc").as_ptr(), 0) as i64)
                    );
                    let r = unshare(0x0400_0000);
                    println!(
                        "own UTS: {} host name: {}",
                        res(r as i64),
                        res(syscall(161, b"x".as_ptr(), 1))
                    );
                    let uts = open(c("/proc/self/ns/uts").as_ptr(), O_RDONLY);
                    let owner = syscall(29, uts, 0xb701);
                    let link = std::fs::read_link(format!("/proc/self/fd/{owner}")).ok();
                    let own = std::fs::read_link("/proc/self/ns/user").ok();
                    println!("its owner is its user namespace: {}", link.is_some() && link == own);
                    _exit(0);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
                syscall(129, victim, 9);
                waitpid(victim, std::ptr::null_mut(), 0);
            }
            // What a glibc program (`/secure`, guests/c/secure.c) is told
            // as it starts, run by root and by a user: plainly, set-user-ID
            // root, and with file capabilities, the last two in secure mode.
            Some("secure-exec") => {
                for (to, m) in
                    [("/tmp/plain", 0o755), ("/tmp/suid", 0o4755), ("/tmp/capped", 0o755)]
                {
                    std::fs::copy("/secure", to).unwrap();
                    chmod(c(to).as_ptr(), m);
                }
                // Revision 2, effective, CAP_SETUID (7) permitted.
                let mut v = 0x0200_0001u32.to_le_bytes().to_vec();
                for w in [1u32 << 7, 0, 0, 0] {
                    v.extend_from_slice(&w.to_le_bytes());
                }
                let cap = c("security.capability");
                setxattr(c("/tmp/capped").as_ptr(), cap.as_ptr(), v.as_ptr(), v.len(), 0);
                for (prog, label, uid) in [
                    ("/tmp/plain", "root", 0),
                    ("/tmp/plain", "user", 1000),
                    ("/tmp/suid", "user, set-uid", 1000),
                    ("/tmp/capped", "user, capped", 1000),
                ] {
                    std::io::Write::flush(&mut std::io::stdout()).unwrap();
                    if fork() == 0 {
                        setuid(uid);
                        let (p, l, e) = (c(prog), c(label), c("LD_LIBRARY_PATH=/nowhere"));
                        let argv = [p.as_ptr(), l.as_ptr(), std::ptr::null()];
                        let envp = [e.as_ptr(), std::ptr::null()];
                        execve(p.as_ptr(), argv.as_ptr(), envp.as_ptr());
                        _exit(9);
                    }
                    waitpid(-1, std::ptr::null_mut(), 0);
                }
            }
            // Who a user without capabilities can trace (Linux's
            // `ptrace_may_access` with Yama's scope 1 and Landlock): its
            // child, shown as its tracer; not one that made itself
            // undumpable; not a sibling, unless that names it with
            // `PR_SET_PTRACER`; nothing while it is in a Landlock domain
            // its target is not.
            Some("ptrace-access") => {
                std::io::Write::flush(&mut std::io::stdout()).unwrap();
                if fork() == 0 {
                    setuid(1000);
                    prctl(4, 1, 0, 0, 0);
                    let sleeper = |setup: &dyn Fn()| {
                        let mut ready = [0i32; 2];
                        pipe2(ready.as_mut_ptr(), 0);
                        let pid = fork();
                        if pid == 0 {
                            setup();
                            write(ready[1], b"r".as_ptr().cast(), 1);
                            loop {
                                usleep(100_000);
                            }
                        }
                        let mut b = 0u8;
                        read(ready[0], (&raw mut b).cast(), 1);
                        pid
                    };
                    let attach = |pid: i32| {
                        let r = syscall(117, 16, pid, 0, 0);
                        let mut tracer = String::new();
                        if r == 0 {
                            waitpid(pid, std::ptr::null_mut(), 0x4000_0000);
                            tracer = text(&format!("/proc/{pid}/status"))
                                .lines()
                                .find(|l| l.starts_with("TracerPid:"))
                                .unwrap_or("")
                                .to_string();
                            syscall(117, 17, pid, 0, 0);
                        }
                        (res(r), tracer)
                    };
                    let kill = |pid: i32| {
                        syscall(129, pid, 9);
                        waitpid(pid, std::ptr::null_mut(), 0);
                    };
                    let child = sleeper(&|| {});
                    let (r, tracer) = attach(child);
                    let mine = format!("TracerPid:\t{}", getpid());
                    println!("its child: {r}, shown as its tracer {}", tracer == mine);
                    kill(child);
                    let undumpable = sleeper(&|| {
                        prctl(4, 0, 0, 0, 0);
                    });
                    println!("an undumpable child: {}", attach(undumpable).0);
                    kill(undumpable);
                    // Siblings: the second tries the first.
                    for named in [false, true] {
                        let mut go = [0i32; 2];
                        pipe2(go.as_mut_ptr(), 0);
                        std::io::Write::flush(&mut std::io::stdout()).unwrap();
                        let tracer = fork();
                        if tracer == 0 {
                            let mut pid = [0u8; 4];
                            read(go[0], pid.as_mut_ptr().cast(), 4);
                            let label = if named { "named by it" } else { "unnamed" };
                            println!("a sibling, {label}: {}", attach(i32::from_ne_bytes(pid)).0);
                            _exit(0);
                        }
                        let target = sleeper(&|| {
                            if named {
                                prctl(0x5961_6d61, tracer as u64, 0, 0, 0);
                            }
                        });
                        write(go[1], target.to_ne_bytes().as_ptr().cast(), 4);
                        waitpid(tracer, std::ptr::null_mut(), 0);
                        kill(target);
                    }
                    let w = std::fs::write("/proc/sys/kernel/yama/ptrace_scope", "0");
                    println!("ptrace_scope by a user: {}", io(w));
                    // Restricted by Landlock, its unrestricted child is
                    // out of reach.
                    let child = sleeper(&|| {});
                    prctl(38, 1, 0, 0, 0);
                    let attr = [1u64 << 2];
                    let rs = syscall(444, attr.as_ptr(), 8, 0);
                    syscall(446, rs, 0);
                    println!("from a Landlock domain: {}", attach(child).0);
                    kill(child);
                    _exit(0);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
                println!("ptrace_scope: {}", text("/proc/sys/kernel/yama/ptrace_scope").trim());
            }
            // What a Landlock domain withholds beyond the calls it checks:
            // truncation of a file opened without the right, through any
            // descriptor of it, in any process; `ioctl` on a device opened
            // without `IOCTL_DEV`; mounts; a signal to a process group or
            // every process, for each target outside the domain; and a
            // datagram to an abstract socket bound outside it.
            Some("landlock-gaps") => {
                // A ruleset handling `handled` file rights and `scoped`,
                // granting `rules` (path, rights), applied to this process.
                let restrict = |handled: u64, scoped: u64, rules: &[(&str, u64)]| {
                    prctl(38, 1, 0, 0, 0);
                    let attr = [handled, 0, scoped];
                    let rs = syscall(444, attr.as_ptr(), 24, 0);
                    for &(path, rights) in rules {
                        let fd = open(c(path).as_ptr(), O_PATH);
                        let mut rule = [0u8; 12];
                        rule[..8].copy_from_slice(&rights.to_ne_bytes());
                        rule[8..].copy_from_slice(&fd.to_ne_bytes());
                        syscall(445, rs, 1, rule.as_ptr(), 0);
                        close(fd);
                    }
                    syscall(446, rs, 0)
                };
                const WRITE: u64 = 2;
                const READ: u64 = 4;
                const TRUNCATE: u64 = 1 << 14;
                const IOCTL_DEV: u64 = 1 << 15;
                std::fs::write("/tmp/t", "content").unwrap();
                // A file of a tmpfs, fwe's store's.
                std::fs::write("/dev/shm/t", "content").unwrap();
                let mut sv = [0i32; 2];
                socketpair(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr());
                std::io::Write::flush(&mut std::io::stdout()).unwrap();
                if fork() == 0 {
                    let handled = READ | WRITE | TRUNCATE | IOCTL_DEV;
                    let r = restrict(
                        handled,
                        0,
                        &[
                            ("/tmp", READ | WRITE),
                            ("/dev/shm", READ | WRITE),
                            ("/dev/null", READ | WRITE),
                        ],
                    );
                    println!("restricted: {}", res(r));
                    let fd = open(c("/tmp/t").as_ptr(), O_WRONLY);
                    let dup = syscall(23, fd);
                    let dupfd = fcntl(fd, 0, 100);
                    println!(
                        "ftruncate: {} dup {} F_DUPFD {}",
                        res(syscall(46, fd, 0)),
                        res(syscall(46, dup, 0)),
                        res(syscall(46, dupfd as i64, 0))
                    );
                    let shm = open(c("/dev/shm/t").as_ptr(), O_WRONLY);
                    println!("ftruncate on a tmpfs: {}", res(syscall(46, shm, 0)));
                    // Passed to a process outside the domain.
                    let mut control = [0u8; 24];
                    control[..8].copy_from_slice(&20u64.to_ne_bytes());
                    control[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
                    control[12..16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
                    control[16..20].copy_from_slice(&fd.to_ne_bytes());
                    let mut byte = *b"f";
                    let mut iov = Iovec { base: byte.as_mut_ptr(), len: 1 };
                    let m = Msghdr {
                        name: std::ptr::null_mut(),
                        namelen: 0,
                        iov: &mut iov,
                        iovlen: 1,
                        control: control.as_mut_ptr(),
                        controllen: 24,
                        flags: 0,
                    };
                    sendmsg(sv[0], &m, 0);
                    let null = open(c("/dev/null").as_ptr(), O_RDWR);
                    let mut n = 0i32;
                    let fionread = res(syscall(29, null, 0x541b, &mut n as *mut i32));
                    let fioclex = res(syscall(29, null, 0x5451, 0));
                    println!("a device's ioctl: {fionread}, FIOCLEX {fioclex}");
                    let tmpfs = c("tmpfs");
                    let r = mount(
                        tmpfs.as_ptr(),
                        c("/tmp").as_ptr(),
                        tmpfs.as_ptr(),
                        0,
                        std::ptr::null(),
                    );
                    println!("mount: {}", res(r as i64));
                    _exit(0);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
                let mut cbuf = [0u8; 64];
                let mut b = 0u8;
                let mut iov = Iovec { base: &mut b, len: 1 };
                let mut m = Msghdr {
                    name: std::ptr::null_mut(),
                    namelen: 0,
                    iov: &mut iov,
                    iovlen: 1,
                    control: cbuf.as_mut_ptr(),
                    controllen: 64,
                    flags: 0,
                };
                recvmsg(sv[1], &mut m, 0);
                let got = i32::from_ne_bytes(cbuf[16..20].try_into().unwrap());
                println!("ftruncate where it was passed: {}", res(syscall(46, got, 0)));
                let own = open(c("/tmp/t").as_ptr(), O_WRONLY);
                println!("ftruncate of its own: {}", res(syscall(46, own, 0)));
                // Signals: a group with a member outside the domain.
                std::io::Write::flush(&mut std::io::stdout()).unwrap();
                if fork() == 0 {
                    syscall(154, 0, 0);
                    signal(10, on_alarm as extern "C" fn(i32) as usize);
                    let (mut ready, mut sent) = ([0i32; 2], [0i32; 2]);
                    pipe2(ready.as_mut_ptr(), 0);
                    pipe2(sent.as_mut_ptr(), 0);
                    let outside = fork();
                    if outside == 0 {
                        // Ended by the signal's default action if it comes,
                        // before the word that the signals were sent.
                        signal(10, 0);
                        write(ready[1], b"r".as_ptr().cast(), 1);
                        read(sent[0], (&raw mut b).cast(), 1);
                        _exit(0);
                    }
                    read(ready[0], (&raw mut b).cast(), 1);
                    restrict(0, 2, &[]);
                    let group = syscall(129, 0, 10);
                    let every = syscall(129, -1, 10);
                    write(sent[1], b"s".as_ptr().cast(), 1);
                    let mut status = 0;
                    waitpid(outside, &mut status, 0);
                    println!(
                        "kill(0): {}, kill(-1): {}, the one outside {}",
                        res(group),
                        res(every),
                        if status == 0 { "untouched" } else { "signalled" }
                    );
                    _exit(0);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
                // A datagram to an abstract socket bound outside.
                let s = socket(AF_UNIX, 2, 0);
                let mut addr = SockaddrUn { family: AF_UNIX as u16, path: [0; 108] };
                addr.path[1..12].copy_from_slice(b"fwe-ll-dgrm");
                bind(s, &addr, 2 + 12);
                std::io::Write::flush(&mut std::io::stdout()).unwrap();
                if fork() == 0 {
                    restrict(0, 1, &[]);
                    let d = socket(AF_UNIX, 2, 0);
                    let r = syscall(206, d, b"x".as_ptr(), 1, 0, &addr as *const SockaddrUn, 14);
                    let mut byte = *b"y";
                    let mut iov = Iovec { base: byte.as_mut_ptr(), len: 1 };
                    let m = Msghdr {
                        name: &addr as *const SockaddrUn as *mut u8,
                        namelen: 14,
                        iov: &mut iov,
                        iovlen: 1,
                        control: std::ptr::null_mut(),
                        controllen: 0,
                        flags: 0,
                    };
                    let r2 = sendmsg(d, &m, 0);
                    println!("abstract datagram: sendto {}, sendmsg {}", res(r), res(r2 as i64));
                    _exit(0);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
            }
            // File capabilities: checked as they are written, gone with a
            // change of owner and with a write (whoever makes them), and
            // kept for the root of the user namespace that wrote them.
            Some("filecaps") => {
                let cap = c("security.capability");
                let v = |magic: u32, words: &[u32]| {
                    let mut out = magic.to_le_bytes().to_vec();
                    for w in words {
                        out.extend_from_slice(&w.to_le_bytes());
                    }
                    out
                };
                let v2 = v(0x0200_0001, &[1 << 7, 0, 0, 0]);
                let set = |p: &str, val: &[u8]| {
                    res(setxattr(c(p).as_ptr(), cap.as_ptr(), val.as_ptr(), val.len(), 0) as i64)
                };
                let has = |p: &str| {
                    let mut buf = [0u8; 32];
                    let n = getxattr(c(p).as_ptr(), cap.as_ptr(), buf.as_mut_ptr(), buf.len());
                    if n < 0 {
                        name(errno()).to_string()
                    } else {
                        format!("rev {} size {n}", buf[3])
                    }
                };
                std::fs::write("/tmp/f", "x").unwrap();
                println!("revision 1: {}", set("/tmp/f", &v(0x0100_0001, &[1 << 7, 0])));
                println!("bad size: {}", set("/tmp/f", &v2[..16]));
                println!("set: {} read: {}", set("/tmp/f", &v2), has("/tmp/f"));
                fchownat(-100, c("/tmp/f").as_ptr(), 1000, 0, 0);
                println!("after chown: {}", has("/tmp/f"));
                set("/tmp/f", &v2);
                let fd = open(c("/tmp/f").as_ptr(), O_WRONLY);
                write(fd, b"y".as_ptr().cast(), 1);
                close(fd);
                println!("after a write: {}", has("/tmp/f"));
                chmod(c("/tmp").as_ptr(), 0o1777);
                std::io::Write::flush(&mut std::io::stdout()).unwrap();
                if fork() == 0 {
                    setuid(1000);
                    unshare(0x1000_0000);
                    std::fs::write("/proc/self/setgroups", "deny").unwrap();
                    std::fs::write("/proc/self/uid_map", "0 1000 1").unwrap();
                    std::fs::write("/proc/self/gid_map", "0 0 1").unwrap();
                    std::fs::write("/tmp/u", "x").unwrap();
                    println!(
                        "in a user namespace: set {} read {}",
                        set("/tmp/u", &v2),
                        has("/tmp/u")
                    );
                    _exit(0);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
                println!("outside it: {}", has("/tmp/u"));
            }
            // seccomp beyond allowing and refusing: the number of filters
            // shown, a logged action in the kernel log, a traced action
            // stopping a tracer that asked for it (and `ENOSYS` without
            // one); another process's capabilities; who can make ping and
            // raw sockets; the security sysctls.
            Some("seccomp-more") => {
                let prog = |insns: &[(u16, u8, u8, u32)]| {
                    let raw: Vec<u8> = insns
                        .iter()
                        .flat_map(|&(c, t, f, k)| {
                            let mut b = c.to_le_bytes().to_vec();
                            b.extend([t, f]);
                            b.extend(k.to_le_bytes());
                            b
                        })
                        .collect();
                    raw
                };
                let install = |raw: &[u8]| {
                    let fprog = [(raw.len() / 8) as u64, raw.as_ptr() as u64];
                    syscall(277, 1, 0, fprog.as_ptr())
                };
                let log_ppid = prog(&[
                    (0x20, 0, 0, 0),
                    (0x15, 0, 1, 173),
                    (6, 0, 0, 0x7ffc_0000),
                    (6, 0, 0, 0x7fff_0000),
                ]);
                let trace_pid = prog(&[
                    (0x20, 0, 0, 0),
                    (0x15, 0, 1, 172),
                    (6, 0, 0, 0x7ff0_0000 | 42),
                    (6, 0, 0, 0x7fff_0000),
                ]);
                std::io::Write::flush(&mut std::io::stdout()).unwrap();
                if fork() == 0 {
                    prctl(38, 1, 0, 0, 0);
                    install(&log_ppid);
                    install(&trace_pid);
                    let status = text("/proc/self/status");
                    let line =
                        status.lines().find(|l| l.starts_with("Seccomp_filters:")).unwrap_or("");
                    println!("{line}");
                    syscall(173);
                    let mut buf = vec![0u8; 1 << 17];
                    let n = syscall(116, 3, buf.as_mut_ptr(), buf.len());
                    let log = String::from_utf8_lossy(&buf[..n.max(0) as usize]).into_owned();
                    let logged =
                        log.lines().any(|l| l.contains("type=1326") && l.contains("syscall=173"));
                    println!("logged in the kernel log: {logged}");
                    println!("traced, no tracer: {}", res(syscall(172)));
                    _exit(0);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
                // A tracer that asked for seccomp's stops.
                std::io::Write::flush(&mut std::io::stdout()).unwrap();
                let child = fork();
                if child == 0 {
                    syscall(117, 0, 0, 0, 0);
                    syscall(129, getpid(), 19);
                    prctl(38, 1, 0, 0, 0);
                    install(&trace_pid);
                    let r = syscall(172);
                    println!("traced call returns: {}", r == getpid() as i64);
                    _exit(0);
                }
                let mut st = 0;
                waitpid(child, &mut st, 0);
                syscall(117, 0x4200, child, 0, 0x80);
                syscall(117, 7, child, 0, 0);
                waitpid(child, &mut st, 0);
                let mut msg = 0u64;
                syscall(117, 0x4201, child, 0, &mut msg as *mut u64);
                println!(
                    "seccomp stop: event {} signal {} data {msg}",
                    (st >> 16) & 0xff,
                    (st >> 8) & 0xff
                );
                // On to its end, past any other stop.
                loop {
                    syscall(117, 7, child, 0, 0);
                    waitpid(child, &mut st, 0);
                    if st & 0x7f != 0x7f {
                        break;
                    }
                }
                // Another process's capabilities.
                let mut ready = [0i32; 2];
                pipe2(ready.as_mut_ptr(), 0);
                let other = fork();
                if other == 0 {
                    let hdr = [0x2008_0522u32, 0];
                    let data = [0u32; 6];
                    syscall(91, hdr.as_ptr(), data.as_ptr());
                    write(ready[1], b"r".as_ptr().cast(), 1);
                    loop {
                        usleep(100_000);
                    }
                }
                let mut b = 0u8;
                read(ready[0], (&raw mut b).cast(), 1);
                let hdr = [0x2008_0522u32, other as u32];
                let mut data = [0u32; 6];
                let r = syscall(90, hdr.as_ptr(), data.as_mut_ptr());
                println!("capget of another: {} effective {:#x}", res(r), data[0]);
                syscall(129, other, 9);
                waitpid(other, std::ptr::null_mut(), 0);
                // Ping and raw sockets, in a network namespace of its own.
                std::io::Write::flush(&mut std::io::stdout()).unwrap();
                if fork() == 0 {
                    unshare(CLONE_NEWNET);
                    let ping = |label: &str| {
                        let s = socket(2, 2, 1);
                        println!("{label}: {}", res(s as i64));
                        if s >= 0 {
                            close(s);
                        }
                    };
                    ping("ping socket, default range");
                    std::fs::write("/proc/sys/net/ipv4/ping_group_range", "0 2147483647").unwrap();
                    ping("ping socket, every group");
                    setuid(1000);
                    println!("raw socket without CAP_NET_RAW: {}", res(socket(2, 3, 1) as i64));
                    _exit(0);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
                for s in [
                    "kernel/unprivileged_bpf_disabled",
                    "kernel/yama/ptrace_scope",
                    "fs/suid_dumpable",
                ] {
                    println!("{s}: {}", text(&format!("/proc/sys/{s}")).trim());
                }
            }
            // A socket filter that reads the packet (`bpf_skb_load_bytes`)
            // and drops what starts with `x`, on every way of sending.
            Some("socket-filter") => {
                let ins = |code: u8, dst: u8, src: u8, off: i16, imm: i32| -> u64 {
                    u64::from(code)
                        | u64::from(dst | src << 4) << 8
                        | u64::from(off as u16) << 16
                        | u64::from(imm as u32) << 32
                };
                let insns = [
                    ins(0xbf, 6, 1, 0, 0),    // r6 = r1
                    ins(0xb7, 2, 0, 0, 0),    // r2 = 0
                    ins(0xbf, 3, 10, 0, 0),   // r3 = r10
                    ins(0x07, 3, 0, 0, -8),   // r3 -= 8
                    ins(0xb7, 4, 0, 0, 1),    // r4 = 1
                    ins(0xbf, 1, 6, 0, 0),    // r1 = r6
                    ins(0x85, 0, 0, 0, 26),   // skb_load_bytes
                    ins(0x55, 0, 0, 4, 0),    // if r0 != 0 drop
                    ins(0x71, 1, 10, -8, 0),  // r1 = first byte
                    ins(0x15, 1, 0, 2, 0x78), // if 'x' drop
                    ins(0xb7, 0, 0, 0, 0xffff),
                    ins(0x95, 0, 0, 0, 0),
                    ins(0xb7, 0, 0, 0, 0),
                    ins(0x95, 0, 0, 0, 0),
                ];
                let lic = c("GPL");
                let mut attr = [0u8; 128];
                attr[0..4].copy_from_slice(&1u32.to_ne_bytes()); // SOCKET_FILTER
                attr[4..8].copy_from_slice(&(insns.len() as u32).to_ne_bytes());
                attr[8..16].copy_from_slice(&(insns.as_ptr() as u64).to_ne_bytes());
                attr[16..24].copy_from_slice(&(lic.as_ptr() as u64).to_ne_bytes());
                let prog = syscall(280, 5, attr.as_ptr(), 128) as i32;
                let mut sv = [0i32; 2];
                socketpair(AF_UNIX, 2, 0, sv.as_mut_ptr());
                let r = syscall(208, sv[1], 1, 50, &prog as *const i32, 4);
                println!("loaded: {} attached: {}", prog >= 0, res(r));
                let send_iov = |data: &[u8], how: &str| {
                    let mut iov = Iovec { base: data.as_ptr() as *mut u8, len: data.len() };
                    let n = match how {
                        "write" => write(sv[0], data.as_ptr().cast(), data.len()),
                        "sendto" => {
                            syscall(206, sv[0], data.as_ptr(), data.len(), 0, 0, 0) as isize
                        }
                        "writev" => syscall(66, sv[0], &mut iov as *mut Iovec, 1) as isize,
                        _ => {
                            let m = Msghdr {
                                name: std::ptr::null_mut(),
                                namelen: 0,
                                iov: &mut iov,
                                iovlen: 1,
                                control: std::ptr::null_mut(),
                                controllen: 0,
                                flags: 0,
                            };
                            sendmsg(sv[0], &m, 0)
                        }
                    };
                    println!("{how} of {}: {n}", String::from_utf8_lossy(data));
                };
                for how in ["write", "sendto", "writev", "sendmsg"] {
                    send_iov(format!("x-{how}").as_bytes(), how);
                    send_iov(format!("k-{how}").as_bytes(), how);
                }
                let mut got = Vec::new();
                loop {
                    let mut buf = [0u8; 64];
                    let n = recv(sv[1], buf.as_mut_ptr(), 64, MSG_DONTWAIT);
                    if n <= 0 {
                        break;
                    }
                    got.push(String::from_utf8_lossy(&buf[..n as usize]).into_owned());
                }
                println!("received: {}", got.join(" "));
            }
            // A classic socket filter (`SO_ATTACH_FILTER`): one that drops
            // messages starting with `x`, one that drops everything (as
            // Docker reserves a port), taken off (`SO_DETACH_FILTER`), and
            // a malformed one refused.
            Some("classic-filter") => {
                // `struct sock_filter`: code, jt, jf, k.
                let ins = |code: u16, jt: u8, jf: u8, k: u32| -> u64 {
                    u64::from(code) | u64::from(jt) << 16 | u64::from(jf) << 24 | u64::from(k) << 32
                };
                let attach = |fd: i32, prog: &[u64]| {
                    // `struct sock_fprog`: the count, then where they are.
                    let mut fprog = [0u8; 16];
                    fprog[0..2].copy_from_slice(&(prog.len() as u16).to_ne_bytes());
                    fprog[8..16].copy_from_slice(&(prog.as_ptr() as u64).to_ne_bytes());
                    res(syscall(208, fd, 1, 26, fprog.as_ptr(), 16))
                };
                let mut sv = [0i32; 2];
                socketpair(AF_UNIX, 2, 0, sv.as_mut_ptr());
                let send_all = |tag: &str| {
                    for m in [format!("x-{tag}"), format!("k-{tag}")] {
                        write(sv[0], m.as_ptr().cast(), m.len());
                    }
                };
                let received = || {
                    let mut got = Vec::new();
                    loop {
                        let mut buf = [0u8; 64];
                        let n = recv(sv[1], buf.as_mut_ptr(), 64, MSG_DONTWAIT);
                        if n <= 0 {
                            break;
                        }
                        got.push(String::from_utf8_lossy(&buf[..n as usize]).into_owned());
                    }
                    got.join(" ")
                };
                let no_x = [
                    ins(0x30, 0, 0, 0),    // ldb [0]
                    ins(0x15, 0, 1, 0x78), // jeq 'x'
                    ins(0x06, 0, 0, 0),    // ret 0
                    ins(0x06, 0, 0, 0xffff),
                ];
                println!("no x: {}", attach(sv[1], &no_x));
                send_all("first");
                println!("received: {}", received());
                println!("drop all: {}", attach(sv[1], &[ins(0x06, 0, 0, 0)]));
                send_all("second");
                println!("received: {}", received());
                println!("detached: {}", res(syscall(208, sv[1], 1, 27, &0i32 as *const i32, 4)));
                send_all("third");
                println!("received: {}", received());
                // Ends in no return.
                println!("malformed: {}", attach(sv[1], &[ins(0x00, 0, 0, 1)]));
            }
            // An array map a socket filter counts messages in, through the
            // pointer its lookup returns: read back through the map's
            // descriptor, a duplicate of it and a fork child's, which the
            // parent then sees change.
            Some("bpf-map") => {
                let ins = |code: u8, dst: u8, src: u8, off: i16, imm: i32| -> u64 {
                    u64::from(code)
                        | u64::from(dst | src << 4) << 8
                        | u64::from(off as u16) << 16
                        | u64::from(imm as u32) << 32
                };
                let bpf = |cmd: i64, attr: &[u8]| syscall(280, cmd, attr.as_ptr(), attr.len());
                let mut attr = [0u8; 128];
                for (i, v) in [2u32, 4, 8, 1].iter().enumerate() {
                    attr[i * 4..i * 4 + 4].copy_from_slice(&v.to_ne_bytes());
                }
                let map = bpf(0, &attr) as i32;
                let elem = |fd: i32, cmd: i64, value: &mut u64| {
                    let key = 0u32;
                    let mut a = [0u8; 128];
                    a[0..4].copy_from_slice(&fd.to_ne_bytes());
                    a[8..16].copy_from_slice(&(&key as *const u32 as u64).to_ne_bytes());
                    a[16..24].copy_from_slice(&(value as *mut u64 as u64).to_ne_bytes());
                    res(bpf(cmd, &a))
                };
                let link = std::fs::read_link(format!("/proc/self/fd/{map}")).unwrap();
                let file = std::mem::ManuallyDrop::new(
                    <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(map),
                );
                let mode = std::os::unix::fs::PermissionsExt::mode(
                    &file.metadata().unwrap().permissions(),
                );
                println!("map: {} {} mode {mode:o}", map >= 0, link.display());
                let insns = [
                    ins(0x18, 1, 1, 0, map), // r1 = map
                    ins(0, 0, 0, 0, 0),
                    ins(0xb7, 2, 0, 0, 0),      // r2 = 0
                    ins(0x63, 10, 2, -4, 0),    // *(u32 *)(fp - 4) = r2
                    ins(0xbf, 2, 10, 0, 0),     // r2 = fp
                    ins(0x07, 2, 0, 0, -4),     // r2 -= 4
                    ins(0x85, 0, 0, 0, 1),      // r0 = lookup(r1, r2)
                    ins(0x15, 0, 0, 3, 0),      // if r0 == 0 goto out
                    ins(0x79, 1, 0, 0, 0),      // r1 = *(u64 *)r0
                    ins(0x07, 1, 0, 0, 1),      // r1 += 1
                    ins(0x7b, 0, 1, 0, 0),      // *(u64 *)r0 = r1
                    ins(0xb7, 0, 0, 0, 0xffff), // out: keep it all
                    ins(0x95, 0, 0, 0, 0),
                ];
                let lic = c("GPL");
                let mut attr = [0u8; 128];
                attr[0..4].copy_from_slice(&1u32.to_ne_bytes()); // SOCKET_FILTER
                attr[4..8].copy_from_slice(&(insns.len() as u32).to_ne_bytes());
                attr[8..16].copy_from_slice(&(insns.as_ptr() as u64).to_ne_bytes());
                attr[16..24].copy_from_slice(&(lic.as_ptr() as u64).to_ne_bytes());
                let prog = bpf(5, &attr) as i32;
                let link = std::fs::read_link(format!("/proc/self/fd/{prog}")).unwrap();
                println!("program: {} {}", prog >= 0, link.display());
                let mut sv = [0i32; 2];
                socketpair(AF_UNIX, 2, 0, sv.as_mut_ptr());
                println!("attached: {}", res(syscall(208, sv[1], 1, 50, &prog as *const i32, 4)));
                for _ in 0..3 {
                    write(sv[0], b"m".as_ptr().cast(), 1);
                }
                let mut v = 0u64;
                println!("counted: {} {v}", elem(map, 1, &mut v));
                let dup = syscall(23, map) as i32;
                let mut v = 0u64;
                println!("through a duplicate: {} {v}", elem(dup, 1, &mut v));
                if fork() == 0 {
                    let mut v = 0u64;
                    elem(map, 1, &mut v);
                    println!("child sees {v}");
                    let mut ten = 10u64;
                    elem(map, 2, &mut ten);
                    _exit(0);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
                let mut v = 0u64;
                println!("after the child: {} {v}", elem(map, 1, &mut v));
            }
            // What `BPF_OBJ_GET_INFO_BY_FD` tells of a map and of a device
            // program, as runsc reads it to find its filter again; the
            // program, attached, found by its identity with all of it, and
            // replaced as Linux has `BPF_F_REPLACE` do it.
            Some("bpf-info") => {
                let bpf = |cmd: i64, attr: &[u8]| syscall(280, cmd, attr.as_ptr(), attr.len());
                let info = |fd: i32, out: &mut [u8], len: u32| -> (&'static str, u32) {
                    let mut a = [0u8; 16];
                    a[0..4].copy_from_slice(&fd.to_ne_bytes());
                    a[4..8].copy_from_slice(&len.to_ne_bytes());
                    a[8..16].copy_from_slice(&(out.as_mut_ptr() as u64).to_ne_bytes());
                    let r = res(bpf(15, &a));
                    (r, u32::from_ne_bytes(a[4..8].try_into().unwrap()))
                };
                let w = |b: &[u8], at: usize| u32::from_ne_bytes(b[at..at + 4].try_into().unwrap());
                let name = |b: &[u8]| {
                    String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap()).into_owned()
                };
                // A hash map named `counts`, with BPF_F_NO_PREALLOC.
                let mut attr = [0u8; 72];
                for (i, v) in [1u32, 8, 8, 4, 1].iter().enumerate() {
                    attr[i * 4..i * 4 + 4].copy_from_slice(&v.to_ne_bytes());
                }
                attr[28..34].copy_from_slice(b"counts");
                let map = bpf(0, &attr) as i32;
                let mut mi = [0u8; 88];
                let (r, len) = info(map, &mut mi, 88);
                println!(
                    "map info: {r} len {len} type {} sizes {} {} entries {} flags {} name {} id set {}",
                    w(&mi, 0),
                    w(&mi, 8),
                    w(&mi, 12),
                    w(&mi, 16),
                    w(&mi, 20),
                    name(&mi[24..40]),
                    w(&mi, 4) != 0
                );
                attr[28..34].copy_from_slice(b"no-way");
                println!("a map named with a dash: {}", res(bpf(0, &attr)));
                // A device program allowing everything, named `dev_filter`,
                // under a license that is not the GPL's.
                let insns: [u64; 2] = [0x0000_0001_0000_00b7, 0x0000_0000_0000_0095];
                let lic = c("Apache");
                let load = |nm: &[u8]| {
                    let mut a = [0u8; 128];
                    a[0..4].copy_from_slice(&15u32.to_ne_bytes()); // CGROUP_DEVICE
                    a[4..8].copy_from_slice(&2u32.to_ne_bytes());
                    a[8..16].copy_from_slice(&(insns.as_ptr() as u64).to_ne_bytes());
                    a[16..24].copy_from_slice(&(lic.as_ptr() as u64).to_ne_bytes());
                    a[48..48 + nm.len()].copy_from_slice(nm);
                    bpf(5, &a) as i32
                };
                let prog = load(b"dev_filter");
                let mut pi = vec![0u8; 232];
                let mut xlated = [0u8; 16];
                pi[20..24].copy_from_slice(&16u32.to_ne_bytes());
                pi[32..40].copy_from_slice(&(xlated.as_mut_ptr() as u64).to_ne_bytes());
                let (r, len) = info(prog, &mut pi, 232);
                let id = w(&pi, 4);
                let finfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{prog}"))
                    .unwrap_or_default();
                let tag: String = pi[8..16].iter().map(|b| format!("{b:02x}")).collect();
                println!(
                    "program info: {r} len {len} type {} name {} gpl {} uid {} xlated {} same {} tag as fdinfo {} loaded {}",
                    w(&pi, 0),
                    name(&pi[64..80]),
                    w(&pi, 84) & 1,
                    w(&pi, 48),
                    w(&pi, 20),
                    xlated[..]
                        == insns.iter().flat_map(|i| i.to_ne_bytes()).collect::<Vec<u8>>()[..],
                    finfo.contains(&format!("prog_tag:\t{tag}")),
                    u64::from_ne_bytes(pi[40..48].try_into().unwrap()) != 0
                );
                let mut short = [0u8; 8];
                println!("a shorter structure: {:?}", info(prog, &mut short, 8));
                let mut long = vec![0u8; 240];
                long[236] = 1;
                println!("a longer one with more set: {}", info(prog, &mut long, 240).0);
                println!("of another file: {}", info(0, &mut pi, 232).0);
                println!("of no descriptor: {}", info(900, &mut pi, 232).0);
                // Attached to a cgroup of its own, found again by identity.
                let dir = format!("/sys/fs/cgroup/bpf-info-{}", getpid());
                mkdir(c(&dir).as_ptr(), 0o755);
                let cg = open(c(&dir).as_ptr(), O_RDONLY | O_DIRECTORY);
                let attach = |p: i32, flags: u32, old: i32| {
                    let mut at = [0u8; 32];
                    at[0..4].copy_from_slice(&cg.to_ne_bytes());
                    at[4..8].copy_from_slice(&p.to_ne_bytes());
                    at[8..12].copy_from_slice(&6u32.to_ne_bytes()); // BPF_CGROUP_DEVICE
                    at[12..16].copy_from_slice(&flags.to_ne_bytes());
                    at[16..20].copy_from_slice(&old.to_ne_bytes());
                    res(bpf(8, &at))
                };
                println!("attached: {}", attach(prog, 2, 0));
                println!("again: {}", attach(prog, 2, 0));
                let mut by_id = [0u8; 4];
                by_id.copy_from_slice(&id.to_ne_bytes());
                let found = bpf(13, &by_id) as i32;
                let mut fi = vec![0u8; 232];
                info(found, &mut fi, 232);
                println!(
                    "found by identity: {} same id {} name {} load time {}",
                    found >= 0,
                    w(&fi, 4) == id,
                    name(&fi[64..80]),
                    fi[40..48] == pi[40..48]
                );
                let next = load(b"dev_filter2");
                println!("replace without multi: {}", attach(next, 4, found));
                println!("replace one not attached: {}", attach(next, 6, map));
                let other = load(b"other");
                println!("replace one not attached: {}", attach(next, 6, other));
                println!("replaced: {}", attach(next, 6, found));
                let mut q = [0u8; 40];
                q[0..4].copy_from_slice(&cg.to_ne_bytes());
                q[4..8].copy_from_slice(&6u32.to_ne_bytes());
                let mut ids = [0u32; 4];
                q[16..24].copy_from_slice(&(ids.as_mut_ptr() as u64).to_ne_bytes());
                q[24..28].copy_from_slice(&4u32.to_ne_bytes());
                let mut ni = vec![0u8; 232];
                info(next, &mut ni, 232);
                println!(
                    "query: {} count {} the new one {}",
                    res(bpf(16, &q)),
                    w(&q, 24),
                    ids[0] == w(&ni, 4)
                );
                let mut d = [0u8; 32];
                d[0..4].copy_from_slice(&cg.to_ne_bytes());
                d[4..8].copy_from_slice(&next.to_ne_bytes());
                d[8..12].copy_from_slice(&6u32.to_ne_bytes());
                println!("detached: {}", res(bpf(9, &d)));
                close(cg);
                println!("cgroup removed: {}", res(i64::from(rmdir(c(&dir).as_ptr()))));
            }
            // A program only the VM runs, on a host without one: the exec
            // fails and the caller goes on, as podman's pause process does
            // when its catatonit cannot run.
            Some("exec-low") => {
                let p = c("/lowprog");
                let argv = [p.as_ptr(), std::ptr::null()];
                let r = execv(p.as_ptr(), argv.as_ptr());
                println!("exec: {}, and on", res(r as i64));
            }
            // What a program it runs gives a user: one with file
            // capabilities (`cap_setuid+ep`, as `newuidmap` has), one
            // set-user-ID root; and neither under `no_new_privs`.
            Some("report") => {
                let status = std::fs::read_to_string("/proc/self/status").unwrap();
                let eff = status.lines().find(|l| l.starts_with("CapEff:")).unwrap_or("");
                let label = std::env::args().nth(2).unwrap_or_default();
                println!("{label}: euid {} {eff}", geteuid());
            }
            Some("execprivs") => {
                std::fs::copy("/containers", "/tmp/capped").unwrap();
                std::fs::copy("/containers", "/tmp/setuid").unwrap();
                chmod(c("/tmp/capped").as_ptr(), 0o755);
                chmod(c("/tmp/setuid").as_ptr(), 0o4755);
                // Revision 2, effective, CAP_SETUID (7) permitted.
                let mut v = 0x0200_0001u32.to_le_bytes().to_vec();
                for w in [1u32 << 7, 0, 0, 0] {
                    v.extend_from_slice(&w.to_le_bytes());
                }
                let set = setxattr(
                    c("/tmp/capped").as_ptr(),
                    c("security.capability").as_ptr(),
                    v.as_ptr(),
                    v.len(),
                    0,
                );
                println!("setcap: {}", res(set as i64));
                for (prog, label, nnp) in [
                    ("/tmp/capped", "capped", false),
                    ("/tmp/setuid", "set-uid", false),
                    ("/tmp/capped", "capped, no_new_privs", true),
                    ("/tmp/setuid", "set-uid, no_new_privs", true),
                ] {
                    std::io::Write::flush(&mut std::io::stdout()).unwrap();
                    if fork() == 0 {
                        setuid(1000);
                        if nnp {
                            prctl(38, 1, 0, 0, 0);
                        }
                        let (p, r, l) = (c(prog), c("report"), c(label));
                        let argv = [p.as_ptr(), r.as_ptr(), l.as_ptr(), std::ptr::null()];
                        execv(p.as_ptr(), argv.as_ptr());
                        _exit(9);
                    }
                    waitpid(-1, std::ptr::null_mut(), 0);
                }
                // Traced (`PTRACE_TRACEME`, the tracer detaching at the
                // exec's stop): a tracer with `CAP_SYS_PTRACE` lets the
                // program grant what it grants, one without withholds it.
                let (hdr, mut full) = ([0x2008_0522u32, 0], [0u32; 6]);
                syscall(90, hdr.as_ptr(), full.as_mut_ptr());
                for (prog, label, privileged) in [
                    ("/tmp/setuid", "set-uid, traced by a privileged tracer", true),
                    ("/tmp/setuid", "set-uid, traced by an unprivileged tracer", false),
                    ("/tmp/capped", "capped, traced by an unprivileged tracer", false),
                ] {
                    std::io::Write::flush(&mut std::io::stdout()).unwrap();
                    let mut less = full;
                    if !privileged {
                        // CAP_SYS_PTRACE (19) out of the effective set.
                        less[0] &= !(1 << 19);
                    }
                    syscall(91, hdr.as_ptr(), less.as_ptr());
                    let child = fork();
                    if child == 0 {
                        setuid(1000);
                        syscall(117, 0, 0, 0, 0);
                        let (p, r, l) = (c(prog), c("report"), c(label));
                        let argv = [p.as_ptr(), r.as_ptr(), l.as_ptr(), std::ptr::null()];
                        execv(p.as_ptr(), argv.as_ptr());
                        _exit(9);
                    }
                    let mut st = 0;
                    waitpid(child, &mut st, 0);
                    // PTRACE_DETACH, at the exec's SIGTRAP stop.
                    syscall(117, 17, child, 0, 0);
                    waitpid(child, std::ptr::null_mut(), 0);
                    syscall(91, hdr.as_ptr(), full.as_ptr());
                }
                // A process's /proc directory is its effective user's, as
                // newuidmap checks of the process it maps.
                let (mut ready, mut go) = ([0i32; 2], [0i32; 2]);
                pipe2(ready.as_mut_ptr(), 0);
                pipe2(go.as_mut_ptr(), 0);
                chmod(c("/tmp").as_ptr(), 0o1777);
                let child = fork();
                if child == 0 {
                    setuid(1000);
                    // A change of ids leaves the process undumpable (its
                    // `/proc` files root's) until it says otherwise.
                    println!("dumpable after setuid: {}", prctl(3, 0, 0, 0, 0));
                    prctl(4, 1, 0, 0, 0);
                    // A user can make a whiteout (as rootless overlay
                    // storage does), not a device.
                    let wh = mknod(c("/tmp/wh").as_ptr(), 0o20000 | 0o644, 0);
                    let dev = mknod(c("/tmp/null").as_ptr(), 0o20000 | 0o644, (1 << 8) | 3);
                    println!(
                        "a user's mknod: whiteout {}, device {}",
                        res(wh as i64),
                        res(dev as i64)
                    );
                    std::io::Write::flush(&mut std::io::stdout()).unwrap();
                    write(ready[1], b"r".as_ptr().cast(), 1);
                    let mut b = 0u8;
                    read(go[0], (&raw mut b).cast(), 1);
                    _exit(0);
                }
                let mut b = 0u8;
                read(ready[0], (&raw mut b).cast(), 1);
                use std::os::unix::fs::MetadataExt;
                let theirs = std::fs::metadata(format!("/proc/{child}")).map(|m| m.uid());
                let own = std::fs::metadata("/proc/self/status").map(|m| m.uid());
                // As newuidmap looks: the directory opened, then fstat.
                let dir = std::fs::File::open(format!("/proc/{child}/")).unwrap();
                let opened = dir.metadata().map(|m| m.uid());
                println!("/proc owners: theirs {theirs:?}, opened {opened:?}, own {own:?}");
                write(go[1], b"g".as_ptr().cast(), 1);
                waitpid(child, std::ptr::null_mut(), 0);
            }
            // Extended attributes by namespace, as container images carry
            // them (file capabilities, overlay markers).
            Some("xattr") => {
                std::fs::write("/tmp/f", b"x").unwrap();
                let f = c("/tmp/f");
                let set = |n: &str, v: &str, fl: i32| {
                    res(setxattr(f.as_ptr(), c(n).as_ptr(), v.as_ptr(), v.len(), fl) as i64)
                };
                println!("user: {}", set("user.a", "1", 0));
                println!("trusted: {}", set("trusted.overlay.opaque", "y", XATTR_CREATE));
                println!("again, create: {}", set("trusted.overlay.opaque", "y", XATTR_CREATE));
                println!("acl: {}", set("system.posix_acl_access", "", 0));
                println!("no namespace: {}", set("foo", "1", 0));
                let mut buf = [0u8; 64];
                let n = getxattr(
                    f.as_ptr(),
                    c("trusted.overlay.opaque").as_ptr(),
                    buf.as_mut_ptr(),
                    64,
                );
                println!("get: {}", String::from_utf8_lossy(&buf[..n.max(0) as usize]));
                let size = getxattr(f.as_ptr(), c("user.a").as_ptr(), std::ptr::null_mut(), 0);
                println!("size: {size}");
                let n = getxattr(f.as_ptr(), c("user.none").as_ptr(), buf.as_mut_ptr(), 64);
                println!("missing: {}", res(n as i64));
                let n = listxattr(f.as_ptr(), buf.as_mut_ptr(), 64);
                let mut names: Vec<String> = buf[..n.max(0) as usize]
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect();
                names.sort();
                println!("list: {}", names.join(" "));
                println!("remove: {}", res(removexattr(f.as_ptr(), c("user.a").as_ptr()) as i64));
                symlink(c("/tmp/f").as_ptr(), c("/tmp/l").as_ptr());
                let l = c("/tmp/l");
                let r = lsetxattr(l.as_ptr(), c("user.b").as_ptr(), b"1".as_ptr(), 1, 0);
                println!("user on a link: {}", res(r as i64));
                let r = lsetxattr(l.as_ptr(), c("trusted.b").as_ptr(), b"1".as_ptr(), 1, 0);
                println!("trusted on a link: {}", res(r as i64));
            }
            // Root passes permission bits; a mode denying the owner is what
            // `stat` shows; a process without the capabilities is refused.
            Some("modes") => {
                mkdir(c("/tmp/ro").as_ptr(), 0o555);
                println!("dir: {}", mode("/tmp/ro"));
                let fd = open(c("/tmp/ro/f").as_ptr(), O_WRONLY | O_CREAT, 0o644);
                println!("root makes a file in it: {}", res(fd as i64));
                close(fd);
                chmod(c("/tmp/ro/f").as_ptr(), 0);
                println!("file: {}", mode("/tmp/ro/f"));
                let fd = open(c("/tmp/ro/f").as_ptr(), O_WRONLY);
                println!("root writes it: {}", res(fd as i64));
                close(fd);
                if fork() == 0 {
                    // A user of its own: no capabilities.
                    setuid(1000);
                    let fd = open(c("/tmp/ro/f").as_ptr(), O_RDONLY);
                    println!("user reads it: {}", res(fd as i64));
                    let fd = open(c("/tmp/ro/g").as_ptr(), O_WRONLY | O_CREAT, 0o644);
                    println!("user makes a file: {}", res(fd as i64));
                    _exit(0);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
                chmod(c("/tmp/ro").as_ptr(), 0o755);
                println!("dir after chmod: {}", mode("/tmp/ro"));
            }
            // A listening SOCK_SEQPACKET socket: messages keep their
            // boundaries, a long one is cut (MSG_TRUNC), and the peer's
            // close is end-of-file that epoll reports.
            Some("seqpacket") => {
                let (addr, len) = unix_addr("/tmp/sp");
                let l = socket(AF_UNIX, SOCK_SEQPACKET, 0);
                println!("bind: {}", res(bind(l, &addr, len) as i64));
                listen(l, 1);
                if fork() == 0 {
                    let s = socket(AF_UNIX, SOCK_SEQPACKET, 0);
                    connect(s, &addr, len);
                    for m in ["one", "two", "hello world"] {
                        send(s, m.as_ptr(), m.len(), 0);
                    }
                    let mut b = 0u8;
                    // Until the parent has read them all.
                    read(s, (&raw mut b).cast(), 1);
                    _exit(0);
                }
                let conn = accept(l, std::ptr::null_mut(), std::ptr::null_mut());
                for cap in [64, 64, 5] {
                    let (n, text, cut) = recv_one(conn, cap);
                    println!("got {n} {text:?} cut {cut}");
                }
                let ep = epoll_create1(0);
                let mut ev = EpollEvent { events: EPOLLIN | EPOLLRDHUP, data: 7 };
                epoll_ctl(ep, EPOLL_CTL_ADD, conn, &mut ev);
                let mut out = EpollEvent { events: 0, data: 0 };
                println!("nothing yet: {}", epoll_wait(ep, &mut out, 1, 100));
                send(conn, b"x".as_ptr(), 1, 0);
                waitpid(-1, std::ptr::null_mut(), 0);
                let n = epoll_wait(ep, &mut out, 1, 5000);
                println!(
                    "peer gone: {n} in {} hup {}",
                    out.events & EPOLLIN != 0,
                    out.events & (EPOLLHUP | EPOLLRDHUP) != 0
                );
                let (n, _, _) = recv_one(conn, 64);
                println!("end of file: {n}");
            }
            // The process's links in /proc lead out of it mid-path.
            Some("proc-links") => {
                let d = open(c("/tmp").as_ptr(), O_RDONLY | O_DIRECTORY);
                let p = format!("/proc/self/fd/{d}/through-fd");
                let fd = open(c(&p).as_ptr(), O_WRONLY | O_CREAT, 0o644);
                println!("made through the fd: {}", res(fd as i64));
                println!("there: {}", std::path::Path::new("/tmp/through-fd").exists());
                chdir(c("/etc").as_ptr());
                println!(
                    "through cwd: {}",
                    std::fs::read_to_string("/proc/self/cwd/marker").unwrap().trim()
                );
                println!(
                    "through root: {}",
                    std::fs::read_to_string("/proc/self/root/etc/marker").unwrap().trim()
                );
                let mut buf = [0u8; 64];
                let n = readlink(c("/proc/self/cwd").as_ptr(), buf.as_mut_ptr(), 64);
                println!("cwd: {}", String::from_utf8_lossy(&buf[..n.max(0) as usize]));
            }
            // A network namespace's own sysctls, a new one's from Linux's
            // defaults whatever the initial one's are.
            Some("sysctl") => {
                let path = "/proc/sys/net/ipv4/ping_group_range";
                let show = || std::fs::read_to_string(path).unwrap().replace('\t', " ");
                print!("initial: {}", show());
                println!(
                    "initial write: {}",
                    std::fs::write(path, "0 0").map_or_else(|e| e.to_string(), |_| "ok".into())
                );
                if fork() == 0 {
                    unshare(CLONE_NEWNET);
                    print!("new: {}", show());
                    std::fs::write(path, "0 2147483647").unwrap();
                    print!("set: {}", show());
                    std::fs::write(path, "5 1").unwrap();
                    print!("backwards: {}", show());
                    _exit(0);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
                print!("initial after: {}", show());
                std::fs::write(path, "1 0").unwrap();
                let listed: Vec<String> = std::fs::read_dir("/proc/sys/net/ipv4")
                    .unwrap()
                    .map(|e| e.unwrap().file_name().into_string().unwrap())
                    .filter(|n| n == "ping_group_range")
                    .collect();
                println!("listed: {listed:?}");
            }
            // A socket's mode is its node's, less the umask; a path too long
            // for the host under the root still binds and connects.
            Some("sockets") => {
                umask(0o022);
                let (a, len) = unix_addr("/tmp/plain");
                bind(socket(AF_UNIX, SOCK_STREAM, 0), &a, len);
                println!("plain: {}", mode("/tmp/plain"));
                let s = socket(AF_UNIX, SOCK_STREAM, 0);
                fchmod(s, 0o660);
                let (a, len) = unix_addr("/tmp/chmodded");
                bind(s, &a, len);
                println!("fchmod 660: {}", mode("/tmp/chmodded"));
                let long = format!("/tmp/{}", "d".repeat(60));
                mkdir(c(&long).as_ptr(), 0o755);
                let path = format!("{long}/{}", "s".repeat(30));
                let (a, len) = unix_addr(&path);
                let l = socket(AF_UNIX, SOCK_STREAM, 0);
                println!("long bind: {}", res(bind(l, &a, len) as i64));
                listen(l, 1);
                let s = socket(AF_UNIX, SOCK_STREAM, 0);
                println!("long connect: {}", res(connect(s, &a, len) as i64));
                let (a, len) = unix_addr(&format!("{long}/missing"));
                let s = socket(AF_UNIX, SOCK_STREAM, 0);
                println!("missing: {}", res(connect(s, &a, len) as i64));
            }
            // Messages bigger than a host socket's default buffers, sent
            // and taken without blocking, looked at first; a bad buffer;
            // and a SOCK_SEQPACKET socket passed to another holder of it
            // with SCM_RIGHTS keeps its message boundaries.
            Some("seqpacket-more") => {
                let mut sv = [0i32; 2];
                socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv.as_mut_ptr());
                fcntl(sv[0], F_SETFL, O_NONBLOCK);
                let big: Vec<u8> = (0..20000u32).map(|i| (i % 251) as u8 + 1).collect();
                println!("non-blocking send: {}", send(sv[0], big.as_ptr(), big.len(), 0));
                let mut buf = vec![0u8; 50000];
                let n = recv(sv[1], buf.as_mut_ptr(), buf.len(), MSG_PEEK);
                println!("peek: {n} same {}", buf[..n.max(0) as usize] == big[..]);
                let n = recv(sv[1], buf.as_mut_ptr(), buf.len(), MSG_DONTWAIT);
                println!("take: {n} same {}", buf[..n.max(0) as usize] == big[..]);
                println!("nothing left: {}", recv(sv[1], buf.as_mut_ptr(), 10, MSG_DONTWAIT));
                send(sv[0], b"x".as_ptr(), 1, 0);
                let r = read(sv[1], (8 as *mut u8).cast(), 2);
                println!("bad buffer: {} {}", r, name(errno()));
                // Pass one end of a second pair over the first.
                let mut pair = [0i32; 2];
                socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair.as_mut_ptr());
                let mut control = [0u8; 24];
                control[..8].copy_from_slice(&20u64.to_ne_bytes());
                control[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
                control[12..16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
                control[16..20].copy_from_slice(&pair[1].to_ne_bytes());
                let mut byte = *b"f";
                let mut iov = Iovec { base: byte.as_mut_ptr(), len: 1 };
                let m = Msghdr {
                    name: std::ptr::null_mut(),
                    namelen: 0,
                    iov: &mut iov,
                    iovlen: 1,
                    control: control.as_mut_ptr(),
                    controllen: 24,
                    flags: 0,
                };
                println!("passed: {}", sendmsg(sv[0], &m, 0));
                let mut cbuf = [0u8; 64];
                let mut b = 0u8;
                let mut iov = Iovec { base: &mut b, len: 1 };
                let mut m = Msghdr {
                    name: std::ptr::null_mut(),
                    namelen: 0,
                    iov: &mut iov,
                    iovlen: 1,
                    control: cbuf.as_mut_ptr(),
                    controllen: 64,
                    flags: 0,
                };
                recvmsg(sv[1], &mut m, 0);
                let got = i32::from_ne_bytes(cbuf[16..20].try_into().unwrap());
                close(pair[1]);
                for msg in ["m1", "m22"] {
                    send(pair[0], msg.as_ptr(), msg.len(), 0);
                }
                let mut ty = 0;
                let mut len = 4u32;
                getsockopt(got, SOL_SOCKET, SO_TYPE, &mut ty, &mut len);
                println!("received socket type: {ty}");
                for _ in 0..2 {
                    let (n, text, _) = recv_one(got, 64);
                    println!("through it: {n} {text:?}");
                }
            }
            // inotify through an overlay, as LTP's inotify07 and inotify08
            // watch: a directory's watch hears a change of a lower file in
            // it, and a lower file's watch a write to it, each copying the
            // file up; with `-tmpfs`, every layer in a tmpfs.
            Some(s @ ("overlay-inotify" | "overlay-inotify-tmpfs")) => {
                if s == "overlay-inotify-tmpfs" {
                    let r = mount(
                        c("tmpfs").as_ptr(),
                        c("/tmp").as_ptr(),
                        c("tmpfs").as_ptr(),
                        0,
                        std::ptr::null(),
                    );
                    assert_eq!(r, 0, "tmpfs");
                }
                for d in ["l/d", "u", "w", "m"] {
                    std::fs::create_dir_all(format!("/tmp/{d}")).unwrap();
                }
                std::fs::write("/tmp/l/d/x", "x").unwrap();
                std::fs::write("/tmp/l/f", "f").unwrap();
                std::fs::write("/tmp/l/h", "").unwrap();
                let opts = b"lowerdir=/tmp/l,upperdir=/tmp/u,workdir=/tmp/w\0";
                let r = mount(
                    c("overlay").as_ptr(),
                    c("/tmp/m").as_ptr(),
                    c("overlay").as_ptr(),
                    0,
                    opts.as_ptr(),
                );
                println!("mount: {}", res(r as i64));
                const IN_MODIFY: u32 = 0x2;
                const IN_ATTRIB: u32 = 0x4;
                let ino = syscall(26, 0o4000i64) as i32;
                let wd_dir =
                    syscall(27, ino as i64, c("/tmp/m/d").as_ptr(), (IN_ATTRIB | IN_MODIFY) as i64);
                let wd_file =
                    syscall(27, ino as i64, c("/tmp/m/f").as_ptr(), (IN_ATTRIB | IN_MODIFY) as i64);
                // As LTP's inotify08: a lower file watched for its
                // attributes, opens and closes, copied up by a chmod, then
                // written whole.
                const IN_CLOSE_WRITE: u32 = 0x8;
                const IN_OPEN: u32 = 0x20;
                let wd_h = syscall(
                    27,
                    ino as i64,
                    c("/tmp/m/h").as_ptr(),
                    (IN_ATTRIB | IN_OPEN | IN_CLOSE_WRITE) as i64,
                );
                chmod(c("/tmp/m/d/x").as_ptr(), 0o600);
                let fd = open(c("/tmp/m/f").as_ptr(), 1);
                write(fd, b"g".as_ptr().cast(), 1);
                close(fd);
                chmod(c("/tmp/m/h").as_ptr(), 0o600);
                chmod(c("/tmp/m/h").as_ptr(), 0o644);
                std::fs::write("/tmp/m/h", "1").unwrap();
                // Closed while a duplicate is open: no event until the last.
                let fd = open(c("/tmp/m/h").as_ptr(), 1);
                let again = syscall(23, fd as i64) as i32;
                close(fd);
                close(again);
                let mut buf = [0u8; 4096];
                let n = read(ino, buf.as_mut_ptr().cast(), buf.len());
                let mut events = Vec::new();
                let mut at = 0;
                while at + 16 <= n.max(0) as usize {
                    let wd = i32::from_ne_bytes(buf[at..at + 4].try_into().unwrap());
                    let mask = u32::from_ne_bytes(buf[at + 4..at + 8].try_into().unwrap());
                    let len =
                        u32::from_ne_bytes(buf[at + 12..at + 16].try_into().unwrap()) as usize;
                    let name = std::ffi::CStr::from_bytes_until_nul(&buf[at + 16..at + 16 + len])
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let who = if wd as i64 == wd_dir {
                        "dir"
                    } else if wd as i64 == wd_file {
                        "file"
                    } else if wd as i64 == wd_h {
                        "h"
                    } else {
                        "?"
                    };
                    events.push(format!("{who} {mask:#x} {name}"));
                    at += 16 + len;
                }
                println!("events: {}", events.join(", "));
                println!("lower: {} upper: {}", text("/tmp/l/f"), text("/tmp/u/f"));
            }
            // What a lower layer's name was found to be holds, for every
            // process, while the overlay is mounted, as Linux's overlay
            // keeps it: a lower file removed behind the mount's back is
            // still there for a program started after; the same
            // directories mounted afresh show it gone.
            Some("overlay-kept") => {
                for d in ["/tmp/kl/d", "/tmp/km"] {
                    std::fs::create_dir_all(d).unwrap();
                }
                std::fs::write("/tmp/kl/d/f", "f").unwrap();
                const MS_RDONLY: u64 = 1;
                let mount_it = || {
                    let opts = b"lowerdir=/tmp/kl\0";
                    let r = mount(
                        c("overlay").as_ptr(),
                        c("/tmp/km").as_ptr(),
                        c("overlay").as_ptr(),
                        MS_RDONLY,
                        opts.as_ptr(),
                    );
                    res(r as i64)
                };
                let look = || {
                    if std::fs::symlink_metadata("/tmp/km/d/f").is_ok() {
                        "found"
                    } else {
                        "missing"
                    }
                };
                println!("mount: {}", mount_it());
                println!("looked at: {}", look());
                std::fs::remove_file("/tmp/kl/d/f").unwrap();
                if fork() == 0 {
                    let (p, l) = (c("/containers"), c("look"));
                    let argv = [p.as_ptr(), l.as_ptr(), std::ptr::null()];
                    execv(p.as_ptr(), argv.as_ptr());
                    _exit(9);
                }
                waitpid(-1, std::ptr::null_mut(), 0);
                println!("umount: {}", res(umount2(c("/tmp/km").as_ptr(), 0) as i64));
                println!("mounted again: {}", mount_it());
                println!("a fresh mount: {}", look());
                umount2(c("/tmp/km").as_ptr(), 0);
            }
            // `overlay-kept`'s program started after the lower file went.
            Some("look") => {
                let found = std::fs::symlink_metadata("/tmp/km/d/f").is_ok();
                println!("another program: {}", if found { "found" } else { "missing" });
            }
            // An overlay of host directories, of a tmpfs's (fwe's store),
            // and of each over the other.
            Some(
                s @ ("overlay" | "overlay-tmpfs" | "overlay-upper-tmpfs" | "overlay-lower-tmpfs"),
            ) => {
                std::fs::create_dir_all("/tmp/t").unwrap();
                if s != "overlay" {
                    let r = mount(
                        c("tmpfs").as_ptr(),
                        c("/tmp/t").as_ptr(),
                        c("tmpfs").as_ptr(),
                        0,
                        std::ptr::null(),
                    );
                    assert_eq!(r, 0, "tmpfs");
                }
                let (lower, upper) = match s {
                    "overlay" => ("/tmp", "/tmp"),
                    "overlay-tmpfs" => ("/tmp/t", "/tmp/t"),
                    "overlay-upper-tmpfs" => ("/tmp", "/tmp/t"),
                    _ => ("/tmp/t", "/tmp"),
                };
                overlay_scenario(lower, upper);
            }
            // Processes sharing a SOCK_SEQPACKET socket take whole
            // messages, however they come in; and a child forked while a
            // thread waits in a receive on the socket receives from it too.
            Some("seqpacket-shared") => {
                const LEN: usize = 100_000;
                const COUNT: usize = 40;
                let mut sv = [0i32; 2];
                socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv.as_mut_ptr());
                let mut counts = [0i32; 2];
                pipe(counts.as_mut_ptr());
                for _ in 0..2 {
                    if fork() == 0 {
                        close(sv[0]);
                        let (mut whole, mut torn) = (0i32, 0i32);
                        let mut buf = vec![0u8; LEN + 16];
                        loop {
                            let n = read(sv[1], buf.as_mut_ptr().cast(), buf.len());
                            if n <= 0 {
                                break;
                            }
                            let n = n as usize;
                            if n == LEN && buf[..n].iter().all(|&b| b == buf[0]) {
                                whole += 1;
                            } else {
                                torn += 1;
                            }
                        }
                        write(counts[1], [whole, torn].as_ptr().cast(), 8);
                        _exit(0);
                    }
                }
                close(sv[1]);
                close(counts[1]);
                for i in 0..COUNT {
                    let msg = vec![i as u8; LEN];
                    write(sv[0], msg.as_ptr().cast(), LEN);
                }
                close(sv[0]);
                let (mut whole, mut torn) = (0, 0);
                for _ in 0..2 {
                    let mut c = [0i32; 2];
                    read(counts[0], c.as_mut_ptr().cast(), 8);
                    whole += c[0];
                    torn += c[1];
                    waitpid(-1, std::ptr::null_mut(), 0);
                }
                println!("whole: {whole} torn: {torn}");
                // A thread waits in a receive; a fork then.
                let mut sv = [0i32; 2];
                socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv.as_mut_ptr());
                let r = sv[1];
                let (tid_tx, tid_rx) = std::sync::mpsc::channel();
                let waiting = std::thread::spawn(move || {
                    tid_tx.send(syscall(178) as i32).unwrap();
                    let mut b = [0u8; 16];
                    read(r, b.as_mut_ptr().cast(), 16)
                });
                thread_asleep(tid_rx.recv().unwrap());
                let child = fork();
                if child == 0 {
                    alarm(10);
                    let mut b = [0u8; 16];
                    let n = read(r, b.as_mut_ptr().cast(), 16);
                    _exit(if n == 5 { 0 } else { 1 });
                }
                write(sv[0], b"first".as_ptr().cast(), 5);
                write(sv[0], b"other".as_ptr().cast(), 5);
                let mut status = 0;
                waitpid(child, &mut status, 0);
                println!("thread got: {}", waiting.join().unwrap());
                println!("child got one: {}", status == 0);
            }
            // What an overlay does not do: write a layer through a layer's
            // own directory, a descriptor that outlived its mount, or a
            // name it does not show; lose track of a moved directory or a
            // listing's place; show what a whiteout hid. With `-tmpfs`, every
            // layer in a tmpfs (fwe's store).
            Some(s @ ("overlay-edges" | "overlay-edges-tmpfs")) => {
                if s == "overlay-edges-tmpfs" {
                    let r = mount(
                        c("tmpfs").as_ptr(),
                        c("/tmp").as_ptr(),
                        c("tmpfs").as_ptr(),
                        0,
                        std::ptr::null(),
                    );
                    assert_eq!(r, 0, "tmpfs");
                }
                for d in ["l1/d", "l1/e", "l1/lst", "l1/h", "u", "w", "m", "ro/up", "ro/work", "rm"]
                {
                    std::fs::create_dir_all(format!("/tmp/{d}")).unwrap();
                }
                std::fs::write("/tmp/l1/a", "lower").unwrap();
                std::fs::write("/tmp/l1/h/secret", "s").unwrap();
                for i in 1..=6 {
                    std::fs::write(format!("/tmp/l1/lst/e{i}"), "").unwrap();
                }
                let opts = b"lowerdir=/tmp/l1,upperdir=/tmp/u,workdir=/tmp/w\0";
                let mnt = || {
                    mount(
                        c("overlay").as_ptr(),
                        c("/tmp/m").as_ptr(),
                        c("overlay").as_ptr(),
                        0,
                        opts.as_ptr(),
                    )
                };
                println!("mount: {}", res(mnt() as i64));
                // A layer's directory, opened as itself.
                let fd = open(c("/tmp/l1/d").as_ptr(), O_RDONLY | O_DIRECTORY);
                close(openat(fd, c("own").as_ptr(), O_WRONLY | O_CREAT, 0o644));
                close(fd);
                println!(
                    "layer's own: {} not upper: {}",
                    std::path::Path::new("/tmp/l1/d/own").exists(),
                    !std::path::Path::new("/tmp/u/d/own").exists()
                );
                // O_PATH makes nothing.
                let r = open(c("/tmp/m/zz").as_ptr(), O_PATH | O_CREAT, 0o644);
                println!(
                    "O_PATH|O_CREAT: {} then: {}",
                    res(r as i64),
                    res(open(c("/tmp/m/d/zz").as_ptr(), O_RDONLY) as i64)
                );
                // A directory moved, then one made in its place.
                std::fs::create_dir("/tmp/m/n").unwrap();
                let fd = open(c("/tmp/m/n").as_ptr(), O_RDONLY | O_DIRECTORY);
                std::fs::rename("/tmp/m/n", "/tmp/m/n2").unwrap();
                std::fs::create_dir("/tmp/m/n").unwrap();
                close(openat(fd, c("f").as_ptr(), O_WRONLY | O_CREAT, 0o644));
                close(fd);
                println!(
                    "moved dir: {}",
                    std::path::Path::new("/tmp/m/n2/f").exists()
                        && !std::path::Path::new("/tmp/m/n/f").exists()
                );
                // A lower file renamed over, then changed through its own
                // descriptor.
                let fd = open(c("/tmp/m/a").as_ptr(), O_RDONLY);
                std::fs::write("/tmp/m/b", "upper-b").unwrap();
                std::fs::rename("/tmp/m/b", "/tmp/m/a").unwrap();
                let r = fchmod(fd, 0o600);
                let mut buf = [0u8; 16];
                let n = pread(fd, buf.as_mut_ptr(), 16, 0);
                close(fd);
                println!(
                    "renamed over: {} still reads: {}",
                    res(r as i64),
                    String::from_utf8_lossy(&buf[..n.max(0) as usize])
                );
                // A listing read on across its directory's copy-up, then
                // sought.
                let fd = open(c("/tmp/m/lst").as_ptr(), O_RDONLY | O_DIRECTORY);
                let mut seen = dents(fd, 64, 3);
                fchmod(fd, 0o755);
                seen.extend(dents(fd, 4096, 100));
                let mut sorted = seen.clone();
                sorted.sort();
                sorted.dedup();
                println!(
                    "listing across copy-up: {} entries, {} distinct",
                    seen.len(),
                    sorted.len()
                );
                lseek(fd, 0, 0);
                lseek(fd, 3, 0);
                let after = dents(fd, 4096, 1);
                println!("seek to 3: {}", after.first().is_some_and(|n| n != "." && n != ".."));
                close(fd);
                // RENAME_EXCHANGE of a directory onto a name a whiteout hid.
                std::fs::remove_file("/tmp/m/h/secret").unwrap();
                std::fs::remove_dir("/tmp/m/h").unwrap();
                std::fs::write("/tmp/m/h", "file").unwrap();
                std::fs::create_dir("/tmp/m/k").unwrap();
                let r = syscall(
                    276,
                    -100i64,
                    c("/tmp/m/k").as_ptr(),
                    -100i64,
                    c("/tmp/m/h").as_ptr(),
                    2u32,
                );
                println!("exchange: {} h holds: [{}]", res(r), names("/tmp/m/h"));
                // A whiteout of one's own.
                println!(
                    "mknod 0:0: {}",
                    res(mknod(c("/tmp/m/wh").as_ptr(), 0o20000 | 0o644, 0) as i64)
                );
                // A descriptor that outlives its mount.
                let fd = open(c("/tmp/m/e").as_ptr(), O_RDONLY | O_DIRECTORY);
                umount2(c("/tmp/m").as_ptr(), 2);
                close(openat(fd, c("late").as_ptr(), O_WRONLY | O_CREAT, 0o644));
                close(fd);
                println!(
                    "after unmount: upper {} lower {}",
                    std::path::Path::new("/tmp/u/e/late").exists(),
                    std::path::Path::new("/tmp/l1/e/late").exists()
                );
                // An upper layer in a read-only mount.
                mount(
                    c("/tmp/ro").as_ptr(),
                    c("/tmp/rm").as_ptr(),
                    std::ptr::null(),
                    4096,
                    std::ptr::null(),
                );
                mount(
                    std::ptr::null(),
                    c("/tmp/rm").as_ptr(),
                    std::ptr::null(),
                    4096 | 32 | 1,
                    std::ptr::null(),
                );
                let opts = b"lowerdir=/tmp/l1,upperdir=/tmp/rm/up,workdir=/tmp/rm/work\0";
                let r = mount(
                    c("overlay").as_ptr(),
                    c("/tmp/m").as_ptr(),
                    c("overlay").as_ptr(),
                    0,
                    opts.as_ptr(),
                );
                println!("read-only upper: {}", res(r as i64));
            }
            // What container runtimes ask beyond the namespaces: FIFOs
            // named and waited on, /proc of themselves and their children,
            // socket peers, netlink, BPF probes, limits set from outside.
            Some("runtime-calls") => {
                let r = |v: i64| res(v);
                // An empty path names nothing.
                let mut st = [0u64; 16];
                println!("stat \"\": {}", r(stat(c("").as_ptr(), st.as_mut_ptr()) as i64));
                // O_PATH of a FIFO is no reader of it; its stat is the FIFO's.
                mkfifo(c("/tmp/ff").as_ptr(), 0o600);
                let p = open(c("/tmp/ff").as_ptr(), O_PATH | 0o2000000);
                let w = open(c("/tmp/ff").as_ptr(), O_WRONLY | O_NONBLOCK);
                println!("writer with only an O_PATH: {}", r(w as i64));
                syscall(80, p, st.as_mut_ptr());
                println!("O_PATH fstat is a FIFO: {}", (st[2] as u32) & 0o170000 == 0o010000);
                let mut buf = [0u8; 64];
                let n = readlink(c(&format!("/proc/self/fd/{p}")).as_ptr(), buf.as_mut_ptr(), 64);
                println!("its link: {}", String::from_utf8_lossy(&buf[..n.max(0) as usize]));
                // A FIFO's open waits for the other end without stopping the
                // process (the writer comes only once another thread has
                // run, which tells it so); its reader sees the writer go, in
                // epoll and poll.
                let mut ran = [0i32; 2];
                pipe2(ran.as_mut_ptr(), 0);
                let told = ran[1];
                let other = std::thread::spawn(move || {
                    println!("another thread ran");
                    write(told, b"r".as_ptr().cast(), 1);
                });
                if fork() == 0 {
                    let mut x = [0u8; 1];
                    read(ran[0], x.as_mut_ptr().cast(), 1);
                    let w = open(c("/tmp/ff").as_ptr(), O_WRONLY);
                    write(w, b"x".as_ptr().cast(), 1);
                    // A while for the reader to wait in its epoll_wait: it
                    // sees the writer go whether it waits by then or not.
                    usleep(200_000);
                    _exit(0);
                }
                // Each end closed once the parent is done with it, so the
                // descriptors after them have the numbers they had (a child
                // below dups onto 9 by number).
                close(ran[0]);
                let fd = open(c("/tmp/ff").as_ptr(), O_RDONLY);
                other.join().unwrap();
                close(ran[1]);
                println!("opened the FIFO: {}", fd >= 0);
                let ep = epoll_create1(0);
                let mut ev = EpollEvent { events: EPOLLIN, data: 7 };
                epoll_ctl(ep, EPOLL_CTL_ADD, fd, &mut ev);
                let mut got = EpollEvent { events: 0, data: 0 };
                epoll_wait(ep, &mut got, 1, 5000);
                let mut b = [0u8; 4];
                println!("data: {}", read(fd, b.as_mut_ptr().cast(), 4));
                let n = epoll_wait(ep, &mut got, 1, 5000);
                println!("writer gone: {} hup {}", n, got.events & EPOLLHUP != 0);
                let mut pf = [fd, 1]; // POLLIN
                poll(&mut pf, 1, 1000);
                println!("poll: hup {}", (pf[1] >> 16) & 0x10 != 0);
                println!("then: {}", read(fd, b.as_mut_ptr().cast(), 4));
                waitpid(-1, std::ptr::null_mut(), 0);
                // /proc: namespace links stat as the namespace, fdinfo,
                // and /proc is procfs to fstatfs.
                let n = readlink(c("/proc/self/ns/pid").as_ptr(), buf.as_mut_ptr(), 64);
                let link = String::from_utf8_lossy(&buf[..n.max(0) as usize]).into_owned();
                stat(c("/proc/self/ns/pid").as_ptr(), st.as_mut_ptr());
                println!("ns inode matches: {}", link.contains(&format!("[{}]", st[1])));
                let info = std::fs::read_to_string("/proc/self/fdinfo/0").unwrap_or_default();
                println!("fdinfo: {}", info.starts_with("pos:\t") && info.contains("flags:\t"));
                let d = open(c("/proc/self/fd").as_ptr(), O_RDONLY | O_DIRECTORY);
                let mut sf = [0u64; 15];
                fstatfs(d, sf.as_mut_ptr());
                println!("proc fstatfs: {:#x}", sf[0]);
                // oom_score_adj, kept and inherited; written as runc writes
                // it, with the NUL that ends the text.
                std::fs::write("/proc/self/oom_score_adj", "500\0").unwrap();
                let own = std::fs::read_to_string("/proc/self/oom_score_adj").unwrap();
                let (mut pp, mut cp) = ([0i32; 2], [0i32; 2]);
                pipe2(pp.as_mut_ptr(), 0);
                pipe2(cp.as_mut_ptr(), 0);
                let child = fork();
                if child == 0 {
                    let marker = open(c("/etc/marker").as_ptr(), O_RDONLY);
                    dup2(marker, 9);
                    write(cp[1], b"r".as_ptr().cast(), 1);
                    let mut x = [0u8; 1];
                    read(pp[0], x.as_mut_ptr().cast(), 1);
                    let mut l = [0u64; 2];
                    getrlimit(7, &mut l);
                    let inherited = std::fs::read_to_string("/proc/self/oom_score_adj").unwrap();
                    println!("child: oom {} nofile {} {}", inherited.trim(), l[0], l[1]);
                    _exit(0);
                }
                let mut x = [0u8; 1];
                read(cp[0], x.as_mut_ptr().cast(), 1);
                let n = readlink(c(&format!("/proc/{child}/fd/9")).as_ptr(), buf.as_mut_ptr(), 64);
                println!(
                    "oom: {} child's fd 9: {}",
                    own.trim(),
                    String::from_utf8_lossy(&buf[..n.max(0) as usize])
                );
                println!(
                    "prlimit of the child: {}",
                    r(prlimit(child, 7, &[100, 200], std::ptr::null_mut()) as i64)
                );
                write(pp[1], b"g".as_ptr().cast(), 1);
                waitpid(child, std::ptr::null_mut(), 0);
                // A socket's peer, and a shutdown after it has gone.
                let mut sv = [0i32; 2];
                socketpair(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr());
                let mut cred = [0i32; 3];
                let mut len = 12u32;
                getsockopt(sv[0], SOL_SOCKET, 17, cred.as_mut_ptr(), &mut len);
                println!("peer: self {} uid {}", cred[0] == getpid(), cred[1]);
                close(sv[1]);
                println!("shutdown after the peer: {}", r(shutdown(sv[0], 1) as i64));
                // CLONE_PARENT: the child's parent is the caller's.
                let me = getpid();
                if fork() == 0 {
                    let g = syscall(220, 0x8000 | 17, 0, 0, 0, 0);
                    if g == 0 {
                        println!("CLONE_PARENT's parent is the grandparent: {}", getppid() == me);
                        _exit(0);
                    }
                    _exit(0);
                }
                // Both are this process's children: its line is out once
                // both have ended.
                waitpid(-1, std::ptr::null_mut(), 0);
                waitpid(-1, std::ptr::null_mut(), 0);
                // AT_EMPTY_PATH.
                let f = open(c("/tmp/linked").as_ptr(), O_WRONLY | O_CREAT, 0o644);
                println!(
                    "linkat AT_EMPTY_PATH: {}",
                    r(linkat(f, c("").as_ptr(), -100, c("/tmp/again").as_ptr(), 0x1000) as i64)
                );
                println!(
                    "fchownat AT_EMPTY_PATH: {}",
                    r(fchownat(f, c("").as_ptr(), 0, 0, 0x1000) as i64)
                );
                // BPF: a program of another type loads, as programs
                // probe for one, but is not attached.
                let insns: [u64; 2] = [0x0000_0000_0000_00b7, 0x0000_0000_0000_0095];
                let mut attr = [0u8; 128];
                attr[0..4].copy_from_slice(&8u32.to_ne_bytes()); // CGROUP_SKB
                attr[4..8].copy_from_slice(&2u32.to_ne_bytes());
                attr[8..16].copy_from_slice(&(insns.as_ptr() as u64).to_ne_bytes());
                let lic = c("MIT");
                attr[16..24].copy_from_slice(&(lic.as_ptr() as u64).to_ne_bytes());
                let prog = syscall(280, 5, attr.as_ptr(), 128) as i32;
                let finfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{prog}"))
                    .unwrap_or_default();
                println!(
                    "skb program loads: {} type 8: {}",
                    prog >= 0,
                    finfo.contains("prog_type:\t8")
                );
                let cg = open(c("/sys/fs/cgroup").as_ptr(), O_RDONLY | O_DIRECTORY);
                let mut at = [0u8; 32];
                at[0..4].copy_from_slice(&cg.to_ne_bytes());
                at[4..8].copy_from_slice(&prog.to_ne_bytes());
                at[8..12].copy_from_slice(&6u32.to_ne_bytes()); // BPF_CGROUP_DEVICE
                println!("attached as a device program: {}", r(syscall(280, 8, at.as_ptr(), 32)));
                // Netlink: in the host's namespace a socket that describes
                // no interface; lo in one's own.
                let link = |nl: i32, up: Option<bool>| -> u32 {
                    // RTM_GETLINK of index 1, or RTM_NEWLINK setting IFF_UP.
                    let mut m = [0u8; 32];
                    m[0..4].copy_from_slice(&32u32.to_ne_bytes());
                    let (ty, flags): (u16, u16) = if up.is_some() { (16, 5) } else { (18, 1) };
                    m[4..6].copy_from_slice(&ty.to_ne_bytes());
                    m[6..8].copy_from_slice(&flags.to_ne_bytes());
                    m[8..12].copy_from_slice(&1u32.to_ne_bytes());
                    m[20..24].copy_from_slice(&1i32.to_ne_bytes());
                    if let Some(u) = up {
                        m[24..28].copy_from_slice(&(u as u32).to_ne_bytes());
                        m[28..32].copy_from_slice(&1u32.to_ne_bytes());
                    }
                    send(nl, m.as_ptr(), m.len(), 0);
                    let mut reply = [0u8; 512];
                    let n = recv(nl, reply.as_mut_ptr(), 512, 0);
                    let ty = u16::from_ne_bytes([reply[4], reply[5]]);
                    if n >= 40 && ty == 16 {
                        u32::from_ne_bytes(reply[24..28].try_into().unwrap())
                    } else {
                        i32::from_ne_bytes(reply[16..20].try_into().unwrap()) as u32
                    }
                };
                let outside = socket(16, 3, 0);
                println!(
                    "netlink outside: {} lo flags {:#x}, set down {}",
                    outside >= 0,
                    link(outside, None),
                    link(outside, Some(false)) as i32
                );
                close(outside);
                unshare(CLONE_NEWNET);
                let nl = socket(16, 3, 0);
                println!("netlink inside: {}", nl >= 0);
                println!("lo flags: {:#x}", link(nl, None));
                // RTM_NEWADDR (NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK) of
                // an address to lo, as bubblewrap gives it its own: the
                // acknowledgement's error.
                let addr = |nl: i32, a: [u8; 4]| -> i32 {
                    let mut m = [0u8; 40];
                    m[0..4].copy_from_slice(&40u32.to_ne_bytes());
                    m[4..6].copy_from_slice(&20u16.to_ne_bytes());
                    m[6..8].copy_from_slice(&0x605u16.to_ne_bytes());
                    m[8..12].copy_from_slice(&2u32.to_ne_bytes());
                    m[16..24].copy_from_slice(&[2, 8, 0x80, 254, 1, 0, 0, 0]);
                    for (at, ty) in [(24, 2u16), (32, 1u16)] {
                        m[at..at + 2].copy_from_slice(&8u16.to_ne_bytes());
                        m[at + 2..at + 4].copy_from_slice(&ty.to_ne_bytes());
                        m[at + 4..at + 8].copy_from_slice(&a);
                    }
                    send(nl, m.as_ptr(), m.len(), 0);
                    let mut reply = [0u8; 512];
                    recv(nl, reply.as_mut_ptr(), 512, 0);
                    i32::from_ne_bytes(reply[16..20].try_into().unwrap())
                };
                println!("address added: {}", addr(nl, [127, 0, 0, 1]));
                println!("added again: {}", addr(nl, [127, 0, 0, 1]));
                println!("another address: {}", addr(nl, [10, 0, 0, 1]));
                println!("set up: {}", link(nl, Some(true)) as i32);
                println!("lo flags then: {:#x}", link(nl, None));
            }
            Some("fd-edges") => {
                let r = |v: i64| res(v);
                // O_PATH | O_NOFOLLOW names a symbolic link itself.
                symlink(c("target-x").as_ptr(), c("/tmp/sl").as_ptr());
                let l = open(c("/tmp/sl").as_ptr(), O_PATH | O_NOFOLLOW);
                let mut st = [0u64; 16];
                syscall(80, l, st.as_mut_ptr());
                println!("link: {} S_IFLNK {}", l >= 0, st[2] as u32 & 0o170000 == 0o120000);
                let mut buf = [0u8; 64];
                let n = syscall(78, l, c("").as_ptr(), buf.as_mut_ptr(), 64);
                println!("readlinkat \"\": {}", String::from_utf8_lossy(&buf[..n.max(0) as usize]));
                let f = open(c("/etc/marker").as_ptr(), O_RDONLY);
                println!(
                    "readlinkat \"\" of a file: {}",
                    r(syscall(78, f, c("").as_ptr(), buf.as_mut_ptr(), 64))
                );
                let lc = open(c("/tmp/sl").as_ptr(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
                println!("cloexec: {} {}", fcntl(l, 1), fcntl(lc, 1));
                let info =
                    std::fs::read_to_string(format!("/proc/self/fdinfo/{l}")).unwrap_or_default();
                let flags = info
                    .lines()
                    .find_map(|x| x.strip_prefix("flags:\t"))
                    .and_then(|x| u64::from_str_radix(x, 8).ok())
                    .unwrap_or(0);
                println!("fdinfo O_PATH: {}", flags & 0o10000000 != 0);
                println!(
                    "faccessat2 \"\": {} bad flags: {}",
                    r(syscall(439, l, c("").as_ptr(), 4, 0x1000)),
                    r(syscall(439, f, c("").as_ptr(), 4, 0x8000))
                );
                let times: [i64; 4] = [1000, 0, 2000, 0];
                println!(
                    "utimensat \"\": {}",
                    r(syscall(88, l, c("").as_ptr(), times.as_ptr(), 0x1000))
                );
                syscall(79, -100, c("/tmp/sl").as_ptr(), st.as_mut_ptr(), 0x100);
                println!("link's mtime: {}", st[11]);
                // One event per descriptor; a one-shot entry reports once,
                // until re-armed.
                let mut sv = [0i32; 2];
                socketpair(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr());
                write(sv[1], b"x".as_ptr().cast(), 1);
                let ep = epoll_create1(0);
                let mut ev = EpollEvent { events: EPOLLIN | EPOLLOUT, data: 1 };
                epoll_ctl(ep, EPOLL_CTL_ADD, sv[0], &mut ev);
                let mut got: [EpollEvent; 4] =
                    std::array::from_fn(|_| EpollEvent { events: 0, data: 0 });
                let n = epoll_wait(ep, got.as_mut_ptr(), 4, 1000);
                println!("events: {} bits {:#x}", n, got[0].events);
                let mut ev = EpollEvent { events: EPOLLIN | EPOLLOUT | EPOLLONESHOT, data: 1 };
                epoll_ctl(ep, EPOLL_CTL_MOD, sv[0], &mut ev);
                let a = epoll_wait(ep, got.as_mut_ptr(), 4, 1000);
                let b = epoll_wait(ep, got.as_mut_ptr(), 4, 0);
                epoll_ctl(ep, EPOLL_CTL_MOD, sv[0], &mut ev);
                let c2 = epoll_wait(ep, got.as_mut_ptr(), 4, 1000);
                println!("one-shot: {a} {b} re-armed {c2}");
                // A FIFO's writers gone: once for a one-shot entry, once
                // edge-triggered.
                mkfifo(c("/tmp/f2").as_ptr(), 0o600);
                if fork() == 0 {
                    let w = open(c("/tmp/f2").as_ptr(), O_WRONLY);
                    close(w);
                    _exit(0);
                }
                let fr = open(c("/tmp/f2").as_ptr(), O_RDONLY);
                waitpid(-1, std::ptr::null_mut(), 0);
                let watch = |extra: u32| -> (i32, u32, i32) {
                    let ep = epoll_create1(0);
                    let mut ev = EpollEvent { events: EPOLLIN | extra, data: 2 };
                    epoll_ctl(ep, EPOLL_CTL_ADD, fr, &mut ev);
                    let mut got = EpollEvent { events: 0, data: 0 };
                    let a = epoll_wait(ep, &mut got, 1, 2000);
                    let bits = got.events;
                    let b = epoll_wait(ep, &mut got, 1, 100);
                    close(ep);
                    (a, bits & EPOLLHUP, b)
                };
                let (a, hup, b) = watch(EPOLLONESHOT);
                println!("FIFO one-shot: {a} hup {} then {b}", hup != 0);
                let (a, hup, b) = watch(EPOLLET);
                println!("FIFO edge-triggered: {a} hup {} then {b}", hup != 0);
                let (a, _, b) = watch(0);
                println!("FIFO level-triggered: {a} then {b}");
                // A process that holds a FIFO's read end open, waiting on
                // it, takes nothing from its reader.
                mkfifo(c("/tmp/f3").as_ptr(), 0o600);
                let (mut ready, mut done) = ([0i32; 2], [0i32; 2]);
                pipe2(ready.as_mut_ptr(), 0);
                pipe2(done.as_mut_ptr(), 0);
                let holder = fork();
                if holder == 0 {
                    let h = open(c("/tmp/f3").as_ptr(), O_RDONLY | O_NONBLOCK);
                    let ep = epoll_create1(0);
                    let mut ev = EpollEvent { events: EPOLLIN | EPOLLET, data: 4 };
                    epoll_ctl(ep, EPOLL_CTL_ADD, h, &mut ev);
                    write(ready[1], b"r".as_ptr().cast(), 1);
                    let mut pf = [done[0], 1];
                    while poll(&mut pf, 1, 0) == 0 {
                        let mut got = EpollEvent { events: 0, data: 0 };
                        epoll_wait(ep, &mut got, 1, 5);
                    }
                    _exit(0);
                }
                let mut x = [0u8; 1];
                read(ready[0], x.as_mut_ptr().cast(), 1);
                let reader = open(c("/tmp/f3").as_ptr(), O_RDONLY | O_NONBLOCK);
                if fork() == 0 {
                    let w = open(c("/tmp/f3").as_ptr(), O_WRONLY);
                    for _ in 0..200 {
                        write(w, b"y".as_ptr().cast(), 1);
                        usleep(1000);
                    }
                    _exit(0);
                }
                let mut total = 0;
                let mut pf = [reader, 1];
                while total < 200 && poll(&mut pf, 1, 2000) > 0 {
                    let mut b = [0u8; 64];
                    let n = read(reader, b.as_mut_ptr().cast(), 64);
                    if n <= 0 && pf[1] >> 16 & 0x10 != 0 {
                        break;
                    }
                    total += n.max(0);
                }
                write(done[1], b"d".as_ptr().cast(), 1);
                waitpid(-1, std::ptr::null_mut(), 0);
                waitpid(-1, std::ptr::null_mut(), 0);
                println!("reader got: {total}");
                // Another process taking a FIFO's data as fast as it comes
                // makes no hang-up a poller sees while the writer is there
                // (each of its reads is told to the poller's probe), and the
                // writer gone, the poller sees it.
                mkfifo(c("/tmp/f4").as_ptr(), 0o600);
                let (mut wrote, mut seen) = ([0i32; 2], [0i32; 2]);
                pipe2(wrote.as_mut_ptr(), 0);
                pipe2(seen.as_mut_ptr(), 0);
                let taker = fork();
                if taker == 0 {
                    let t = open(c("/tmp/f4").as_ptr(), O_RDONLY);
                    let mut b = [0u8; 1];
                    while read(t, b.as_mut_ptr().cast(), 1) > 0 {}
                    _exit(0);
                }
                let writer = fork();
                if writer == 0 {
                    let w = open(c("/tmp/f4").as_ptr(), O_WRONLY);
                    for _ in 0..20000 {
                        write(w, b"z".as_ptr().cast(), 1);
                    }
                    // It goes only once the poller has stopped looking.
                    write(wrote[1], b"w".as_ptr().cast(), 1);
                    let mut x = [0u8; 1];
                    read(seen[0], x.as_mut_ptr().cast(), 1);
                    close(w);
                    _exit(0);
                }
                let mine = open(c("/tmp/f4").as_ptr(), O_RDONLY | O_NONBLOCK);
                let mut false_hups = 0;
                let mut pw = [wrote[0], 1];
                while poll(&mut pw, 1, 0) == 0 {
                    let mut pf = [mine, 1];
                    if poll(&mut pf, 1, 0) > 0 && pf[1] >> 16 & 0x10 != 0 {
                        false_hups += 1;
                    }
                }
                write(seen[1], b"s".as_ptr().cast(), 1);
                let mut pf = [mine, 1];
                let hup = poll(&mut pf, 1, 2000) > 0 && pf[1] >> 16 & 0x10 != 0;
                waitpid(writer, std::ptr::null_mut(), 0);
                waitpid(taker, std::ptr::null_mut(), 0);
                close(mine);
                println!(
                    "FIFO taken from by another process: false hang-ups {false_hups}, then hup {hup}"
                );
                // A reader killed as it reads, a zombie not yet waited for,
                // keeps the hang-up back no longer than it lives.
                mkfifo(c("/tmp/f5").as_ptr(), 0o600);
                let mut opened = [0i32; 2];
                pipe2(opened.as_mut_ptr(), 0);
                let victim = fork();
                if victim == 0 {
                    let v = open(c("/tmp/f5").as_ptr(), O_RDONLY);
                    write(opened[1], b"o".as_ptr().cast(), 1);
                    let mut b = [0u8; 1];
                    read(v, b.as_mut_ptr().cast(), 1);
                    _exit(0);
                }
                let w = open(c("/tmp/f5").as_ptr(), O_WRONLY);
                let mine = open(c("/tmp/f5").as_ptr(), O_RDONLY | O_NONBLOCK);
                let mut x = [0u8; 1];
                read(opened[0], x.as_mut_ptr().cast(), 1);
                // In its read by now.
                usleep(100_000);
                syscall(129, victim, 9);
                close(w);
                let mut pf = [mine, 1];
                let hup = poll(&mut pf, 1, 2000) > 0 && pf[1] >> 16 & 0x10 != 0;
                waitpid(victim, std::ptr::null_mut(), 0);
                close(mine);
                println!("FIFO reader killed as it reads: hup {hup}");
                // Another reader holding a FIFO its writers left, whose end
                // a read of it found: a blocking open waits for a writer,
                // which lets it through, and the holder is hung up.
                mkfifo(c("/tmp/f6").as_ptr(), 0o600);
                let hold = open(c("/tmp/f6").as_ptr(), O_RDONLY | O_NONBLOCK);
                close(open(c("/tmp/f6").as_ptr(), O_WRONLY | O_NONBLOCK));
                let mut x = [0u8; 1];
                let end = read(hold, x.as_mut_ptr().cast(), 1);
                let opener = fork();
                if opener == 0 {
                    let r = open(c("/tmp/f6").as_ptr(), O_RDONLY);
                    _exit(if r >= 0 { 0 } else { 1 });
                }
                usleep(300_000);
                let waited = waitpid(opener, std::ptr::null_mut(), 1) == 0;
                close(open(c("/tmp/f6").as_ptr(), O_WRONLY | O_NONBLOCK));
                let mut st = 0;
                waitpid(opener, &mut st, 0);
                let mut pf = [hold, 1];
                let hup = poll(&mut pf, 1, 2000) > 0 && pf[1] >> 16 & 0x10 != 0;
                close(hold);
                println!(
                    "FIFO held, its end read ({end}): a blocking open waits {waited}, a writer lets it through {}, the holder hung up {hup}",
                    st == 0
                );
                // A reader opened with O_NONBLOCK and no writer is not hung
                // up, its read of the end or not, until a writer has come.
                mkfifo(c("/tmp/f7").as_ptr(), 0o600);
                let late = open(c("/tmp/f7").as_ptr(), O_RDONLY | O_NONBLOCK);
                let hup_now = |fd: i32| {
                    let mut pf = [fd, 1];
                    poll(&mut pf, 1, 100) > 0 && pf[1] >> 16 & 0x10 != 0
                };
                let first = hup_now(late);
                let end = read(late, x.as_mut_ptr().cast(), 1);
                let after_read = hup_now(late);
                close(open(c("/tmp/f7").as_ptr(), O_WRONLY | O_NONBLOCK));
                let after_writer = hup_now(late);
                close(late);
                println!(
                    "FIFO opened with no writer: hup {first}, after its read ({end}) {after_read}, after a writer {after_writer}"
                );
                // A signal ends a wait on a FIFO.
                signal(14, on_alarm as extern "C" fn(i32) as usize);
                let rw = open(c("/tmp/f2").as_ptr(), O_RDWR);
                alarm(1);
                let mut pf = [rw, 1];
                let p = syscall(73, pf.as_mut_ptr(), 1, 0, 0, 8);
                println!("ppoll: {}", r(p));
                let ep = epoll_create1(0);
                let mut ev = EpollEvent { events: EPOLLIN, data: 3 };
                epoll_ctl(ep, EPOLL_CTL_ADD, rw, &mut ev);
                alarm(1);
                let mut got = EpollEvent { events: 0, data: 0 };
                println!("epoll_wait: {}", r(epoll_wait(ep, &mut got, 1, -1) as i64));
                // oom_adj scales by 17/1000; a privileged write sets the
                // floor an unprivileged one cannot go below; another
                // user's file cannot be written.
                let set = |file: &str, v: &str| -> &'static str {
                    io(std::fs::write(format!("/proc/self/{file}"), v))
                };
                let get = |file: &str| {
                    std::fs::read_to_string(format!("/proc/self/{file}"))
                        .unwrap_or_default()
                        .trim()
                        .to_string()
                };
                set("oom_adj", "15");
                let top = get("oom_score_adj");
                set("oom_score_adj", "500");
                let mid = get("oom_adj");
                set("oom_adj", "-17");
                println!("oom_adj 15: {top} 500: {mid} -17: {}", get("oom_score_adj"));
                set("oom_score_adj", "-500");
                let (mut pp, mut cp) = ([0i32; 2], [0i32; 2]);
                pipe2(pp.as_mut_ptr(), 0);
                pipe2(cp.as_mut_ptr(), 0);
                let parent = getpid();
                let child = fork();
                if child == 0 {
                    setuid(1000);
                    let below = set("oom_score_adj", "-600");
                    let above = set("oom_score_adj", "-400");
                    let theirs =
                        open(c(&format!("/proc/{parent}/oom_score_adj")).as_ptr(), O_WRONLY);
                    println!(
                        "user: below the floor {below} above {above} parent's {}",
                        r(theirs as i64)
                    );
                    write(cp[1], b"r".as_ptr().cast(), 1);
                    let mut x = [0u8; 1];
                    read(pp[0], x.as_mut_ptr().cast(), 1);
                    _exit(0);
                }
                let mut x = [0u8; 1];
                read(cp[0], x.as_mut_ptr().cast(), 1);
                let status =
                    std::fs::read_to_string(format!("/proc/{child}/status")).unwrap_or_default();
                let uid =
                    status.lines().find(|l| l.starts_with("Uid:")).unwrap_or("").replace('\t', " ");
                let theirs = open(c(&format!("/proc/{child}/oom_score_adj")).as_ptr(), O_WRONLY);
                println!("child's {uid}; root opens its oom_score_adj: {}", r(theirs as i64));
                write(pp[1], b"g".as_ptr().cast(), 1);
                waitpid(child, std::ptr::null_mut(), 0);
            }
            other => panic!("unknown scenario {other:?}"),
        }
    }
}
