//! strace-style tracing of guest system calls.

use fwe_abi::{errno_name, syscall_name};
use std::fmt::Write as _;
use std::sync::OnceLock;

/// The file every process of the run traces to (`--strace-file`), and fwe's
/// descriptor of it in this process.
static FILE: OnceLock<(Vec<u8>, i32)> = OnceLock::new();

/// Trace to the file at host path `path`, appended to, each line naming
/// the process, the time and the thread, instead of to standard error, so
/// a run of many processes (whose standard error another might hold) is
/// traced whole. Called once the guest's descriptor range is placed
/// ([`crate::fdtable::init`]).
pub fn to_file(path: &[u8]) -> Result<(), String> {
    let c = std::ffi::CString::new(path).map_err(|e| e.to_string())?;
    // SAFETY: a NUL-terminated path.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_CLOEXEC,
            0o644,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let fd = crate::fdtable::reserve(fd).map_err(|e| format!("errno {e}"))?;
    let _ = FILE.set((path.to_vec(), fd));
    Ok(())
}

/// Every call is traced (not only the failures): what calls fwe makes
/// without the kernel, which holds the tracer, look at ([`calls_traced`]).
static ALL_CALLS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The run traces every call, as `tracer` says.
pub fn traces(tracer: Tracer) {
    ALL_CALLS.store(tracer.enabled && tracer.every, std::sync::atomic::Ordering::Relaxed);
}

/// Whether every call is traced, to a file.
pub fn calls_traced() -> bool {
    ALL_CALLS.load(std::sync::atomic::Ordering::Relaxed) && FILE.get().is_some()
}

/// Note `message` in the trace file, when the run traces to one: what fwe's
/// own threads (the reaper's watcher) see and do, which no system call
/// shows. Nothing without a trace file.
pub fn note_to_file(message: &str) {
    if FILE.get().is_some() {
        Tracer::default().write_line(message);
    }
}

/// Note `message` where the run's trace goes: its file, or standard
/// error when calls are traced there (`--strace`). Nothing otherwise.
pub fn note(message: &str) {
    if FILE.get().is_some() {
        Tracer::default().write_line(message);
    } else if ALL_CALLS.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!("[fwe] {message}");
    }
}

/// Whether [`note`] writes anywhere: a note's text need be made only then.
pub fn noting() -> bool {
    FILE.get().is_some() || ALL_CALLS.load(std::sync::atomic::Ordering::Relaxed)
}

/// [`note`] where no lock can be taken and nothing allocated (a host
/// signal handler): each part's text, then its number in decimal, on one
/// line. Async-signal-safe.
pub fn note_raw(parts: &[(&str, i64)]) {
    if !noting() {
        return;
    }
    let mut line = Line { buf: [0; 256], len: 0 };
    if FILE.get().is_some() {
        // The time of day and the thread, as [`Tracer::write_line`] has
        // them after the process ([`write_raw`] puts that), read by a call
        // a signal handler can make.
        let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: a valid `timespec` to fill.
        unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut now) };
        let day = now.tv_sec.rem_euclid(86_400);
        line.padded(day / 3600, 2);
        line.put(b":");
        line.padded(day / 60 % 60, 2);
        line.put(b":");
        line.padded(day % 60, 2);
        line.put(b".");
        line.padded(now.tv_nsec / 1000, 6);
        line.put(b" t");
        line.number(i64::from(crate::thread::tid()));
        line.put(b" ");
    } else {
        line.put(b"[fwe] ");
    }
    for &(text, n) in parts {
        line.put(text.as_bytes());
        line.number(n);
    }
    line.put(b"\n");
    let text = &line.buf[..line.len];
    if FILE.get().is_some() {
        write_raw(text);
    } else {
        // SAFETY: a valid buffer of the length given.
        unsafe { libc::write(2, text.as_ptr().cast(), text.len()) };
    }
}

/// A step `step` of the TLA+ spec `spec` of verify/tla that the code took,
/// with what it read and wrote (`fields`, each a name and a number), told
/// to the trace file when the run traces to one, as a line
/// `spec SPEC STEP NAME=N ...` after the process, the time and the thread:
/// what tools/spec-trace.py makes a trace for TLC to check against the
/// spec of. Async-signal-safe.
pub fn spec_step(spec: &str, step: &str, fields: &[(&str, i64)]) {
    if FILE.get().is_none() {
        return;
    }
    let mut line = Line { buf: [0; 256], len: 0 };
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: a valid `timespec` to fill.
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut now) };
    let day = now.tv_sec.rem_euclid(86_400);
    line.padded(day / 3600, 2);
    line.put(b":");
    line.padded(day / 60 % 60, 2);
    line.put(b":");
    line.padded(day % 60, 2);
    line.put(b".");
    line.padded(now.tv_nsec / 1000, 6);
    line.put(b" t");
    line.number(i64::from(crate::thread::tid()));
    line.put(b" spec ");
    line.put(spec.as_bytes());
    line.put(b" ");
    line.put(step.as_bytes());
    for &(name, n) in fields {
        line.put(b" ");
        line.put(name.as_bytes());
        line.put(b"=");
        line.number(n);
    }
    line.put(b"\n");
    write_raw(&line.buf[..line.len]);
}

/// A line made without allocating ([`note_raw`]): what does not fit is
/// cut.
struct Line {
    buf: [u8; 256],
    len: usize,
}

impl Line {
    fn put(&mut self, b: &[u8]) {
        let n = b.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
        self.len += n;
    }

    fn number(&mut self, n: i64) {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        let mut v = n.unsigned_abs();
        loop {
            at -= 1;
            digits[at] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        if n < 0 {
            self.put(b"-");
        }
        self.put(&digits[at..]);
    }

    /// `n` (not negative) in decimal, zeros before it to `width` digits.
    fn padded(&mut self, n: i64, width: usize) {
        let mut digits = 1;
        let mut v = n / 10;
        while v > 0 {
            digits += 1;
            v /= 10;
        }
        for _ in digits..width {
            self.put(b"0");
        }
        self.number(n);
    }
}

/// Whether the run traces to a file.
pub fn to_a_file() -> bool {
    FILE.get().is_some()
}

/// Write `text` as it is to the trace file, when the run traces to one: a
/// fatal fault's report, which cannot take a lock or allocate.
/// Async-signal-safe.
pub fn write_raw(text: &[u8]) {
    let Some((_, fd)) = FILE.get() else { return };
    // `[fwe <pid>] ` before it, as the other lines name their process, in
    // one write with it.
    let mut tag = [0u8; 24];
    let mut at = tag.len();
    tag[at - 1] = b' ';
    tag[at - 2] = b']';
    at -= 2;
    let mut pid = crate::host::pid().get() as u32;
    loop {
        at -= 1;
        tag[at] = b'0' + (pid % 10) as u8;
        pid /= 10;
        if pid == 0 {
            break;
        }
    }
    at -= 5;
    tag[at..at + 5].copy_from_slice(b"[fwe ");
    let iov = [
        libc::iovec { iov_base: tag[at..].as_ptr() as *mut libc::c_void, iov_len: tag.len() - at },
        libc::iovec { iov_base: text.as_ptr() as *mut libc::c_void, iov_len: text.len() },
    ];
    // SAFETY: two valid buffers of the lengths given.
    unsafe { libc::writev(*fd, iov.as_ptr(), 2) };
}

/// The file traced to, which a process fwe starts is told of.
pub fn file() -> Option<&'static [u8]> {
    FILE.get().map(|(p, _)| p.as_slice())
}

/// A set of system calls, by number: those `--strace=NAME,...` names.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Calls([u64; 8]);

const _: () = assert!(fwe_abi::SYSCALL_COUNT <= 8 * 64, "Calls holds every call");

impl Calls {
    /// Call `nr` in the set.
    pub fn insert(&mut self, nr: u64) {
        if nr < 8 * 64 {
            self.0[(nr / 64) as usize] |= 1 << (nr % 64);
        }
    }

    /// Whether call `nr` is in the set.
    #[inline(always)]
    pub fn has(&self, nr: u64) -> bool {
        nr < 8 * 64 && self.0[(nr / 64) as usize] & 1 << (nr % 64) != 0
    }

    /// The calls in the set, by number.
    pub fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        (0..8 * 64).filter(|&nr| self.has(nr))
    }
}

/// Which system calls are traced, with fwe's notes, when any is: to the
/// host's standard error, or the trace file ([`to_file`]).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tracer {
    /// Anything is traced: some calls, and fwe's notes.
    pub enabled: bool,
    /// Every call (`--strace`).
    pub every: bool,
    /// Every call that fails (`--strace=failures`): cheap enough to leave
    /// the timing of a run much as it is.
    pub failures: bool,
    /// Every call of these (`--strace=NAME,...`, with `failures` or not).
    pub calls: Calls,
}

impl Tracer {
    /// The tracer `--strace` gives (`spec` `None`), or `--strace=SPEC`: a
    /// list of system call names, separated by commas, each call of which
    /// is traced, with `failures` among them for every call that fails.
    pub fn parse(spec: Option<&[u8]>) -> Result<Tracer, String> {
        let Some(spec) = spec else {
            return Ok(Tracer { enabled: true, every: true, ..Tracer::default() });
        };
        let mut t = Tracer { enabled: true, ..Tracer::default() };
        for name in spec.split(|&b| b == b',') {
            if name == b"failures" {
                t.failures = true;
                continue;
            }
            let nr = (0..fwe_abi::SYSCALL_COUNT)
                .find(|&nr| syscall_name(nr).is_some_and(|n| n.as_bytes() == name))
                .ok_or_else(|| format!("no system call {:?}", String::from_utf8_lossy(name)))?;
            t.calls.insert(nr);
        }
        Ok(t)
    }

    /// The option that gives this tracer ([`Tracer::parse`]), for a fwe
    /// started to carry on the run; `None` when nothing is traced.
    pub fn option(&self) -> Option<Vec<u8>> {
        if !self.enabled {
            return None;
        }
        if self.every {
            return Some(b"--strace".to_vec());
        }
        let mut names: Vec<&str> = self.failures.then_some("failures").into_iter().collect();
        names.extend(self.calls.iter().filter_map(syscall_name));
        Some(format!("--strace={}", names.join(",")).into_bytes())
    }

    /// The tracer, for a process carrying on this one's run.
    pub fn save(&self, e: &mut crate::snapshot::Enc) {
        e.bool(self.enabled);
        e.bool(self.every);
        e.bool(self.failures);
        for w in self.calls.0 {
            e.u64(w);
        }
    }

    /// The tracer [`Tracer::save`] wrote.
    pub fn load(d: &mut crate::snapshot::Dec) -> Tracer {
        let (enabled, every, failures) = (d.bool(), d.bool(), d.bool());
        let mut calls = Calls::default();
        for w in &mut calls.0 {
            *w = d.u64();
        }
        Tracer { enabled, every, failures, calls }
    }

    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub fn syscall(&self, nr: u64, args: &[u64; 6], result: i64) {
        if !self.enabled
            || !(self.every || self.failures && (-4095..0).contains(&result) || self.calls.has(nr))
        {
            return;
        }
        self.write_call(nr, args, result);
    }

    /// [`Self::syscall`]'s line, for a call traced.
    #[inline(never)]
    fn write_call(&self, nr: u64, args: &[u64; 6], result: i64) {
        let mut line = call_line(nr, args);
        if (-4095..0).contains(&result) {
            let e = (-result) as i32;
            let _ = write!(line, "-1 {} ({e})", errno_name(e).unwrap_or("E?"));
        } else {
            let _ = write!(line, "{result:#x}");
        }
        returned(&mut line, nr, args, result);
        self.write_line(&line);
    }

    /// A call that was not made, and why (`seccomp's SIGSYS`): `= ?`, as
    /// it returns nothing of its own.
    pub fn not_made(&self, nr: u64, args: &[u64; 6], why: &str) {
        if self.enabled && (self.every || self.calls.has(nr)) {
            let mut line = call_line(nr, args);
            let _ = write!(line, "? ({why})");
            self.write_line(&line);
        }
    }

    /// `exit_group(status)`, which returns nothing to trace: with a
    /// status other than 0, where it was called from (`pc`, `lr`, and the
    /// return addresses of the frame records from `x29`), so a process
    /// that ends failing without a word names the code that ended it.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub fn exit_group(&self, status: u64, regs: &crate::Regs) {
        if !self.enabled || status & 0xff == 0 {
            return;
        }
        self.write_exit_group(status, regs);
    }

    /// [`Self::exit_group`]'s line, for a status traced.
    #[inline(never)]
    fn write_exit_group(&self, status: u64, regs: &crate::Regs) {
        let place = |a: u64| crate::maps::place_of(a).unwrap_or_else(|| format!("{a:#x}"));
        let mut line = format!(
            "exit_group({}) = ? from {}, lr {}",
            status as i32,
            place(regs.pc),
            place(regs.x[30])
        );
        let mut fp = regs.x[29];
        for _ in 0..16 {
            let (Ok(next), Ok(ret)) =
                (crate::uaccess::read::<u64>(fp), crate::uaccess::read::<u64>(fp.wrapping_add(8)))
            else {
                break;
            };
            if ret == 0 {
                break;
            }
            // Without a pointer authentication code.
            let _ = write!(line, ", {}", place(ret & 0x0000_ffff_ffff_ffff));
            if next <= fp {
                break;
            }
            fp = next;
        }
        self.write_line(&line);
    }

    pub fn note(&self, message: &str) {
        if self.enabled {
            self.write_line(message);
        }
    }

    fn write_line(&self, line: &str) {
        let mut out = String::with_capacity(line.len() + 16);
        let fd = match FILE.get() {
            Some((_, fd)) => {
                // With the time of day (UTC), as a program's own log has
                // it, so the lines of a run's processes line up with it,
                // and the guest thread (`t0` for one of fwe's own).
                let mut now = libc::timeval { tv_sec: 0, tv_usec: 0 };
                // SAFETY: a valid `timeval` to fill; no time zone asked.
                unsafe { libc::gettimeofday(&mut now, std::ptr::null_mut()) };
                let day = now.tv_sec.rem_euclid(86_400);
                let _ = write!(
                    out,
                    "[fwe {}] {:02}:{:02}:{:02}.{:06} t{} ",
                    crate::host::pid(),
                    day / 3600,
                    day / 60 % 60,
                    day % 60,
                    now.tv_usec,
                    crate::thread::tid()
                );
                *fd
            }
            None => {
                out.push_str("[fwe] ");
                2
            }
        };
        out.push_str(line);
        out.push('\n');
        // Written with a single host write so lines from the guest and the
        // tracer do not interleave mid-line.
        // SAFETY: `out` is a valid buffer of `out.len()` bytes.
        unsafe { libc::write(fd, out.as_ptr().cast(), out.len()) };
    }
}

/// A call's name and arguments, up to its ` = `.
fn call_line(nr: u64, args: &[u64; 6]) -> String {
    let mut line = String::with_capacity(128);
    match syscall_name(nr) {
        Some(name) => line.push_str(name),
        None => {
            let _ = write!(line, "syscall_{nr}");
        }
    }
    line.push('(');
    let strings = string_args(nr);
    for (i, a) in args.iter().enumerate() {
        if i > 0 {
            line.push_str(", ");
        }
        // A path or name, as the guest wrote it: read only where the call
        // takes one (another argument is a number, or a pointer to bytes
        // that are no string).
        let text = (*a != 0 && strings & (1 << i) != 0)
            .then(|| crate::uaccess::read_cstr(*a, 256).ok())
            .flatten();
        match text {
            Some(text) => {
                let _ = write!(line, "{:?}", String::from_utf8_lossy(&text));
            }
            None => {
                let _ = write!(line, "{a:#x}");
            }
        }
    }
    line.push_str(") = ");
    line
}

/// What a call gave back or was given in memory that says what happened:
/// the bytes a `read` or `write` moved (up to 64, escaped), the
/// descriptors a `pselect6` reported in each set (those under 64), a
/// `ppoll`'s returned events (each descriptor's, up to 16), a Unix
/// socket's address in `connect` and `bind` (`@` for an abstract name),
/// and the descriptors a `sendmsg` sent or a `recvmsg` received
/// (`SCM_RIGHTS`), each memfd and other file of fwe's store marked.
fn returned(line: &mut String, nr: u64, args: &[u64; 6], result: i64) {
    use fwe_abi::nr as n;
    match nr {
        n::READ | n::WRITE if result > 0 => {
            let Ok(bytes) = crate::uaccess::read_bytes(args[1], (result as usize).min(64)) else {
                return;
            };
            let more = if result > 64 { "..." } else { "" };
            let _ = write!(line, " [\"{}\"{more}]", bytes.escape_ascii());
        }
        n::PSELECT6 if result > 0 => {
            line.push_str(" [");
            for (set, name) in args[1..4].iter().zip(["read", "write", "except"]) {
                let Ok(word) = crate::uaccess::read::<u64>(*set) else { continue };
                if *set == 0 || word == 0 {
                    continue;
                }
                let fds: Vec<String> =
                    (0..64).filter(|b| word & 1 << b != 0).map(|b| b.to_string()).collect();
                let _ = write!(line, " {name}:{}", fds.join(","));
            }
            line.push_str(" ]");
        }
        n::PPOLL if result > 0 => {
            let count = args[1].min(16) as usize;
            let Ok(fds) = crate::uaccess::read_bytes(args[0], count * 8) else { return };
            line.push_str(" [");
            for (i, p) in fds.as_chunks::<8>().0.iter().enumerate() {
                let fd = i32::from_ne_bytes([p[0], p[1], p[2], p[3]]);
                let revents = u16::from_ne_bytes([p[6], p[7]]);
                let _ = write!(line, "{}{fd}:{revents:#x}", if i > 0 { " " } else { "" });
            }
            line.push(']');
        }
        n::SENDMSG | n::RECVMSG if result >= 0 => {
            passed_fds(line, args[1]);
            unix_ends(line, args[0] as i32);
        }
        n::SENDTO | n::RECVFROM if result >= 0 => unix_ends(line, args[0] as i32),
        n::EPOLL_PWAIT | n::EPOLL_PWAIT2 if result > 0 => {
            // Each `struct epoll_event` (16 bytes on arm64): its events,
            // then at 8 its data, as `data:events`.
            let count = (result as usize).min(16);
            let Ok(got) = crate::uaccess::read_bytes(args[1], count * 16) else { return };
            line.push_str(" [");
            for (i, e) in got.as_chunks::<16>().0.iter().enumerate() {
                let events = u32::from_ne_bytes([e[0], e[1], e[2], e[3]]);
                let data = u64::from_ne_bytes(e[8..].try_into().expect("eight bytes"));
                let _ = write!(line, "{}{data:#x}:{events:#x}", if i > 0 { " " } else { "" });
            }
            line.push(']');
        }
        n::CONNECT | n::BIND => {
            let len = args[2].min(110) as usize;
            let Ok(addr) = crate::uaccess::read_bytes(args[1], len) else { return };
            if len > 2 && u16::from_ne_bytes([addr[0], addr[1]]) == 1 {
                let path = &addr[2..];
                let (at, name) = match path.split_first() {
                    Some((0, rest)) => ("@", rest),
                    _ => ("", &path[..path.iter().position(|&b| b == 0).unwrap_or(path.len())]),
                };
                let _ = write!(line, " [{at}{}]", String::from_utf8_lossy(name));
            }
        }
        _ => {}
    }
}

/// Unix socket `fd`'s host identity and its peer's, as
/// ` [unix 0x1f.. to 0x2e..]`: a message's two ends, which the other end's
/// calls show the other way round. Nothing for another socket.
#[cfg(not(target_os = "linux"))]
fn unix_ends(line: &mut String, fd: i32) {
    if let Some((own, peer)) = crate::net::socket_ids(fd) {
        let _ = write!(line, " [unix {own:#x} to {peer:#x}]");
    }
}

#[cfg(target_os = "linux")]
fn unix_ends(_: &mut String, _: i32) {}

/// The descriptors of the `SCM_RIGHTS` messages of `msghdr` `msg`, as
/// ` [fds 3 4(memfd) 5(store)]`.
fn passed_fds(line: &mut String, msg: u64) {
    // `struct msghdr`: its control buffer at 32 and length at 40.
    let Ok(hdr) = crate::uaccess::read::<[u64; 6]>(msg) else { return };
    let (control, len) = (hdr[4], hdr[5].min(4096) as usize);
    if control == 0 || len < 16 {
        return;
    }
    let Ok(buf) = crate::uaccess::read_bytes(control, len) else { return };
    let mut fds = Vec::new();
    let mut at = 0;
    // Each `struct cmsghdr`: its length (8 bytes), level and type, then
    // its data, the next at an 8-byte boundary.
    while at + 16 <= buf.len() {
        let clen = u64::from_ne_bytes(buf[at..at + 8].try_into().expect("eight bytes")) as usize;
        let level = i32::from_ne_bytes(buf[at + 8..at + 12].try_into().expect("four bytes"));
        let kind = i32::from_ne_bytes(buf[at + 12..at + 16].try_into().expect("four bytes"));
        if clen < 16 || at + clen > buf.len() {
            break;
        }
        if level == fwe_abi::socket::SOL_SOCKET as i32 && kind == 1 {
            for c in buf[at + 16..at + clen].as_chunks::<4>().0 {
                fds.push(i32::from_ne_bytes(*c));
            }
        }
        at += clen.next_multiple_of(8);
    }
    if fds.is_empty() {
        return;
    }
    line.push_str(" [fds");
    for fd in fds {
        let kind = if crate::memfd::name(fd).is_some() {
            "(memfd)"
        } else if crate::dmabuf::is(fd) {
            "(dmabuf)"
        } else if crate::filestore::desc::of(fd).is_some() {
            "(store)"
        } else {
            ""
        };
        let _ = write!(line, " {fd}{kind}");
    }
    line.push(']');
}

/// Which arguments of system call `nr` are strings: a bit for each.
fn string_args(nr: u64) -> u8 {
    use fwe_abi::nr as n;
    match nr {
        n::OPENAT | n::OPENAT2 | n::FACCESSAT | n::FACCESSAT2 | n::NEWFSTATAT | n::STATX => 0b10,
        n::READLINKAT | n::MKDIRAT | n::MKNODAT | n::UNLINKAT | n::FCHMODAT | n::FCHOWNAT => 0b10,
        n::UTIMENSAT | n::EXECVEAT | n::OPEN_TREE | n::INOTIFY_ADD_WATCH => 0b10,
        n::SYMLINKAT => 0b101,
        n::LINKAT | n::RENAMEAT | n::RENAMEAT2 => 0b1010,
        n::EXECVE | n::CHDIR | n::CHROOT | n::STATFS | n::TRUNCATE | n::UMOUNT2 => 0b1,
        n::MEMFD_CREATE => 0b1,
        n::MOUNT => 0b111,
        n::PIVOT_ROOT => 0b11,
        n::SETXATTR
        | n::LSETXATTR
        | n::GETXATTR
        | n::LGETXATTR
        | n::REMOVEXATTR
        | n::LREMOVEXATTR => 0b11,
        n::FSETXATTR | n::FGETXATTR | n::FREMOVEXATTR => 0b10,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strace_options_name_what_is_traced() {
        let every = Tracer::parse(None).unwrap();
        assert!(every.enabled && every.every && !every.failures);
        assert_eq!(every.option().as_deref(), Some(&b"--strace"[..]));

        let failures = Tracer::parse(Some(b"failures")).unwrap();
        assert!(failures.enabled && !failures.every && failures.failures);
        assert_eq!(failures.calls, Calls::default());
        assert_eq!(failures.option().as_deref(), Some(&b"--strace=failures"[..]));

        let some = Tracer::parse(Some(b"recvmsg,failures,epoll_pwait")).unwrap();
        assert!(some.failures && !some.every);
        assert!(some.calls.has(fwe_abi::nr::RECVMSG) && some.calls.has(fwe_abi::nr::EPOLL_PWAIT));
        assert!(!some.calls.has(fwe_abi::nr::SENDMSG));
        // In the calls' order, as a process carrying on the run takes it.
        assert_eq!(some.option().as_deref(), Some(&b"--strace=failures,epoll_pwait,recvmsg"[..]));
        assert_eq!(Tracer::parse(Some(&some.option().unwrap()[9..])).unwrap(), some);

        let named = Tracer::parse(Some(b"rseq_slice_yield")).unwrap();
        assert!(!named.failures && named.calls.has(fwe_abi::SYSCALL_COUNT - 1));
        assert!(Tracer::parse(Some(b"recvmsg,nosuchcall")).is_err());
        assert_eq!(Tracer::default().option(), None);
    }

    #[test]
    fn a_tracer_carries_over_to_a_fork_child() {
        let t = Tracer::parse(Some(b"failures,sendmsg,recvfrom")).unwrap();
        let mut e = crate::snapshot::Enc::new();
        t.save(&mut e);
        let bytes = e.into_bytes();
        assert_eq!(Tracer::load(&mut crate::snapshot::Dec::new(&bytes)), t);
    }
}
