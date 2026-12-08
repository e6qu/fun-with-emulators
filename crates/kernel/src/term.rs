//! Terminal attributes (`termios`).
//!
//! `TCGETS`/`TCSETS`/`TCSETSW`/`TCSETSF` carry a `struct termios`. On Linux the
//! guest layout is the host layout, so the `ioctl` passes through. On macOS the
//! structure and its flag bits differ — macOS `tcflag_t` is 64-bit, the control
//! characters are ordered differently, and almost every flag sits in a
//! different bit — so each field is translated with [`libc::tcgetattr`] /
//! [`libc::tcsetattr`]. A control character Linux disables is 0 there and
//! `_POSIX_VDISABLE` (0xff) on macOS, translated each way (`VMIN` and
//! `VTIME` are counts, not characters). Baud is reported as a fixed
//! `B38400`; a pty does not have a meaningful line rate.
//!
//! Waiting for output to drain (`TCSETSW`, `TCSETSF`, `TCSBRK`) is Linux's
//! on a pty: Linux's ptys count what is written as sent once it is in the
//! pty's buffer, so the wait never waits on the other side's reader, where
//! macOS's waits until that side has read it all. (An interactive shell
//! restores its settings with `TCSETSW` after reading a command line;
//! waiting there on a terminal that has not read the line's echo yet would
//! leave a Ctrl-C typed meanwhile to the shell, not to the command.) Other
//! terminals drain as the host drains them. `TCXONC` and `TCFLSH` take
//! Linux's arguments to the host's.

/// `TCGETS`: read terminal attributes into the guest `termios` at `arg`.
///
/// # Safety
/// `arg` MUST point to a writable Linux `termios`.
pub unsafe fn tcgetattr(fd: i32, arg: u64) -> i64 {
    #[cfg(target_os = "linux")]
    // SAFETY: guest and host `termios` share a layout; the host validates arg.
    unsafe {
        crate::host::ret(libc::ioctl(fd, libc::TCGETS, arg as *mut libc::termios) as i64)
    }
    #[cfg(not(target_os = "linux"))]
    // SAFETY: the caller guarantees a writable Linux termios at arg.
    unsafe {
        imp::tcgetattr(fd, arg)
    }
}

/// `TCGETA`: the terminal's settings as an old `struct termio` at `arg`.
///
/// # Safety
/// `arg` is a guest address, checked as it is written.
pub unsafe fn tcgeta(fd: i32, arg: u64) -> i64 {
    #[cfg(target_os = "linux")]
    // SAFETY: the host validates arg.
    unsafe {
        crate::host::ret(libc::ioctl(fd, libc::TCGETA, arg as *mut libc::c_void) as i64)
    }
    #[cfg(not(target_os = "linux"))]
    // SAFETY: as above.
    unsafe {
        imp::tcgeta(fd, arg)
    }
}

/// `TCSETS`/`TCSETSW`/`TCSETSF` (selected by `action`): apply the guest
/// `termios` at `arg`.
///
/// # Safety
/// `arg` MUST point to a readable Linux `termios`.
pub unsafe fn tcsetattr(fd: i32, action: u64, arg: u64) -> i64 {
    #[cfg(target_os = "linux")]
    // SAFETY: guest and host `termios` share a layout; the host validates arg.
    unsafe {
        use fwe_abi::ioctl;
        let req = match action {
            ioctl::TCSETS => libc::TCSETS,
            ioctl::TCSETSW => libc::TCSETSW,
            ioctl::TCSETSF => libc::TCSETSF,
            _ => return fwe_abi::err(fwe_abi::errno::EINVAL),
        };
        crate::host::ret(libc::ioctl(fd, req, arg as *const libc::termios) as i64)
    }
    #[cfg(not(target_os = "linux"))]
    // SAFETY: the caller guarantees a readable Linux termios at arg.
    unsafe {
        imp::tcsetattr(fd, action, arg)
    }
}

/// `TCSBRK`/`TCSBRKP` (selected by `req`): `tcdrain`, or `tcsendbreak`
/// for `TCSBRK` with a zero `arg` and for `TCSBRKP`.
pub fn tcsbrk(fd: i32, req: u64, arg: u64) -> i64 {
    #[cfg(target_os = "linux")]
    // SAFETY: both take an integer argument.
    unsafe {
        let req = if req == fwe_abi::ioctl::TCSBRK { libc::TCSBRK } else { libc::TCSBRKP };
        crate::host::ret(libc::ioctl(fd, req, arg as libc::c_ulong) as i64)
    }
    #[cfg(not(target_os = "linux"))]
    imp::tcsbrk(fd, req, arg)
}

/// `TCXONC`: `tcflow` with Linux's action `arg`.
pub fn tcxonc(fd: i32, arg: u64) -> i64 {
    #[cfg(target_os = "linux")]
    // SAFETY: an integer argument.
    unsafe {
        crate::host::ret(libc::ioctl(fd, libc::TCXONC, arg as libc::c_ulong) as i64)
    }
    #[cfg(not(target_os = "linux"))]
    imp::tcxonc(fd, arg)
}

/// `TCFLSH`: `tcflush` of Linux's queue `arg`.
pub fn tcflsh(fd: i32, arg: u64) -> i64 {
    #[cfg(target_os = "linux")]
    // SAFETY: an integer argument.
    unsafe {
        crate::host::ret(libc::ioctl(fd, libc::TCFLSH, arg as libc::c_ulong) as i64)
    }
    #[cfg(not(target_os = "linux"))]
    imp::tcflsh(fd, arg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fwe_abi::ioctl;
    use fwe_abi::term::*;

    /// Open a pty slave, flip it into raw mode through the translation, and
    /// confirm the change reads back. Exercises the host `termios` passthrough
    /// on Linux and the field-by-field translation on macOS.
    #[test]
    fn raw_mode_round_trip() {
        let mut master = 0i32;
        let mut slave = 0i32;
        // SAFETY: valid out pointers; the rest are NULL (defaults).
        let r = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if r != 0 {
            eprintln!("skipping: openpty unavailable");
            return;
        }

        let mut t = [0u8; TERMIOS_SIZE];
        let arg = t.as_mut_ptr() as u64;
        // SAFETY: `t` is a writable Linux termios.
        assert_eq!(unsafe { tcgetattr(slave, arg) }, 0);

        // A fresh pty is in cooked mode: ICANON and ECHO are set.
        let lflag = u32::from_ne_bytes(t[12..16].try_into().unwrap());
        assert_ne!(lflag & ICANON, 0, "fresh pty should be canonical");
        assert_ne!(lflag & ECHO, 0, "fresh pty should echo");

        // Clear them (raw) and set VMIN=1/VTIME=0.
        t[12..16].copy_from_slice(&(lflag & !(ICANON | ECHO)).to_ne_bytes());
        t[17 + VMIN] = 1;
        t[17 + VTIME] = 0;
        // SAFETY: `t` is a readable Linux termios (pointer re-derived after the
        // edits so the writes above are observed).
        assert_eq!(unsafe { tcsetattr(slave, ioctl::TCSETS, t.as_ptr() as u64) }, 0);

        // Read back and confirm the raw settings stuck.
        let mut t2 = [0u8; TERMIOS_SIZE];
        // SAFETY: `t2` is a writable Linux termios.
        assert_eq!(unsafe { tcgetattr(slave, t2.as_mut_ptr() as u64) }, 0);
        let lflag2 = u32::from_ne_bytes(t2[12..16].try_into().unwrap());
        assert_eq!(lflag2 & (ICANON | ECHO), 0, "raw mode should clear ICANON/ECHO");
        assert_eq!(t2[17 + VMIN], 1, "VMIN should round-trip");

        // SAFETY: plain host cleanup.
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
    }

    /// A pty's drains are Linux's: `TCSETSW`, `TCSETSF` and `TCSBRK` do not
    /// wait for the other side to read what was written (here it never
    /// does), `TCSETSF` throws the queued input away, and `TCXONC` and
    /// `TCFLSH` take Linux's arguments; a file is no terminal to them.
    #[test]
    fn a_ptys_drain_does_not_wait_for_its_reader() {
        let (mut master, mut slave) = (0i32, 0i32);
        // SAFETY: valid out pointers; the rest are NULL (defaults).
        let r = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(r, 0, "openpty: {}", std::io::Error::last_os_error());
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // Output the master never reads, and input the slave never reads.
            // SAFETY: plain writes of a local buffer to the pty made here.
            unsafe {
                assert_eq!(libc::write(slave, b"unread output".as_ptr().cast(), 13), 13);
                assert_eq!(libc::write(master, b"typed\n".as_ptr().cast(), 6), 6);
            }
            let mut t = [0u8; TERMIOS_SIZE];
            // SAFETY: `t` is a writable, then readable, Linux termios.
            unsafe {
                assert_eq!(tcgetattr(slave, t.as_mut_ptr() as u64), 0);
                assert_eq!(tcsetattr(slave, ioctl::TCSETSW, t.as_ptr() as u64), 0);
            }
            assert_eq!(tcsbrk(slave, ioctl::TCSBRK, 1), 0);
            let queued = || {
                let mut n = 0i32;
                // SAFETY: FIONREAD writes the int it is given.
                assert_eq!(unsafe { libc::ioctl(slave, libc::FIONREAD, &mut n) }, 0);
                n
            };
            // Linux hands typed input to the slave's side a moment later.
            let mut p = libc::pollfd { fd: slave, events: libc::POLLIN, revents: 0 };
            // SAFETY: one pollfd, as the count says.
            assert_eq!(unsafe { libc::poll(&mut p, 1, 5000) }, 1);
            assert_eq!(queued(), 6, "the typed line waits for the slave");
            // SAFETY: as above.
            assert_eq!(unsafe { tcsetattr(slave, ioctl::TCSETSF, t.as_ptr() as u64) }, 0);
            assert_eq!(queued(), 0, "TCSETSF throws queued input away");
            done.send(()).unwrap();
        });
        let waited = finished.recv_timeout(std::time::Duration::from_secs(10));
        assert!(waited.is_ok(), "a drain waited for the pty's reader");
        assert_eq!(tcxonc(slave, TCOON), 0);
        assert_eq!(tcxonc(slave, 7), -(fwe_abi::errno::EINVAL as i64));
        assert_eq!(tcflsh(slave, TCIOFLUSH), 0);
        assert_eq!(tcflsh(slave, 7), -(fwe_abi::errno::EINVAL as i64));
        let file = std::fs::File::open("/dev/null").unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
        assert_eq!(tcflsh(fd, TCIFLUSH), -(fwe_abi::errno::ENOTTY as i64));
        assert_eq!(tcsbrk(fd, ioctl::TCSBRK, 1), -(fwe_abi::errno::ENOTTY as i64));
        // SAFETY: plain host cleanup of the pty made here.
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
    }

    /// A control character Linux disables (0) is disabled on the host, not
    /// NUL, and reads back as Linux's 0; `VMIN` 0 stays a count of 0.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn a_disabled_control_character_is_the_hosts() {
        let (mut master, mut slave) = (0i32, 0i32);
        // SAFETY: valid out pointers; the rest are NULL (defaults).
        let r = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(r, 0, "openpty: {}", std::io::Error::last_os_error());
        let mut t = [0u8; TERMIOS_SIZE];
        // SAFETY: `t` is a writable Linux termios.
        assert_eq!(unsafe { tcgetattr(slave, t.as_mut_ptr() as u64) }, 0);
        t[17 + VLNEXT] = 0;
        t[17 + VMIN] = 0;
        // SAFETY: `t` is a readable Linux termios.
        assert_eq!(unsafe { tcsetattr(slave, ioctl::TCSETS, t.as_ptr() as u64) }, 0);
        // SAFETY: a zeroed termios is a valid out-parameter.
        let mut host: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: plain host call on the pty made here.
        assert_eq!(unsafe { libc::tcgetattr(slave, &mut host) }, 0);
        assert_eq!(host.c_cc[libc::VLNEXT], libc::_POSIX_VDISABLE as libc::cc_t);
        assert_eq!(host.c_cc[libc::VMIN], 0);
        let mut back = [0xaau8; TERMIOS_SIZE];
        // SAFETY: `back` is a writable Linux termios.
        assert_eq!(unsafe { tcgetattr(slave, back.as_mut_ptr() as u64) }, 0);
        assert_eq!((back[17 + VLNEXT], back[17 + VMIN]), (0, 0));
        // SAFETY: plain host cleanup of the pty made here.
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use crate::guest;
    use crate::host::tty_error;
    use fwe_abi::term::*;
    use fwe_abi::{err, errno, ioctl};

    /// `(linux_bit, host_bit)` pairs for a flag field.
    type FlagMap = &'static [(u32, u64)];

    const IFLAG: FlagMap = &[
        (IGNBRK, libc::IGNBRK),
        (BRKINT, libc::BRKINT),
        (IGNPAR, libc::IGNPAR),
        (PARMRK, libc::PARMRK),
        (INPCK, libc::INPCK),
        (ISTRIP, libc::ISTRIP),
        (INLCR, libc::INLCR),
        (IGNCR, libc::IGNCR),
        (ICRNL, libc::ICRNL),
        (IXON, libc::IXON),
        (IXANY, libc::IXANY),
        (IXOFF, libc::IXOFF),
        (IMAXBEL, libc::IMAXBEL),
        (IUTF8, libc::IUTF8),
    ];

    const OFLAG: FlagMap = &[
        (OPOST, libc::OPOST),
        (ONLCR, libc::ONLCR),
        (OCRNL, libc::OCRNL),
        (ONOCR, libc::ONOCR),
        (ONLRET, libc::ONLRET),
        (OFILL, libc::OFILL),
        (OFDEL, libc::OFDEL),
    ];

    const CFLAG: FlagMap = &[
        (CSTOPB, libc::CSTOPB),
        (CREAD, libc::CREAD),
        (PARENB, libc::PARENB),
        (PARODD, libc::PARODD),
        (HUPCL, libc::HUPCL),
        (CLOCAL, libc::CLOCAL),
    ];

    const LFLAG: FlagMap = &[
        (ISIG, libc::ISIG),
        (ICANON, libc::ICANON),
        (ECHO, libc::ECHO),
        (ECHOE, libc::ECHOE),
        (ECHOK, libc::ECHOK),
        (ECHONL, libc::ECHONL),
        (NOFLSH, libc::NOFLSH),
        (TOSTOP, libc::TOSTOP),
        (ECHOCTL, libc::ECHOCTL),
        (ECHOPRT, libc::ECHOPRT),
        (ECHOKE, libc::ECHOKE),
        (FLUSHO, libc::FLUSHO),
        (PENDIN, libc::PENDIN),
        (IEXTEN, libc::IEXTEN),
        (EXTPROC, libc::EXTPROC),
    ];

    /// `(linux_index, host_index)` pairs for the control characters.
    const CC: &[(usize, usize)] = &[
        (VINTR, libc::VINTR),
        (VQUIT, libc::VQUIT),
        (VERASE, libc::VERASE),
        (VKILL, libc::VKILL),
        (VEOF, libc::VEOF),
        (VTIME, libc::VTIME),
        (VMIN, libc::VMIN),
        (VSTART, libc::VSTART),
        (VSTOP, libc::VSTOP),
        (VSUSP, libc::VSUSP),
        (VEOL, libc::VEOL),
        (VREPRINT, libc::VREPRINT),
        (VDISCARD, libc::VDISCARD),
        (VWERASE, libc::VWERASE),
        (VLNEXT, libc::VLNEXT),
        (VEOL2, libc::VEOL2),
    ];

    /// Whether Linux's control character slot `l` holds a character (not a
    /// count, as `VMIN` and `VTIME` do).
    fn is_character(l: usize) -> bool {
        l != VMIN && l != VTIME
    }

    /// Control character slot `l`'s host value `v` as Linux has it: macOS's
    /// disabled value is Linux's 0.
    pub(super) fn linux_cc(l: usize, v: libc::cc_t) -> u8 {
        if is_character(l) && v == libc::_POSIX_VDISABLE as libc::cc_t { 0 } else { v }
    }

    /// Linux's control character `v` of slot `l` as the host has it:
    /// Linux's 0 is disabled, not NUL.
    pub(super) fn host_cc(l: usize, v: u8) -> libc::cc_t {
        if is_character(l) && v == 0 { libc::_POSIX_VDISABLE as libc::cc_t } else { v }
    }

    fn l2h(v: u32, map: FlagMap) -> libc::tcflag_t {
        let mut out: libc::tcflag_t = 0;
        for &(l, h) in map {
            if v & l != 0 {
                out |= h;
            }
        }
        out
    }

    fn h2l(v: libc::tcflag_t, map: FlagMap) -> u32 {
        let mut out: u32 = 0;
        for &(l, h) in map {
            if v & h != 0 {
                out |= l;
            }
        }
        out
    }

    fn csize_l2h(cflag: u32) -> libc::tcflag_t {
        match cflag & CSIZE {
            CS5 => libc::CS5,
            CS6 => libc::CS6,
            CS7 => libc::CS7,
            _ => libc::CS8,
        }
    }

    fn csize_h2l(cflag: libc::tcflag_t) -> u32 {
        let c = cflag & libc::CSIZE;
        if c == libc::CS5 {
            CS5
        } else if c == libc::CS6 {
            CS6
        } else if c == libc::CS7 {
            CS7
        } else {
            CS8
        }
    }

    pub unsafe fn tcgetattr(fd: i32, arg: u64) -> i64 {
        let out = match linux_termios(fd) {
            Ok(out) => out,
            Err(e) => return e,
        };
        guest!(crate::uaccess::write_from(arg, &out));
        0
    }

    /// `TCGETA`: the old `struct termio` (16-bit flags, eight control
    /// characters) of the terminal's settings.
    pub unsafe fn tcgeta(fd: i32, arg: u64) -> i64 {
        let t = match linux_termios(fd) {
            Ok(t) => t,
            Err(e) => return e,
        };
        let mut out = [0u8; 18];
        for i in 0..4 {
            out[i * 2..i * 2 + 2].copy_from_slice(&t[i * 4..i * 4 + 2]);
        }
        // c_line, then the first eight control characters.
        out[8..17].copy_from_slice(&t[16..25]);
        guest!(crate::uaccess::write_from(arg, &out));
        0
    }

    /// The terminal's settings as a Linux `termios`.
    fn linux_termios(fd: i32) -> Result<[u8; TERMIOS_SIZE], i64> {
        // SAFETY: a zeroed termios is a valid out-parameter.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: plain host call.
        if unsafe { libc::tcgetattr(fd, &mut t) } < 0 {
            return Err(tty_error());
        }
        let iflag = h2l(t.c_iflag, IFLAG);
        let oflag = h2l(t.c_oflag, OFLAG);
        let cflag = h2l(t.c_cflag, CFLAG) | csize_h2l(t.c_cflag) | B38400;
        let lflag = h2l(t.c_lflag, LFLAG);
        let mut cc = [0u8; NCCS];
        for &(l, h) in CC {
            cc[l] = linux_cc(l, t.c_cc[h]);
        }
        let mut out = [0u8; TERMIOS_SIZE];
        for (i, flag) in [iflag, oflag, cflag, lflag].into_iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&flag.to_ne_bytes());
        }
        // c_line (out[16]) stays 0.
        out[17..17 + NCCS].copy_from_slice(&cc);
        Ok(out)
    }

    /// Whether `fd` is a pty: a master (of `/dev/ptmx`'s device major) or
    /// a slave (a `ttys` device).
    fn is_pty(fd: i32) -> bool {
        static PTMX_MAJOR: std::sync::OnceLock<Option<i32>> = std::sync::OnceLock::new();
        // SAFETY: a zeroed stat is valid to be written.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat writes the stat it is given.
        if unsafe { libc::fstat(fd, &mut st) } < 0 || st.st_mode & libc::S_IFMT != libc::S_IFCHR {
            return false;
        }
        let ptmx = *PTMX_MAJOR.get_or_init(|| {
            // SAFETY: as above.
            let mut p: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: a NUL-terminated path and a stat to write.
            (unsafe { libc::stat(c"/dev/ptmx".as_ptr(), &mut p) } == 0)
                .then(|| libc::major(p.st_rdev))
        });
        if ptmx == Some(libc::major(st.st_rdev)) {
            return true;
        }
        let mut name = [0 as libc::c_char; 128];
        // SAFETY: ttyname_r writes at most the buffer's length.
        if unsafe { libc::ttyname_r(fd, name.as_mut_ptr(), name.len()) } != 0 {
            return false;
        }
        // SAFETY: ttyname_r wrote a NUL-terminated name.
        let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
        name.to_bytes().starts_with(b"/dev/ttys")
    }

    /// Whether `fd` is a terminal, as `tty_error` tells it if not.
    fn terminal(fd: i32) -> Result<(), i64> {
        // SAFETY: a zeroed termios is valid to be written.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: tcgetattr writes the termios it is given.
        if unsafe { libc::tcgetattr(fd, &mut t) } < 0 { Err(tty_error()) } else { Ok(()) }
    }

    pub fn tcsbrk(fd: i32, req: u64, arg: u64) -> i64 {
        if let Err(e) = terminal(fd) {
            return e;
        }
        // A pty drains at once and takes a break as nothing, as Linux's.
        if is_pty(fd) {
            return 0;
        }
        let r = if req == ioctl::TCSBRK && arg != 0 {
            // SAFETY: a descriptor.
            unsafe { libc::tcdrain(fd) }
        } else {
            // SAFETY: a descriptor.
            unsafe { libc::tcsendbreak(fd, 0) }
        };
        if r < 0 { tty_error() } else { 0 }
    }

    pub fn tcxonc(fd: i32, arg: u64) -> i64 {
        let action = match arg {
            TCOOFF => libc::TCOOFF,
            TCOON => libc::TCOON,
            TCIOFF => libc::TCIOFF,
            TCION => libc::TCION,
            _ => return err(errno::EINVAL),
        };
        // SAFETY: a descriptor and an action.
        if unsafe { libc::tcflow(fd, action) } < 0 { tty_error() } else { 0 }
    }

    pub fn tcflsh(fd: i32, arg: u64) -> i64 {
        let queue = match arg {
            TCIFLUSH => libc::TCIFLUSH,
            TCOFLUSH => libc::TCOFLUSH,
            TCIOFLUSH => libc::TCIOFLUSH,
            _ => return err(errno::EINVAL),
        };
        // SAFETY: a descriptor and a queue.
        if unsafe { libc::tcflush(fd, queue) } < 0 { tty_error() } else { 0 }
    }

    pub unsafe fn tcsetattr(fd: i32, action: u64, arg: u64) -> i64 {
        // A pty drains at once, as Linux's: what `TCSETSF` adds to
        // `TCSETS` there is only the input thrown away.
        let pty = action != ioctl::TCSETS && is_pty(fd);
        let act = match action {
            ioctl::TCSETS => libc::TCSANOW,
            ioctl::TCSETSW if pty => libc::TCSANOW,
            ioctl::TCSETSW => libc::TCSADRAIN,
            ioctl::TCSETSF if pty => {
                // SAFETY: a descriptor and a queue.
                if unsafe { libc::tcflush(fd, libc::TCIFLUSH) } < 0 {
                    return tty_error();
                }
                libc::TCSANOW
            }
            ioctl::TCSETSF => libc::TCSAFLUSH,
            _ => return err(errno::EINVAL),
        };
        let raw: [u8; TERMIOS_SIZE] = guest!(crate::uaccess::read(arg));
        let word = |i: usize| u32::from_ne_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap());
        let (iflag, oflag, cflag, lflag) = (word(0), word(1), word(2), word(3));
        // SAFETY: a zeroed termios is a valid starting point.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        t.c_iflag = l2h(iflag, IFLAG);
        t.c_oflag = l2h(oflag, OFLAG);
        t.c_cflag = l2h(cflag, CFLAG) | csize_l2h(cflag);
        t.c_lflag = l2h(lflag, LFLAG);
        for &(l, h) in CC {
            t.c_cc[h] = host_cc(l, raw[17 + l]);
        }
        // The characters Linux has none of (the status key, Ctrl-T, and the
        // delayed suspend, Ctrl-Y) disabled, as on Linux: 0 would be NUL.
        t.c_cc[libc::VSTATUS] = libc::_POSIX_VDISABLE as libc::cc_t;
        t.c_cc[libc::VDSUSP] = libc::_POSIX_VDISABLE as libc::cc_t;
        t.c_ispeed = 38400;
        t.c_ospeed = 38400;
        // SAFETY: `t` is a fully initialized termios.
        if unsafe { libc::tcsetattr(fd, act, &t) } < 0 {
            return tty_error();
        }
        0
    }
}
