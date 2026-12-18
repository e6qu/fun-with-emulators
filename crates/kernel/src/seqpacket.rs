//! `SOCK_SEQPACKET` Unix sockets, which macOS lacks: each is a Unix stream
//! socket (a socketpair's end, or one made with `socket`, to bind, listen,
//! connect and accept with), marked ([`crate::fdmarks::Mark::SeqPacket`]),
//! whose messages are framed on the stream: a 4-byte length, then the
//! message. A send writes a whole frame or none (its descriptors passed
//! with the first byte); a receive takes one, cut to the buffer
//! (`MSG_TRUNC`), the rest of it dropped, as Linux keeps message
//! boundaries. Everything else is the stream's own: a peer that has gone
//! reads end-of-file, a send to it fails with `EPIPE`, and `poll` and
//! `epoll` see both.
//!
//! - The socket's buffers are made big enough for two of the largest
//!   messages, and their size, which any process can read back, marks it,
//!   so one received with `SCM_RIGHTS` is known for what it is ([`adopt`]).
//! - A message is sent, or taken, under the socket's lock for that
//!   direction: a mutex for the threads of a process, and between
//!   processes that share the socket a lock in memory every fwe process
//!   maps ([`Exclusive`]), so that no two interleave or split a frame.
//!   The locks are held only while a frame goes: a receive waits for one
//!   to be there, and a send for room for its frame, holding neither, and
//!   a nonblocking call waits out a taker's lock, as Linux's does its
//!   socket's. `EAGAIN` says only that there is no message, or no room,
//!   which a program waiting for epoll's next edge relies on.

use crate::fdmarks::{self, Mark};
use crate::host::{self, last_error};
use fwe_abi::{err, errno};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// The length a frame starts with.
const HEADER: usize = 4;

/// The largest message, as Linux's default socket buffer bounds one.
const MAX: usize = 212_992;

/// The size of a seqpacket socket's buffers: room for two whole frames,
/// and an odd number no one else asks for, which marks the socket.
const BUFFER: i32 = 2 * (HEADER + MAX) as i32 + 1;

/// Whether `fd` is a `SOCK_SEQPACKET` socket of fwe's.
pub fn is(fd: i32) -> bool {
    fdmarks::any_marks() && fdmarks::marked_if(fd, |m| *m == Mark::SeqPacket).is_some()
}

fn sockopt(fd: i32, opt: i32) -> i32 {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: valid out-parameters.
    unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, opt, (&mut v as *mut libc::c_int).cast(), &mut len)
    };
    v
}

fn set_sockopt(fd: i32, opt: i32, v: i32) {
    // SAFETY: a valid in-parameter.
    unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, opt, (&v as *const i32).cast(), 4);
    }
}

/// Make stream socket `fd` a `SOCK_SEQPACKET` one: mark it and size its
/// buffers.
pub fn make(fd: i32) {
    set_sockopt(fd, libc::SO_SNDBUF, BUFFER);
    set_sockopt(fd, libc::SO_RCVBUF, BUFFER);
    fdmarks::mark(fd, Mark::SeqPacket);
}

/// A descriptor received with `SCM_RIGHTS`: if it is a `SOCK_SEQPACKET`
/// socket of fwe's (its buffers say so), mark it here too.
pub fn adopt(fd: i32) {
    if sockopt(fd, libc::SO_TYPE) == libc::SOCK_STREAM && sockopt(fd, libc::SO_RCVBUF) == BUFFER {
        fdmarks::mark(fd, Mark::SeqPacket);
    }
}

/// Each socket's lock (by inode), which a thread holds while it takes a
/// whole message, or sends one.
// fork: held across a fork by `seqpacket::hold`.
static LOCKS: Mutex<BTreeMap<u64, Arc<Mutex<()>>>> = Mutex::new(BTreeMap::new());

/// Run a host `fork` (see [`crate::fork_locked`]) with the table of locks
/// held; in the child, the sockets' locks are new: one a thread of the
/// parent held (blocked in a receive, say) has no holder there.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub(crate) fn hold(fork: impl FnOnce() -> libc::pid_t) -> libc::pid_t {
    let mut locks = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    let pid = fork();
    if pid == 0 {
        locks.clear();
    }
    pid
}

/// Which way a lock is for.
#[derive(Clone, Copy)]
enum Way {
    Receive = 0,
    Send = 1,
}

/// Sockets being sent or received on at once, between processes
/// ([`crate::keylock`]).
const LOCK_SLOTS: usize = 256;
/// The lock table's size ([`crate::procstore::Area::SeqPacketLocks`]).
pub(crate) const LOCK_BYTES: usize = crate::keylock::bytes(LOCK_SLOTS);

/// A socket's lock for one way held between processes: its key (the
/// socket's inode, the way) in the table every fwe process maps (the
/// threads of one take the mutex first). Released when dropped.
struct Exclusive {
    _held: crate::keylock::Held,
}

impl Exclusive {
    /// Take the lock of socket `fd` for `way`, waiting for it: `EINTR` if
    /// a signal came first.
    fn take(fd: i32, way: Way) -> Result<Exclusive, i32> {
        let key = (inode(fd), way as u64);
        let held = crate::keylock::lock(crate::procstore::Area::SeqPacketLocks, key, true)?;
        Ok(Exclusive { _held: held })
    }
}

/// The inode number of socket `fd`, which names it to every process.
#[allow(clippy::unnecessary_cast)] // `ino_t` differs by host
fn inode(fd: i32) -> u64 {
    // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-parameter.
    unsafe { libc::fstat(fd, &mut st) };
    st.st_ino as u64
}

fn lock_of(fd: i32) -> Arc<Mutex<()>> {
    // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-parameter.
    unsafe { libc::fstat(fd, &mut st) };
    let mut locks = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    // Those of sockets no thread is using go.
    locks.retain(|_, l| Arc::strong_count(l) > 1);
    locks.entry(st.st_ino as u64).or_default().clone()
}

fn nonblocking(fd: i32, host_flags: i32) -> bool {
    // SAFETY: plain host call.
    host_flags & libc::MSG_DONTWAIT != 0
        || unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_NONBLOCK != 0
}

/// How long a blocking send waits before it looks again for room for its
/// whole frame, while there is room for some of it.
const ROOM_NAP_NS: i64 = 200_000;

/// Wait until `fd` is ready for `events`; `Err` when a signal for the
/// guest came first, however soon ([`crate::thread::wait_ready`]).
fn wait(fd: i32, events: i16) -> Result<(), ()> {
    let mut p = [libc::pollfd { fd, events, revents: 0 }];
    crate::thread::wait_ready(&mut p, -1).map(|_| ()).map_err(|_| ())
}

/// Whether the peer of `fd` has room for `need` more bytes now: what
/// `POLLOUT` says with the low-water mark at `need`.
fn has_room(fd: i32, need: usize) -> bool {
    let old = sockopt(fd, libc::SO_SNDLOWAT);
    set_sockopt(fd, libc::SO_SNDLOWAT, need as i32);
    let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
    // SAFETY: one valid pollfd; no wait.
    unsafe { libc::poll(&mut p, 1, 0) };
    set_sockopt(fd, libc::SO_SNDLOWAT, old.max(1));
    p.revents & (libc::POLLOUT | libc::POLLHUP | libc::POLLERR) != 0
}

/// Send one message, the bytes of `iov` (host buffers, checked), with the
/// host control data `control` (its descriptors), as Linux's `sendmsg` on a
/// `SOCK_SEQPACKET` socket: whole, or not at all. Returns the message's
/// length, or a raw Linux error.
pub fn send(
    fd: i32,
    iov: &[libc::iovec],
    control: (*mut libc::c_void, usize),
    host_flags: i32,
) -> i64 {
    let len: usize = iov.iter().map(|v| v.iov_len).sum();
    if len > MAX {
        return err(errno::EMSGSIZE);
    }
    let nonblock = nonblocking(fd, host_flags);
    let lock = lock_of(fd);
    let total = HEADER + len;
    let (_held, _between) = loop {
        let held = lock.lock().unwrap_or_else(|e| e.into_inner());
        let between = match Exclusive::take(fd, Way::Send) {
            Ok(x) => x,
            Err(e) => return err(e),
        };
        // (`has_room` sets the socket's low-water mark: only under the
        // lock.)
        if has_room(fd, total) {
            break (held, between);
        }
        if nonblock {
            return err(errno::EAGAIN);
        }
        drop((between, held));
        // Waited for holding nothing. With room for some of the frame, the
        // reader is draining: looked at again soon; with none, waited for.
        let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        // SAFETY: one valid pollfd; no wait.
        if unsafe { libc::poll(&mut p, 1, 0) } > 0 {
            if crate::thread::wait_ends() {
                return err(errno::EINTR);
            }
            crate::thread::nap_ns(ROOM_NAP_NS);
        } else if wait(fd, libc::POLLOUT).is_err() {
            return err(errno::EINTR);
        }
    };
    let header = (len as u32).to_le_bytes();
    let mut frame = vec![libc::iovec { iov_base: header.as_ptr() as *mut _, iov_len: HEADER }];
    frame.extend_from_slice(iov);
    // The first part sent: all of the frame, but for an injected short
    // send ([`crate::inject::short`]).
    let cut = crate::inject::short(total);
    let mut part = if cut < total { part_of(&frame, 0, cut) } else { Vec::new() };
    let first = if cut < total { &mut part } else { &mut frame };
    // SAFETY: zeroed bytes are a valid `msghdr`, filled in below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = first.as_mut_ptr();
    msg.msg_iovlen = first.len() as _;
    msg.msg_control = control.0;
    msg.msg_controllen = control.1 as _;
    // SAFETY: the message references the header and the caller's buffers.
    let mut sent = unsafe { libc::sendmsg(fd, &msg, host_flags) };
    if sent < 0 {
        return last_error();
    }
    // A frame is never left half sent: the rest goes, waiting for room
    // (there was room for all of it: none is left but when the host sent
    // less than it had room for).
    while (sent as usize) < total {
        let rest = part_of(&frame, sent as usize, crate::inject::short(total - sent as usize));
        let r = if crate::inject::failed(true) {
            -1
        } else {
            // SAFETY: the rest of the same buffers.
            unsafe { libc::writev(fd, rest.as_ptr(), rest.len() as i32) }
        };
        if r < 0 {
            match host::last_errno().raw() {
                libc::EINTR => continue,
                libc::EAGAIN => {
                    let _ = wait(fd, libc::POLLOUT);
                    continue;
                }
                _ => return last_error(),
            }
        }
        sent += r;
    }
    len as i64
}

/// The `len` bytes of `frame`'s buffers from byte `skip` on, as buffers.
fn part_of(frame: &[libc::iovec], mut skip: usize, mut len: usize) -> Vec<libc::iovec> {
    let mut part = Vec::with_capacity(frame.len());
    for v in frame {
        if len == 0 {
            break;
        }
        if skip >= v.iov_len {
            skip -= v.iov_len;
            continue;
        }
        let n = (v.iov_len - skip).min(len);
        part.push(libc::iovec {
            // SAFETY: within the buffer.
            iov_base: unsafe { v.iov_base.cast::<u8>().add(skip) }.cast(),
            iov_len: n,
        });
        len -= n;
        skip = 0;
    }
    part
}

/// Read `buf.len()` bytes from `fd`, or with `peek` look at them, the host
/// control data that comes with the first into `control`. `committed`
/// says a frame is begun, so neither an interruption nor a lull ends the
/// read. Returns how many bytes there were (fewer at end-of-file), the
/// control length and flags, or the host errno.
fn read_exact(
    fd: i32,
    buf: &mut [u8],
    control: (*mut libc::c_void, usize),
    peek: bool,
    committed: bool,
) -> Result<(usize, usize, i32), host::HostErrno> {
    let mut got = 0;
    let (mut clen, mut cflags) = (0, 0);
    while got < buf.len() {
        // A peek sees what is there from the start each time.
        let at = if peek { 0 } else { got };
        // (A read cut short, now and then injected, takes less.)
        let want = if peek { buf.len() } else { crate::inject::short(buf.len() - at) };
        let mut v = libc::iovec {
            // SAFETY: within `buf`.
            iov_base: unsafe { buf.as_mut_ptr().add(at) }.cast(),
            iov_len: want,
        };
        // SAFETY: zeroed bytes are a valid `msghdr`, filled in below.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut v;
        msg.msg_iovlen = 1;
        if got == 0 && !control.0.is_null() {
            msg.msg_control = control.0;
            msg.msg_controllen = control.1 as _;
        }
        let flags = libc::MSG_WAITALL | if peek { libc::MSG_PEEK } else { 0 };
        let begun = got > 0 || committed;
        // A frame begun is read on through a signal's interruption, now
        // and then injected.
        let r = if begun && crate::inject::failed(true) {
            -1
        } else {
            // SAFETY: a valid message header and buffers.
            unsafe { libc::recvmsg(fd, &mut msg, flags) }
        };
        if r < 0 {
            let e = host::last_errno();
            if begun && e.is(libc::EINTR) {
                continue;
            }
            if begun && e.is(libc::EAGAIN) {
                // The rest of a frame begun is on its way.
                let _ = wait(fd, libc::POLLIN);
                continue;
            }
            return Err(e);
        }
        if got == 0 && msg.msg_controllen != 0 {
            (clen, cflags) = (msg.msg_controllen as usize, msg.msg_flags);
        }
        if r == 0 {
            break;
        }
        if !peek {
            got += r as usize;
            continue;
        }
        got = r as usize;
        if got < buf.len() && wait(fd, libc::POLLIN).is_err() && !committed {
            // Not all of it is there yet, and a signal came first.
            return Err(host::HostErrno::new(libc::EINTR));
        }
    }
    Ok((got, clen, cflags))
}

/// What [`recv`] took: the bytes given (or the message's length, with
/// `MSG_TRUNC`), and the control length and host message flags for the
/// guest's `msghdr`; or the end of the stream (`end`: the peer gone, no
/// message, which carries no credentials).
pub struct Received {
    pub result: i64,
    pub controllen: usize,
    pub flags: i32,
    pub end: bool,
}

/// Take one message into `iov` (host buffers, checked), its descriptors
/// into host control buffer `control`, as Linux's `recvmsg` on a
/// `SOCK_SEQPACKET` socket. `linux_flags` are the guest's (`MSG_PEEK`,
/// `MSG_TRUNC`, `MSG_DONTWAIT`).
pub fn recv(
    fd: i32,
    iov: &[libc::iovec],
    control: (*mut libc::c_void, usize),
    linux_flags: u64,
    host_flags: i32,
) -> Received {
    use fwe_abi::socket::{MSG_PEEK, MSG_TRUNC};
    let fail = |e: i64| Received { result: e, controllen: 0, flags: 0, end: false };
    let eof = || Received { result: 0, controllen: 0, flags: 0, end: true };
    let as_err = |e: host::HostErrno| fail(err(e.linux()));
    let peek = linux_flags & MSG_PEEK != 0;
    let nonblock = nonblocking(fd, host_flags);
    let lock = lock_of(fd);
    let mut header = [0u8; HEADER];
    let (_held, _between) = loop {
        // A blocking receive waits for something to take holding nothing.
        if !nonblock && wait(fd, libc::POLLIN).is_err() {
            return fail(err(errno::EINTR));
        }
        let held = lock.lock().unwrap_or_else(|e| e.into_inner());
        let between = match Exclusive::take(fd, Way::Receive) {
            Ok(x) => x,
            Err(e) => return fail(err(e)),
        };
        // SAFETY: a valid buffer.
        let n = unsafe {
            libc::recv(fd, header.as_mut_ptr().cast(), HEADER, libc::MSG_PEEK | libc::MSG_DONTWAIT)
        };
        if n < 0 {
            if !nonblock && host::last_errno().is(libc::EAGAIN) {
                // Another receiver took what there was.
                continue;
            }
            return fail(last_error());
        }
        if n == 0 {
            return eof();
        }
        if nonblock {
            // Only a whole frame is a message to take now. (A blocking
            // receive takes one begun: its sender is sending the rest.)
            let mut ready: libc::c_int = 0;
            // SAFETY: a valid out-parameter.
            unsafe { libc::ioctl(fd, libc::FIONREAD, &mut ready) };
            let len = u32::from_le_bytes(header) as usize;
            if len <= MAX && ((n as usize) < HEADER || (ready as usize) < HEADER + len) {
                return fail(err(errno::EAGAIN));
            }
        }
        break (held, between);
    };
    // The frame's length (and the descriptors sent with it).
    let (len, controllen, cflags) = match read_exact(fd, &mut header, control, peek, false) {
        Ok((n, ..)) if n < HEADER => return eof(),
        Ok((_, cl, cf)) => (u32::from_le_bytes(header) as usize, cl, cf),
        Err(e) => return as_err(e),
    };
    if len > MAX {
        // Not a frame of fwe's: what the stream holds cannot be read as
        // messages.
        return fail(err(errno::EIO));
    }
    let body: Vec<u8> = if peek {
        let mut whole = vec![0u8; HEADER + len];
        match read_exact(fd, &mut whole, (std::ptr::null_mut(), 0), true, false) {
            Ok((n, ..)) => whole.truncate(n),
            Err(e) => return as_err(e),
        }
        whole.split_off(HEADER.min(whole.len()))
    } else {
        let mut b = vec![0u8; len];
        match read_exact(fd, &mut b, (std::ptr::null_mut(), 0), false, true) {
            Ok((n, ..)) => b.truncate(n),
            Err(e) => return as_err(e),
        }
        b
    };
    // Into the caller's buffers, as much as fits.
    let mut at = 0;
    for v in iov {
        if at >= body.len() {
            break;
        }
        let n = v.iov_len.min(body.len() - at);
        if crate::uaccess::write_host(v.iov_base as u64, &body[at..at + n]).is_err() {
            return fail(err(errno::EFAULT));
        }
        at += n;
    }
    let truncated = at < len;
    let mut flags = cflags & libc::MSG_CTRUNC;
    if truncated {
        flags |= libc::MSG_TRUNC;
    }
    let result = if truncated && linux_flags & MSG_TRUNC != 0 { len } else { at };
    Received { result: result as i64, controllen, flags, end: false }
}

/// `read`/`readv` of a `SOCK_SEQPACKET` socket: one message.
pub fn read(fd: i32, iov: &[libc::iovec]) -> i64 {
    recv(fd, iov, (std::ptr::null_mut(), 0), 0, 0).result
}

/// `write`/`writev` of a `SOCK_SEQPACKET` socket: one message.
pub fn write(fd: i32, iov: &[libc::iovec]) -> i64 {
    send(fd, iov, (std::ptr::null_mut(), 0), 0)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// A seqpacket pair of fwe's, the second end nonblocking if asked.
    fn pair(nonblocking: bool) -> (i32, i32) {
        let mut sv = [0; 2];
        // SAFETY: a valid out-parameter.
        let made =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) };
        assert_eq!(made, 0);
        make(sv[0]);
        make(sv[1]);
        if nonblocking {
            // SAFETY: plain host calls on a descriptor of this test's.
            unsafe {
                libc::fcntl(
                    sv[1],
                    libc::F_SETFL,
                    libc::fcntl(sv[1], libc::F_GETFL) | libc::O_NONBLOCK,
                )
            };
        }
        (sv[0], sv[1])
    }

    fn close(fds: (i32, i32)) {
        // SAFETY: descriptors of this test's.
        unsafe {
            libc::close(fds.0);
            libc::close(fds.1);
        }
    }

    /// Receive into a buffer of `n` bytes: the result and the bytes.
    fn receive(fd: i32, n: usize) -> (i64, Vec<u8>) {
        let mut buf = vec![0u8; n];
        let iov = [libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: n }];
        let r = read(fd, &iov);
        buf.truncate(r.max(0) as usize);
        (r, buf)
    }

    /// A nonblocking receive that finds the socket's lock held, with a
    /// message there, waits for the lock and takes the message: `EAGAIN`
    /// would leave a program waiting for an epoll edge that has come.
    #[test]
    fn a_nonblocking_receive_waits_out_a_held_lock() {
        let (a, b) = pair(true);
        let msg = [libc::iovec { iov_base: b"hello".as_ptr() as *mut _, iov_len: 5 }];
        assert_eq!(write(a, &msg), 5);
        let held = Exclusive::take(b, Way::Receive).unwrap();
        let (tx, rx) = mpsc::channel();
        let t = std::thread::spawn(move || tx.send(receive(b, 16)).unwrap());
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err(), "taken under a held lock");
        drop(held);
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), (5, b"hello".to_vec()));
        t.join().unwrap();
        // With nothing there, `EAGAIN` at once.
        assert_eq!(receive(b, 16).0, err(errno::EAGAIN));
        close((a, b));
    }

    /// A blocking receive waiting for a message holds no lock: another
    /// taker gets the lock meanwhile, and the message, once sent, reaches
    /// the waiter.
    #[test]
    fn a_receive_waiting_for_a_message_holds_no_lock() {
        let (a, b) = pair(false);
        let (tx, rx) = mpsc::channel();
        let t = std::thread::spawn(move || tx.send(receive(b, 16)).unwrap());
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err(), "a message from nowhere");
        let (taken_tx, taken) = mpsc::channel();
        let taker = std::thread::spawn(move || {
            let x = Exclusive::take(b, Way::Receive).map(drop);
            taken_tx.send(x).unwrap();
        });
        assert_eq!(taken.recv_timeout(Duration::from_secs(5)).unwrap(), Ok(()));
        taker.join().unwrap();
        let msg = [libc::iovec { iov_base: b"there".as_ptr() as *mut _, iov_len: 5 }];
        assert_eq!(write(a, &msg), 5);
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), (5, b"there".to_vec()));
        t.join().unwrap();
        close((a, b));
    }
}
