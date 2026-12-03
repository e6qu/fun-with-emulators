//! Connections from the Mac to a port the initial namespace's rules
//! translate: a container's published port as Podman makes one, by DNAT.
//!
//! A program on the Mac is, as Linux sees it, a process of the guest's
//! initial namespace, and its connection to a published port goes where
//! that namespace's rules send it ([`crate::netns::inbound`]). It reaches
//! fwe only through a socket of the initial namespace listening on the
//! port (the Mac's own): Podman binds and listens on each port it
//! publishes, and its conmon holds the socket while the container runs.
//! On Linux a connection the rules translate never comes to that socket.
//!
//! So a process holding a listening TCP socket of the initial namespace
//! whose port the rules translate, as it listens ([`listening`]) or as it
//! starts with one ([`inherited`]), has a thread of fwe's, `fwe-forward`,
//! take each connection that comes to it: one the rules translate is
//! relayed from a socket of fwe's connected where they send it, its path
//! recorded so the far side sees the address the rules give it; one they
//! do not translate is refused. A fork child, which holds the sockets
//! too, forwards them as well (conmon runs on as its own fork child).

use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};

/// The kqueue the forwarding thread waits on (-1 until it starts, and in
/// a fork child until it starts there).
static KQ: AtomicI32 = AtomicI32::new(-1);

/// The listening sockets forwarded.
static LISTENERS: Mutex<Vec<i32>> = Mutex::new(Vec::new());

/// Whether any is (most processes forward none, and a close passes by).
static ANY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The host address socket `fd` is at, or its peer's (`peer`).
fn address(fd: i32, peer: bool) -> Option<Vec<u8>> {
    let mut hb = [0u8; 128];
    let mut hl = hb.len() as libc::socklen_t;
    // SAFETY: valid out-parameters.
    let r = unsafe {
        if peer {
            libc::getpeername(fd, hb.as_mut_ptr().cast(), &mut hl)
        } else {
            libc::getsockname(fd, hb.as_mut_ptr().cast(), &mut hl)
        }
    };
    (r == 0).then(|| hb[..hl as usize].to_vec())
}

fn opt(fd: i32, name: libc::c_int) -> Option<libc::c_int> {
    let mut v: libc::c_int = 0;
    let mut l = 4 as libc::socklen_t;
    // SAFETY: valid out-parameters.
    let r = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, name, (&mut v as *mut i32).cast(), &mut l)
    };
    (r == 0).then_some(v)
}

/// Socket `fd` listens (the guest's `listen` succeeded): forward it if it
/// is a TCP socket of the initial namespace whose port its rules
/// translate.
pub fn listening(fd: i32) {
    if crate::netns::current().is_none() && crate::nftables::any(b"") && covered(fd) {
        add(fd);
    }
}

/// The process starts (an `execve`): forward each listening socket it
/// holds that [`listening`] would.
pub fn inherited() {
    if !crate::nftables::any(b"") {
        return;
    }
    for fd in crate::fdtable::open_fds() {
        if opt(fd, libc::SO_ACCEPTCONN) == Some(1) && crate::netns::of(fd).is_none() && covered(fd)
        {
            add(fd);
        }
    }
}

/// Whether `fd` is a TCP socket whose port the initial namespace's rules
/// translate.
fn covered(fd: i32) -> bool {
    opt(fd, libc::SO_TYPE) == Some(libc::SOCK_STREAM)
        && address(fd, false).is_some_and(|a| crate::netns::translated(&a))
}

/// Descriptor `fd` was closed: it is forwarded no more.
pub fn closed(fd: i32) {
    if !ANY.load(SeqCst) {
        return;
    }
    let mut l = LISTENERS.lock().unwrap_or_else(|e| e.into_inner());
    if !l.is_empty() {
        l.retain(|&x| x != fd);
    }
}

/// A fork child, which holds its parent's listening sockets: it forwards
/// them too, with a thread of its own.
pub fn forked_child() {
    KQ.store(-1, SeqCst);
    let held: Vec<i32> = LISTENERS.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect();
    for fd in held {
        add(fd);
    }
}

/// Forward listening socket `fd`, starting the thread if it has not.
fn add(fd: i32) {
    let mut l = LISTENERS.lock().unwrap_or_else(|e| e.into_inner());
    if l.contains(&fd) {
        return;
    }
    let mut kq = KQ.load(SeqCst);
    if kq < 0 {
        // SAFETY: a new kqueue, moved into the reserved range.
        let Ok(made) = crate::fdtable::reserve(unsafe { libc::kqueue() }) else { return };
        // Signals are for the guest's threads, never this one.
        let started = crate::host::with_signals_blocked(|| {
            std::thread::Builder::new().name("fwe-forward".into()).spawn(move || forwarder(made))
        });
        if started.is_err() {
            // SAFETY: the kqueue made above, unused.
            unsafe { libc::close(made) };
            return;
        }
        KQ.store(made, SeqCst);
        kq = made;
    }
    let change = libc::kevent {
        ident: fd as libc::uintptr_t,
        filter: libc::EVFILT_READ,
        flags: libc::EV_ADD,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    // SAFETY: one change, no events asked for.
    if unsafe { libc::kevent(kq, &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) } == 0 {
        l.push(fd);
        ANY.store(true, SeqCst);
        if crate::trace::file().is_some() {
            crate::trace::note_to_file(&format!(
                "listening socket {fd}: its connections forwarded"
            ));
        }
    }
}

/// The forwarding thread: takes each connection to a forwarded socket.
fn forwarder(kq: i32) {
    loop {
        // SAFETY: zeroed bytes are a valid `kevent`.
        let mut ev: [libc::kevent; 8] = unsafe { std::mem::zeroed() };
        // SAFETY: room for 8 events, no timeout.
        let n =
            unsafe { libc::kevent(kq, std::ptr::null(), 0, ev.as_mut_ptr(), 8, std::ptr::null()) };
        if n < 0 {
            if crate::host::last_errno().is(libc::EINTR) {
                continue;
            }
            return;
        }
        for e in &ev[..n as usize] {
            let fd = e.ident as i32;
            if !LISTENERS.lock().unwrap_or_else(|e| e.into_inner()).contains(&fd) {
                continue;
            }
            // (Another process holding the socket can take the connection
            // first: this waits for the next one then.)
            // SAFETY: plain host call; no address asked for.
            let c = unsafe { libc::accept(fd, std::ptr::null_mut(), std::ptr::null_mut()) };
            let Ok(c) = crate::fdtable::reserve(c) else { continue };
            let started = crate::host::with_signals_blocked(|| {
                std::thread::Builder::new().name("fwe-forward".into()).spawn(move || relay(c))
            });
            if started.is_err() {
                // SAFETY: the connection accepted above.
                unsafe { libc::close(c) };
            }
        }
    }
}

/// Relay connection `c`, from the Mac, to where the rules send it; one
/// they do not translate is refused (closed).
fn relay(c: i32) {
    let close = |fd: i32| {
        // SAFETY: a descriptor of this relay's.
        unsafe { libc::close(fd) };
    };
    let (Some(local), Some(peer)) = (address(c, false), address(c, true)) else {
        return close(c);
    };
    let Ok(Some(t)) = crate::netns::inbound(&local, &peer) else { return close(c) };
    let v6 = t.len == 28;
    let fam = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    // SAFETY: plain host call.
    let Ok(s) = crate::fdtable::reserve(unsafe { libc::socket(fam, libc::SOCK_STREAM, 0) }) else {
        return close(c);
    };
    let (from, len) = crate::netns::host_address(v6, true);
    // SAFETY: valid addresses of the lengths given, on sockets of this relay's.
    let ok = unsafe {
        libc::bind(s, from.as_ptr().cast(), len as libc::socklen_t) == 0
            && libc::connect(s, t.to.as_ptr().cast(), t.len as libc::socklen_t) == 0
    };
    let own = address(s, false).map(|a| u16::from_be_bytes([a[2], a[3]]));
    let (true, Some(own)) = (ok, own) else {
        close(s);
        return close(c);
    };
    crate::netlinks::set_path(t.key, own, &t.ns, t.path);
    let back = crate::host::with_signals_blocked(|| {
        std::thread::Builder::new().name("fwe-forward".into()).spawn(move || pump(s, c))
    });
    pump(c, s);
    if let Ok(b) = back {
        let _ = b.join();
    }
    crate::netlinks::forget_paths(t.key, own);
    close(s);
    close(c);
}

/// Copy what `from` reads to `to`, till `from` ends; then end `to`'s
/// writing side.
fn pump(from: i32, to: i32) {
    let mut buf = vec![0u8; 64 << 10];
    loop {
        // SAFETY: a valid buffer.
        let n = unsafe { libc::read(from, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 && crate::host::last_errno().is(libc::EINTR) {
            continue;
        }
        if n <= 0 {
            break;
        }
        let mut done = 0usize;
        while done < n as usize {
            // SAFETY: the bytes just read.
            let w = unsafe { libc::write(to, buf[done..].as_ptr().cast(), n as usize - done) };
            if w < 0 && crate::host::last_errno().is(libc::EINTR) {
                continue;
            }
            if w <= 0 {
                // SAFETY: plain host call on a socket of this relay's.
                unsafe { libc::shutdown(from, libc::SHUT_RD) };
                return;
            }
            done += w as usize;
        }
    }
    // SAFETY: plain host call on a socket of this relay's.
    unsafe { libc::shutdown(to, libc::SHUT_WR) };
}
