//! Connections from the Mac to a port the initial namespace's rules
//! translate: a container's published port as Podman makes one, by DNAT.
//!
//! A program on the Mac is, as Linux sees it, a process of the guest's
//! initial namespace (or, from elsewhere on the Mac's networks, a client
//! whose connection arrives there), and its connection to a published port
//! goes where that namespace's rules send it ([`crate::netns::inbound`]).
//! It reaches fwe only through a socket of the initial namespace listening
//! on the port (the Mac's own): Podman binds and listens on each port it
//! publishes, and its conmon holds the socket while the container runs. On
//! Linux a connection the rules translate never comes to that socket.
//!
//! So a listening TCP socket of the initial namespace whose port the rules
//! translate, as a process listens on it ([`listening`]) or starts holding
//! it ([`inherited`]), has its connections taken by a thread of fwe's,
//! `fwe-forward`:
//!
//! - **One process forwards each socket.** Every process holding it (a
//!   fork child, conmon as it daemonizes) can, but the one a shared record
//!   names does ([`Owners`], by the socket's address); another takes over
//!   once that one has ended or let go of it, looking each second.
//! - **On a descriptor of fwe's own:** the thread works on a duplicate of
//!   the socket out of the guest's range, so the guest's closing or
//!   reusing a number does not reach it; the guest's last descriptor of
//!   the socket closing ends its forwarding ([`closed`]).
//! - **Each connection** waiting is accepted (holding the guest's
//!   descriptor numbers while the new descriptor is made, so no guest call
//!   closes or replaces it there) and relayed from a socket of fwe's
//!   connected where the rules send it: a namespace's port, its path
//!   recorded before it connects so the far side sees the address the
//!   rules give the client; or a host address (the Mac's own, or one
//!   beyond it), as any program's connection. One they do not translate is
//!   refused (closed).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::SeqCst};

use crate::shared::{Data, Record};
use crate::snapshot::{Dec, Enc};

/// The kqueue the forwarding thread waits on (-1 until it starts, and in
/// a fork child until it starts there).
static KQ: AtomicI32 = AtomicI32::new(-1);

/// A listening socket of the guest's this process can forward.
pub(crate) struct Listener {
    /// The guest's descriptor of it.
    guest: i32,
    /// fwe's own duplicate, out of the guest's range.
    own: i32,
    /// Its host address: what the socket is known by in [`Owners`].
    key: Vec<u8>,
    /// Whether this process forwards it (its `own` is in [`KQ`]).
    owned: bool,
}

/// The listening sockets this process holds that are forwarded.
pub(crate) static LISTENERS: Mutex<Vec<Listener>> = Mutex::new(Vec::new());

/// Whether there are any (most processes have none, and a close passes
/// by).
static ANY: AtomicBool = AtomicBool::new(false);

/// Which process forwards each listening socket, by its host address: a
/// process by its pid and start time.
#[derive(Clone, Default, Debug)]
pub struct Owners {
    by: std::collections::BTreeMap<Vec<u8>, (i32, u64)>,
}

impl Data for Owners {
    fn encode(&self, e: &mut Enc) {
        e.u64(self.by.len() as u64);
        for (k, (pid, start)) in &self.by {
            e.bytes(k);
            e.i32(*pid);
            e.u64(*start);
        }
    }

    fn decode(d: &mut Dec) -> Self {
        let n = d.count(20);
        Owners { by: (0..n).map(|_| (d.bytes(), (d.i32(), d.u64()))).collect() }
    }
}

fn owners() -> Option<&'static Record<Owners>> {
    static R: std::sync::OnceLock<Option<Record<Owners>>> = std::sync::OnceLock::new();
    R.get_or_init(|| Record::named("netforward", 0, Owners::default).ok()).as_ref()
}

/// This process, as [`Owners`] names it.
fn me() -> (i32, u64) {
    (crate::host::pid().get(), crate::procreg::own_start().unwrap_or(0))
}

/// Take the forwarding of the socket known by `key`, if no live process
/// has it: whether this process has it now.
fn claim(key: &[u8]) -> bool {
    let Some(r) = owners() else { return false };
    let me = me();
    let held = |o: &(i32, u64)| *o != me && crate::procreg::alive_kept(*o);
    if r.get().by.get(key).is_some_and(held) {
        return false;
    }
    r.update(|t| {
        if t.by.get(key).is_some_and(held) {
            return Ok(false);
        }
        t.by.insert(key.to_vec(), me);
        Ok(true)
    })
    .unwrap_or(false)
}

/// Let go of the forwarding of the sockets known by `keys`, where this
/// process has it.
fn release(keys: &[Vec<u8>]) {
    let Some(r) = owners() else { return };
    let me = me();
    if !keys.iter().any(|k| r.get().by.get(k) == Some(&me)) {
        return;
    }
    let _ = r.update(|t| {
        for k in keys {
            if t.by.get(k) == Some(&me) {
                t.by.remove(k);
            }
        }
        Ok(())
    });
}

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
    if crate::netns::of(fd).is_none() {
        consider(fd);
    }
}

/// Forward listening socket `fd` of the initial namespace if it is TCP and
/// the rules translate its port; noting, when the run traces to a file,
/// why one is not.
fn consider(fd: i32) {
    let rules = crate::nftables::any(b"");
    if rules && covered(fd) {
        return add(fd);
    }
    let inet = address(fd, false).is_some_and(|a| crate::netns::shown(&a).is_some());
    if crate::trace::file().is_some() && inet && opt(fd, libc::SO_TYPE) == Some(libc::SOCK_STREAM) {
        let why = if rules {
            let at = address(fd, false).unwrap_or_default();
            match crate::netns::translation(&at) {
                Ok(_) => "the rules do not translate its port".to_string(),
                Err(e) => format!("the rules' walk ended in errno {e}"),
            }
        } else {
            "no rules".to_string()
        };
        crate::trace::note_to_file(&format!(
            "listening socket {fd} at {:?}: not forwarded: {why}",
            address(fd, false).and_then(|a| crate::netns::shown(&a))
        ));
    }
}

/// The process starts (an `execve`): it forwards no socket it did before
/// (those it held close-on-exec are gone), and each listening socket it
/// holds that [`listening`] would forward is forwarded.
pub fn inherited() {
    if let Some(r) = owners() {
        let me = me();
        if r.get().by.values().any(|o| *o == me) {
            let _ = r.update(|t| {
                t.by.retain(|_, o| *o != me);
                Ok(())
            });
        }
    }
    for fd in crate::fdtable::open_fds() {
        if crate::net::listens(fd) && crate::netns::of(fd).is_none() {
            consider(fd);
        }
    }
}

/// Whether `fd` is a TCP socket whose port the initial namespace's rules
/// translate.
fn covered(fd: i32) -> bool {
    opt(fd, libc::SO_TYPE) == Some(libc::SOCK_STREAM)
        && address(fd, false).is_some_and(|a| crate::netns::translated(&a))
}

/// The guest's descriptor `fd` was closed: a socket it named is
/// forwarded by another of the guest's descriptors of it, if one is left,
/// else no more.
pub fn closed(fd: i32) {
    if !ANY.load(SeqCst) {
        return;
    }
    let mut l = LISTENERS.lock().unwrap_or_else(|e| e.into_inner());
    let mut gone = Vec::new();
    for at in (0..l.len()).rev() {
        if l[at].guest != fd {
            continue;
        }
        let other = crate::fdtable::open_fds().into_iter().find(|&o| {
            o != fd
                && crate::fdtable::guest_visible(o)
                && crate::net::listens(o)
                && address(o, false).as_deref() == Some(&l[at].key[..])
        });
        match other {
            Some(o) => l[at].guest = o,
            None => {
                let x = l.remove(at);
                // SAFETY: fwe's own duplicate; closing it takes it out of
                // the kqueue.
                unsafe { libc::close(x.own) };
                if x.owned {
                    gone.push(x.key);
                }
            }
        }
    }
    drop(l);
    release(&gone);
}

/// A fork child, which holds its parent's listening sockets (and fwe's
/// duplicates of them): its parent forwards them, and it takes over once
/// the parent ends or lets go, with a thread of its own.
pub fn forked_child() {
    KQ.store(-1, SeqCst);
    let l = LISTENERS.lock().unwrap_or_else(|e| e.into_inner());
    if !l.is_empty() {
        listen_again(l);
    }
}

/// [`forked_child`]'s listeners `l`, its parent's, none of them its own.
#[inline(never)]
fn listen_again(mut l: std::sync::MutexGuard<'_, Vec<Listener>>) {
    for x in l.iter_mut() {
        x.owned = false;
    }
    drop(l);
    start();
}

/// The forwarding thread, started if it has not been: whether it runs.
fn start() -> bool {
    if KQ.load(SeqCst) >= 0 {
        return true;
    }
    // SAFETY: a new kqueue, moved into the reserved range.
    let Ok(made) = crate::fdtable::made_aside(|| unsafe { libc::kqueue() }) else {
        return false;
    };
    // Signals are for the guest's threads, never this one.
    let started = crate::host::with_signals_blocked(|| {
        std::thread::Builder::new().name("fwe-forward".into()).spawn(move || forwarder(made))
    });
    if started.is_err() {
        // SAFETY: the kqueue made above, unused.
        unsafe { libc::close(made) };
        return false;
    }
    KQ.store(made, SeqCst);
    true
}

/// Wait for connections to `own` on the forwarding thread's kqueue.
fn watch(own: i32) -> bool {
    let change = libc::kevent {
        ident: own as libc::uintptr_t,
        filter: libc::EVFILT_READ,
        flags: libc::EV_ADD,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    // SAFETY: one change, no events asked for.
    unsafe {
        libc::kevent(KQ.load(SeqCst), &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) == 0
    }
}

/// Forward the guest's listening socket `fd`.
fn add(fd: i32) {
    let Some(key) = address(fd, false) else { return };
    let mut l = LISTENERS.lock().unwrap_or_else(|e| e.into_inner());
    if l.iter().any(|x| x.guest == fd || x.key == key) {
        return;
    }
    if !start() {
        return;
    }
    let Ok(own) = crate::fdtable::dup_reserved(fd) else { return };
    let owned = claim(&key) && watch(own);
    l.push(Listener { guest: fd, own, key, owned });
    ANY.store(true, SeqCst);
    if crate::trace::file().is_some() {
        let how = if owned { "forwarded here" } else { "forwarded by another process" };
        crate::trace::note_to_file(&format!("listening socket {fd}: its connections {how}"));
    }
}

/// The forwarding thread: takes each connection to a socket this process
/// forwards, and each second, while it holds sockets another process
/// forwards, takes over those whose forwarder is gone.
fn forwarder(kq: i32) {
    loop {
        let waiting = LISTENERS.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|x| !x.owned);
        let second = libc::timespec { tv_sec: 1, tv_nsec: 0 };
        let timeout = if waiting { &second as *const libc::timespec } else { std::ptr::null() };
        // SAFETY: zeroed bytes are a valid `kevent`.
        let mut ev: [libc::kevent; 8] = unsafe { std::mem::zeroed() };
        // SAFETY: room for 8 events; the timeout, if any, lives across the
        // call.
        let n = unsafe { libc::kevent(kq, std::ptr::null(), 0, ev.as_mut_ptr(), 8, timeout) };
        if n < 0 && !crate::host::last_errno().is(libc::EINTR) {
            return;
        }
        for e in &ev[..n.max(0) as usize] {
            accept_one(e.ident as i32);
        }
        if waiting {
            let mut l = LISTENERS.lock().unwrap_or_else(|e| e.into_inner());
            for x in l.iter_mut().filter(|x| !x.owned) {
                x.owned = claim(&x.key) && watch(x.own);
            }
        }
    }
}

/// Take the connection waiting on fwe's listening socket `own`, if one is
/// (another holder of the socket can have taken it), and relay it on a
/// thread of its own.
fn accept_one(own: i32) {
    if !LISTENERS.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|x| x.own == own && x.owned)
    {
        return;
    }
    let c = crate::fdtable::made_aside(|| {
        let mut p = libc::pollfd { fd: own, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd; no wait.
        if unsafe { libc::poll(&mut p, 1, 0) } != 1 {
            return -1;
        }
        // SAFETY: plain host call; no address asked for.
        unsafe { libc::accept(own, std::ptr::null_mut(), std::ptr::null_mut()) }
    });
    let Ok(c) = c else { return };
    if crate::trace::file().is_some() {
        let from = address(c, true).and_then(|a| crate::netns::shown(&a));
        crate::trace::note_to_file(&format!("forwarded socket: a connection from {from:?}"));
    }
    let started = crate::host::with_signals_blocked(|| {
        std::thread::Builder::new().name("fwe-forward".into()).spawn(move || relay(c))
    });
    if started.is_err() {
        // SAFETY: the connection accepted above.
        unsafe { libc::close(c) };
    }
}

/// Make socket `fd` of fwe's blocking (an accepted one takes its
/// listener's `O_NONBLOCK`) and raise no `SIGPIPE` (which would reach a
/// guest thread, as this one blocks signals).
fn plain(fd: i32) -> bool {
    let one: libc::c_int = 1;
    // SAFETY: plain host calls on a socket of fwe's.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        fl >= 0
            && libc::fcntl(fd, libc::F_SETFL, fl & !libc::O_NONBLOCK) == 0
            && libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast(),
                4,
            ) == 0
    }
}

/// Relay connection `c`, from the Mac, to where the rules send it; one
/// they do not translate, or that finds nothing listening there, is reset
/// (as Linux answers its SYN).
fn relay(c: i32) {
    let close = |fd: i32| {
        // SAFETY: a descriptor of this relay's.
        unsafe { libc::close(fd) };
    };
    let reset = |fd: i32| {
        let none = libc::linger { l_onoff: 1, l_linger: 0 };
        // SAFETY: a descriptor of this relay's; an option of its size.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const none).cast(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            );
            libc::close(fd);
        }
    };
    let note = |what: &str| {
        if crate::trace::file().is_some() {
            crate::trace::note_to_file(&format!("forwarded connection: {what}"));
        }
    };
    let (Some(local), Some(peer)) = (address(c, false), address(c, true)) else {
        note("no address");
        return close(c);
    };
    let t = match crate::netns::inbound(&local, &peer) {
        Ok(Some(t)) => t,
        other => {
            note(&format!("refused, the rules: {:?}", other.map(|t| t.is_some())));
            return reset(c);
        }
    };
    if !plain(c) {
        return close(c);
    }
    let v6 = t.len == 28;
    let fam = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    // SAFETY: plain host call.
    let Ok(s) = crate::fdtable::made_aside(|| unsafe { libc::socket(fam, libc::SOCK_STREAM, 0) })
    else {
        return close(c);
    };
    // A namespace's port is a host loopback port: the socket is bound
    // there, and its path recorded, before it connects.
    let own = if t.host {
        Some(None)
    } else {
        let (from, len) = crate::netns::host_address(v6, true);
        // SAFETY: a valid address of the length given.
        let bound = unsafe { libc::bind(s, from.as_ptr().cast(), len as libc::socklen_t) } == 0;
        bound
            .then(|| address(s, false).map(|a| u16::from_be_bytes([a[2], a[3]])))
            .flatten()
            .map(Some)
    };
    let Some(own) = own.filter(|_| plain(s)) else {
        close(s);
        return close(c);
    };
    if let Some(port) = own {
        crate::netlinks::set_path(t.key, port, &t.ns, t.path);
    }
    // SAFETY: a valid address of the length given.
    if unsafe { libc::connect(s, t.to.as_ptr().cast(), t.len as libc::socklen_t) } != 0 {
        note(&format!(
            "connecting to {:?}: errno {}",
            crate::netns::shown(&t.to[..t.len]),
            crate::host::last_errno().raw()
        ));
        if let Some(port) = own {
            crate::netlinks::forget_paths(t.key, port);
        }
        close(s);
        return reset(c);
    }
    note(&format!(
        "to {:?} in {:?}",
        crate::netns::shown(&t.to[..t.len]),
        String::from_utf8_lossy(&t.ns)
    ));
    let back = crate::host::with_signals_blocked(|| {
        std::thread::Builder::new().name("fwe-forward".into()).spawn(move || pump(s, c))
    });
    pump(c, s);
    if let Ok(b) = back {
        let _ = b.join();
    }
    if let Some(port) = own {
        crate::netlinks::forget_paths(t.key, port);
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A socket's forwarding is this process's once claimed, until it lets
    /// go; one whose forwarder has ended is taken over.
    #[test]
    fn one_process_forwards_each_socket() {
        if !crate::alone::in_own_process(module_path!(), "one_process_forwards_each_socket") {
            return;
        }
        let key = format!("fwe-test-forward-{}", std::process::id()).into_bytes();
        assert!(claim(&key) && claim(&key));
        assert_eq!(owners().unwrap().get().by.get(&key), Some(&me()));
        release(std::slice::from_ref(&key));
        assert!(!owners().unwrap().get().by.contains_key(&key));
        // An ended process's: no process has pid 0x7fffffff.
        owners()
            .unwrap()
            .update(|t| {
                t.by.insert(key.clone(), (i32::MAX, 1));
                Ok(())
            })
            .unwrap();
        assert!(claim(&key));
        release(&[key]);
    }
}
