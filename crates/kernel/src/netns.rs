//! Network namespaces of fwe's: a loopback interface, the links fwe makes
//! ([`crate::netlinks`]: veth pairs and bridges), and a port space of
//! their own.
//!
//! A socket in such a namespace reaches loopback addresses while `lo` is
//! up, and the addresses of the namespaces its links join it to ([`reach`
//! below](connect_prepare)); a bind to an address the namespace does not
//! have fails with `EADDRNOTAVAIL`, a connection or a datagram where no
//! route goes with `ENETUNREACH`. Its ports are the
//! namespace's: a bind to a port is a bind to an ephemeral port of the
//! host's loopback, recorded in the namespace's table ([`crate::ns::Net`]),
//! and addresses are translated through it both ways, so two namespaces
//! can each have their own port 80 and neither is reachable from the host
//! or another namespace by its number. A bind to the wildcard address is a
//! bind to the host's loopback. A datagram socket the host gave a port
//! when it first sent ([`used`]) has that port recorded too, so that
//! replies reach it. A stream to a port nobody bound in the namespace is
//! refused; a datagram to one goes to a host port fwe holds and never
//! reads ([`sink`]), connected to itself, so the host drops it and answers
//! a connected sender with port unreachable (`ECONNREFUSED`), as Linux
//! does: it never reaches a host program on that port.
//!
//! A port bound to an address is reached only at that address, as on
//! Linux ([`crate::ns::Net::at`]); one port of a namespace has one socket,
//! whatever its address.
//!
//! **Across links** no packet passes through fwe either. A connection or a
//! datagram to another namespace's address (or the namespace's own, on a
//! link) goes to the host loopback port behind that namespace's port; the
//! socket is bound first, if it is not, to a port of its own namespace and
//! the host's, so that its path is known before it connects. Its path
//! ([`crate::netlinks::Path`], in a table every fwe process shares) says
//! what each side's address is: the side reached sees the other at the
//! address its route left from, the other sees it at the address it
//! reached, as Linux shows them.
//!
//! The host's own namespace keeps such a table for one thing the host
//! refuses there: a port below 1024 on a loopback address, for a caller
//! that can bind one (`CAP_NET_BIND_SERVICE`) when fwe does not run as
//! root. macOS lets anyone bind such a port on the wildcard address but
//! only root on a given one, where Linux lets the capability do both. The
//! socket is bound to an ephemeral port of the same address instead, and
//! the pair recorded ([`host_low_ports`]), so fwe's processes reach the
//! socket, and see it, by its number; a program that is not fwe's finds
//! nothing there.
//!
//! A socket belongs to the namespace it was made in, whichever namespace
//! the process is in when it uses it ([`made`], recorded with the
//! descriptor in [`crate::fdmarks`]): each socket call runs as its socket's
//! namespace ([`as_socket`]), so its ports and abstract names are that
//! namespace's.
//!
//! The functions here act on host socket addresses (macOS layout: a length
//! and a family byte, the port, then the address).

use crate::ns::Net;
use crate::shared::Record;
use fwe_abi::errno;
use std::sync::{Arc, Mutex};

pub(crate) static CURRENT: Mutex<Option<Arc<Record<Net>>>> = Mutex::new(None);

thread_local! {
    /// This thread's own network namespace, when it has its own
    /// ([`crate::threadfs`]): `Some(None)` for the initial one.
    static THREAD: std::cell::RefCell<Option<Option<Arc<Record<Net>>>>> =
        const { std::cell::RefCell::new(None) };
    /// The namespace of the socket a call on this thread acts on, while it
    /// does ([`as_socket`]).
    static SOCKET: std::cell::RefCell<Option<Option<Arc<Record<Net>>>>> =
        const { std::cell::RefCell::new(None) };
}

/// This host thread starts another guest thread ([`crate::thread_reused`]).
pub(crate) fn thread_reused() {
    THREAD.with(|t| t.borrow_mut().take());
}

/// The calling thread's network namespace, if it is one of fwe's: in a
/// socket call, the socket's.
pub fn current() -> Option<Arc<Record<Net>>> {
    if let Some(sock) = SOCKET.with(|t| t.borrow().clone()) {
        return sock;
    }
    if let Some(own) = THREAD.with(|t| t.borrow().clone()) {
        return own;
    }
    CURRENT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Socket `fd` was just made: it belongs to the caller's namespace.
pub fn made(fd: i32) {
    crate::fdmarks::pin_net(fd, current());
}

/// The network namespace socket `fd` belongs to, if one of fwe's.
pub fn of(fd: i32) -> Option<Arc<Record<Net>>> {
    crate::fdmarks::net_of(fd)
}

/// Run `f`, a call on socket `fd`, as the socket's namespace.
pub fn as_socket<R>(fd: i32, f: impl FnOnce() -> R) -> R {
    let net = of(fd);
    let prev = SOCKET.with(|t| t.borrow_mut().replace(net));
    let r = f();
    SOCKET.with(|t| *t.borrow_mut() = prev);
    r
}

/// What socket `fd` of a namespace of fwe's takes to another process it is
/// passed to ([`crate::scm`]): its namespace.
#[cfg(not(target_os = "linux"))]
pub(crate) fn export(fd: i32) -> Option<crate::scm::Export> {
    let net = of(fd)?;
    let mut e = crate::snapshot::Enc::new();
    crate::shared::save_opt(&mut e, &Some(net));
    Some(crate::scm::Export {
        kind: crate::scm::kind::NETNS,
        state: e.into_bytes(),
        companions: Vec::new(),
        placeholder: false,
    })
}

/// Received socket `fd` belongs to the namespace an [`export`] named.
#[cfg(not(target_os = "linux"))]
pub(crate) fn import(fd: i32, d: &mut crate::snapshot::Dec) -> bool {
    let Ok(Some(net)) = crate::shared::load_opt(d) else { return false };
    crate::fdmarks::pin_net(fd, Some(net));
    true
}

/// The user namespace that owns the calling thread's network namespace
/// (its record's directory; empty: the initial one), where a capability
/// over the network (`CAP_NET_ADMIN`, `CAP_NET_RAW`,
/// `CAP_NET_BIND_SERVICE`) is asked for.
pub fn owner() -> Vec<u8> {
    current().map_or_else(Vec::new, |r| crate::ns::owner_dir(r.dir()))
}

/// Make `net` this thread's own (`Some`), or the process's again (`None`).
pub fn set_thread(net: Option<Option<Arc<Record<Net>>>>) {
    THREAD.with(|t| *t.borrow_mut() = net);
}

/// Make `net` the process's ([`crate::ns::Namespaces::net`]).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn set_current(net: Option<Arc<Record<Net>>>) {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = net;
}

/// TCP and UDP, the protocols ports are kept for.
const TCP: u8 = 6;
const UDP: u8 = 17;

fn proto(fd: i32) -> u8 {
    let mut ty: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: valid out-parameters.
    unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut ty as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if ty == libc::SOCK_DGRAM { UDP } else { TCP }
}

/// An inet address in host layout: its family, port and whether it is a
/// loopback or wildcard address.
struct Inet {
    v6: bool,
    port: u16,
    loopback: bool,
    any: bool,
}

/// The family of host socket address `hb`.
fn family(hb: &[u8]) -> i32 {
    #[cfg(target_os = "linux")]
    {
        u16::from_ne_bytes([hb[0], hb[1]]) as i32
    }
    #[cfg(not(target_os = "linux"))]
    {
        hb[1] as i32
    }
}

fn parse(hb: &[u8]) -> Option<Inet> {
    let fam = family(hb);
    if fam == libc::AF_INET {
        let a = &hb[4..8];
        return Some(Inet {
            v6: false,
            port: u16::from_be_bytes([hb[2], hb[3]]),
            loopback: a[0] == 127,
            any: a == [0, 0, 0, 0],
        });
    }
    if fam == libc::AF_INET6 {
        let a = &hb[8..24];
        let mapped = a[..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff;
        let one = a[..15].iter().all(|&b| b == 0) && a[15] == 1;
        let loopback = one || mapped && a[12] == 127;
        return Some(Inet {
            v6: true,
            port: u16::from_be_bytes([hb[2], hb[3]]),
            loopback,
            any: a.iter().all(|&b| b == 0),
        });
    }
    None
}

fn set_port(hb: &mut [u8], port: u16) {
    hb[2..4].copy_from_slice(&port.to_be_bytes());
}

/// Make the address the host's loopback (`127.0.0.1` or `::1`).
fn set_loopback(hb: &mut [u8], v6: bool) {
    if v6 {
        hb[8..24].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    } else {
        hb[4..8].copy_from_slice(&[127, 0, 0, 1]);
    }
}

/// The address of host socket address `hb`: 4 bytes, or 16 for IPv6.
fn addr_of(hb: &[u8], v6: bool) -> Vec<u8> {
    if v6 { hb[8..24].to_vec() } else { hb[4..8].to_vec() }
}

/// Make the address of `hb` `a` (of its family's length).
fn set_addr(hb: &mut [u8], a: &[u8]) {
    if a.len() == 16 {
        hb[8..24].copy_from_slice(a);
    } else if a.len() == 4 {
        hb[4..8].copy_from_slice(a);
    }
}

/// The host port of socket `fd`'s own address, or its peer's (`peer`).
fn host_port_of(fd: i32, peer: bool) -> Option<u16> {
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
    if r != 0 {
        return None;
    }
    parse(&hb).map(|a| a.port)
}

/// Whether the namespace's port `port` of `proto` is reached at address
/// `dst`: bound to the wildcard address, or to `dst`.
fn bound_at(net: &Net, proto: u8, port: u16, dst: &[u8]) -> bool {
    net.at.get(&(proto, port)).is_none_or(|a| a == dst)
}

/// The host port the namespace's port `port` of `proto` is bound to.
fn host_port(net: &Record<Net>, proto: u8, port: u16) -> Option<u16> {
    net.get().ports.get(&(proto, port)).copied()
}

/// Whether host loopback port `host` of `proto` is still bound by someone
/// (a mapping to it is not stale), as a bind with `reuse` (the binder's
/// `SO_REUSEADDR`) sees it: Linux lets such a bind take a port that only
/// connections in `TIME_WAIT` hold, and so does the host's probe.
fn in_use(proto: u8, v6: bool, host: u16, reuse: bool) -> bool {
    let (fam, ty) = (
        if v6 { libc::AF_INET6 } else { libc::AF_INET },
        if proto == UDP { libc::SOCK_DGRAM } else { libc::SOCK_STREAM },
    );
    // SAFETY: plain host calls on a socket of our own, closed after.
    unsafe {
        let s = libc::socket(fam, ty, 0);
        if s < 0 {
            return true;
        }
        let mut hb = [0u8; 28];
        let len = if v6 { 28 } else { 16 };
        #[cfg(target_os = "linux")]
        hb[0..2].copy_from_slice(&(fam as u16).to_ne_bytes());
        #[cfg(not(target_os = "linux"))]
        {
            hb[0] = len as u8;
            hb[1] = fam as u8;
        }
        set_port(&mut hb, host);
        set_loopback(&mut hb, v6);
        reuse_addr(s, reuse);
        let free = libc::bind(s, hb.as_ptr().cast(), len as libc::socklen_t) == 0;
        libc::close(s);
        !free
    }
}

/// Ports below this are root's on the host, on an address of its own.
const HOST_LOW: u16 = 1024;

/// The host namespace's low loopback ports, each by protocol (with
/// [`V6`] for IPv6) and number, and the host port behind it.
fn host_low_ports() -> Option<&'static Record<Net>> {
    static R: std::sync::OnceLock<Option<Record<Net>>> = std::sync::OnceLock::new();
    R.get_or_init(|| Record::named("host-low-ports", 0, Net::default).ok()).as_ref()
}

/// Marks an IPv6 port's protocol in [`host_low_ports`]: `127.0.0.1` and
/// `::1` are each a port space.
const V6: u8 = 0x80;

/// Whether host port `port` of address `hb`, for `proto`, is still bound
/// by someone (a mapping to it is not stale), as a bind with `reuse` sees
/// it ([`in_use`]).
fn in_use_at(proto: u8, hb: &[u8], port: u16, reuse: bool) -> bool {
    let fam = family(hb);
    let ty = if proto & !V6 == UDP { libc::SOCK_DGRAM } else { libc::SOCK_STREAM };
    let len = if fam == libc::AF_INET6 { 28 } else { 16 };
    let mut a = [0u8; 28];
    a[..len].copy_from_slice(&hb[..len]);
    set_port(&mut a, port);
    // SAFETY: plain host calls on a socket of our own, closed after.
    unsafe {
        let s = libc::socket(fam, ty, 0);
        if s < 0 {
            return true;
        }
        reuse_addr(s, reuse);
        let free = libc::bind(s, a.as_ptr().cast(), len as libc::socklen_t) == 0;
        libc::close(s);
        !free
    }
}

/// Host socket `s` (a probe of fwe's own) set to bind as one with
/// `SO_REUSEADDR` does, if `reuse`.
fn reuse_addr(s: i32, reuse: bool) {
    if reuse {
        let one: libc::c_int = 1;
        // SAFETY: a valid option value on a socket of our own.
        unsafe {
            libc::setsockopt(
                s,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

/// Whether guest socket `fd` (a host socket) binds with `SO_REUSEADDR`.
fn reuses_addr(fd: i32) -> bool {
    let mut v: libc::c_int = 0;
    let mut n = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: a valid out-parameter of the size given.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&mut v as *mut libc::c_int).cast(),
            &mut n,
        )
    };
    r == 0 && v != 0
}

/// The key of a port of `fd` at `a` in [`host_low_ports`].
fn host_key(fd: i32, a: &Inet) -> u8 {
    proto(fd) | if a.v6 { V6 } else { 0 }
}

/// The initial namespace's links' ports: each bound to an address of a
/// link of fwe's there ([`crate::netlinks`]), by protocol and number, and
/// the host loopback port behind it, as a namespace of fwe's keeps its
/// own.
fn host_links() -> Option<&'static Record<Net>> {
    static R: std::sync::OnceLock<Option<Record<Net>>> = std::sync::OnceLock::new();
    R.get_or_init(|| Record::named("host-links", 0, Net::default).ok()).as_ref()
}

/// Marks a port of [`host_links`] in a socket's mark ([`Mark::NetBound`]'s
/// key), beside the protocol.
///
/// [`Mark::NetBound`]: crate::fdmarks::Mark::NetBound
const LINKS: u8 = 0x40;

/// The ports a namespace's sockets are bound to: those of one of fwe's
/// (its record), or the initial namespace's links' ([`host_links`]).
enum Table {
    Own(Arc<Record<Net>>),
    Initial(&'static Record<Net>),
}

impl std::ops::Deref for Table {
    type Target = Record<Net>;
    fn deref(&self) -> &Record<Net> {
        match self {
            Table::Own(r) => r,
            Table::Initial(r) => r,
        }
    }
}

/// The port table of the namespace whose record is `dir` (empty: the
/// initial one's links').
fn table_of(dir: &[u8]) -> Result<Table, i32> {
    if dir.is_empty() {
        return host_links().map(Table::Initial).ok_or(errno::ENOMEM);
    }
    Record::<Net>::join(dir, 0).map(|r| Table::Own(Arc::new(r))).map_err(|_| errno::EHOSTUNREACH)
}

/// Whether the initial namespace has links of fwe's (most runs make none,
/// and their sockets are the host's alone).
fn initial_links() -> bool {
    crate::netlinks::any_in(b"")
}

/// [`bind_prepare`] in the host's namespace: an address of one of fwe's
/// links there is a port of [`host_links`]'s; a low loopback port, for a
/// caller that can bind one, one of [`host_low_ports`]'s.
fn host_bind_prepare(fd: i32, hb: &mut [u8], may_low: bool) -> Result<Option<Plan>, i32> {
    let Some(a) = parse(hb) else { return Ok(None) };
    if crate::fdmarks::is_ping(fd) {
        return Ok(None);
    }
    if !a.loopback && !a.any && initial_links() {
        let addr = addr_of(hb, a.v6);
        if crate::netlinks::has_addr(b"", &addr) {
            let t = host_links().ok_or(errno::ENOMEM)?;
            let proto = proto(fd);
            if a.port != 0 {
                if a.port < crate::sysctl::unprivileged_port_start() && !may_low {
                    return Err(errno::EACCES);
                }
                if let Some(h) = host_port(t, proto, a.port)
                    && in_use(proto, a.v6, h, reuses_addr(fd))
                {
                    return Err(errno::EADDRINUSE);
                }
            }
            set_loopback(hb, a.v6);
            set_port(hb, 0);
            return Ok(Some(Plan { proto, port: a.port, any: false, at: Some(addr), links: true }));
        }
    }
    // SAFETY: plain host call.
    let root = unsafe { libc::geteuid() } == 0;
    if a.port == 0 || a.port >= HOST_LOW || !a.loopback || a.any || !may_low || root {
        return Ok(None);
    }
    let Some(t) = host_low_ports() else { return Ok(None) };
    let key = host_key(fd, &a);
    if let Some(h) = host_port(t, key, a.port)
        && in_use_at(key, hb, h, reuses_addr(fd))
    {
        return Err(errno::EADDRINUSE);
    }
    set_port(hb, 0);
    Ok(Some(Plan { proto: key, port: a.port, any: false, at: None, links: false }))
}

/// What a `bind` in the namespace does once the host's bind is made:
/// record the namespace's port for the host's.
pub struct Plan {
    proto: u8,
    port: u16,
    any: bool,
    /// The address bound to, if not the wildcard.
    at: Option<Vec<u8>>,
    /// A port of the initial namespace's links' ([`host_links`]).
    links: bool,
}

/// Before `bind` of `fd` to the host address `hb` (an inet one): check the
/// address and make it a host loopback address with an ephemeral port, as
/// the namespace's port is to be. `may_low` says the caller can bind a
/// port below 1024.
pub fn bind_prepare(fd: i32, hb: &mut [u8], may_low: bool) -> Result<Option<Plan>, i32> {
    let Some(net) = current() else { return host_bind_prepare(fd, hb, may_low) };
    let Some(a) = parse(hb) else { return Ok(None) };
    let addr = addr_of(hb, a.v6);
    let link = !(a.loopback || a.any) && crate::netlinks::has_addr(net.dir(), &addr);
    if !(a.loopback || a.any || link) || a.loopback && !net.get().lo_up {
        return Err(errno::EADDRNOTAVAIL);
    }
    // A ping socket's "port" is its ICMP identifier: no port of the
    // namespace's.
    if crate::fdmarks::is_ping(fd) {
        set_loopback(hb, a.v6);
        return Ok(None);
    }
    let proto = proto(fd);
    if a.port != 0 {
        if a.port < crate::sysctl::unprivileged_port_start() && !may_low {
            return Err(errno::EACCES);
        }
        if let Some(h) = host_port(&net, proto, a.port)
            && in_use(proto, a.v6, h, reuses_addr(fd))
        {
            return Err(errno::EADDRINUSE);
        }
    }
    set_loopback(hb, a.v6);
    set_port(hb, 0);
    Ok(Some(Plan { proto, port: a.port, any: a.any, at: (!a.any).then_some(addr), links: false }))
}

/// After the host's `bind` of `fd` (per `plan`) succeeded: record the
/// namespace's port for the host's.
pub fn bind_done(fd: i32, plan: Plan) {
    let net = current();
    let table: &Record<Net> = match (net.as_deref(), plan.links) {
        (Some(n), _) => n,
        (None, true) => match host_links() {
            Some(t) => t,
            None => return,
        },
        (None, false) => match host_low_ports() {
            Some(t) => t,
            None => return,
        },
    };
    let Some(host) = host_port_of(fd, false) else { return };
    // An ephemeral port is the host's own number.
    let port = if plan.port == 0 { host } else { plan.port };
    record_port(table, plan.proto, port, host, plan.at);
    let key = plan.proto | if plan.links { LINKS } else { 0 };
    crate::fdmarks::mark(fd, crate::fdmarks::Mark::NetBound { port, any: plan.any, key });
}

/// Record port `port` of `proto` in `table` as host port `host`, bound to
/// address `at` (`None`: the wildcard).
fn record_port(table: &Record<Net>, proto: u8, port: u16, host: u16, at: Option<Vec<u8>>) {
    let _ = table.update(|n| {
        // (A mapping to the same host port is a stale one.)
        n.ports.retain(|&(p, _), h| p != proto || *h != host);
        n.ports.insert((proto, port), host);
        n.at.retain(|k, _| n.ports.contains_key(k));
        match at {
            Some(x) => n.at.insert((proto, port), x),
            None => n.at.remove(&(proto, port)),
        };
        Ok(())
    });
}

/// Before `connect` of `fd`, or a datagram sent, to the host address `hb`:
/// only a loopback address, and the namespace's port is the host's it is
/// bound to (`ECONNREFUSED` for a stream to one nothing is bound to).
pub fn connect_prepare(fd: i32, hb: &mut [u8]) -> Result<(), i32> {
    let Some(net) = current() else {
        let Some(a) = parse(hb) else { return Ok(()) };
        // In the host's namespace, a low loopback port fwe mapped.
        if a.loopback
            && (1..HOST_LOW).contains(&a.port)
            && let Some(t) = host_low_ports()
        {
            let key = host_key(fd, &a);
            if let Some(h) = host_port(t, key, a.port)
                && in_use_at(key, hb, h, true)
            {
                set_port(hb, h);
            }
        }
        // Through a link of fwe's there, or to one's address, or where
        // its rules send it. (Its loopback is the Mac's own, which its
        // rules do not see.)
        if !a.loopback && !a.any && (initial_links() || crate::nftables::any(b"")) {
            let t = host_links().ok_or(errno::ENOMEM)?;
            return connect_link(fd, b"", t, LINKS, hb, &a, proto(fd));
        }
        return Ok(());
    };
    let Some(a) = parse(hb) else { return Ok(()) };
    let proto = proto(fd);
    if !a.any && !a.loopback {
        return connect_link(fd, net.dir(), &net, 0, hb, &a, proto);
    }
    if a.any {
        // Linux takes the wildcard as this host's loopback.
        set_loopback(hb, a.v6);
    } else if !net.get().lo_up {
        return Err(errno::ENETUNREACH);
    }
    if crate::nftables::any(net.dir()) {
        // Where the namespace's rules send it.
        let a = Inet { any: false, ..a };
        return connect_link(fd, net.dir(), &net, 0, hb, &a, proto);
    }
    let dst = addr_of(hb, a.v6);
    match host_port(&net, proto, a.port).filter(|_| bound_at(&net.get(), proto, a.port, &dst)) {
        Some(h) => set_port(hb, h),
        // A stream to a port nobody bound here is refused; a datagram goes
        // where nobody reads it.
        None if proto == TCP => return Err(errno::ECONNREFUSED),
        None => {
            set_loopback(hb, a.v6);
            set_port(hb, sink(a.v6)?);
            SUNK.lock().unwrap_or_else(|e| e.into_inner()).insert(fd, a.port);
        }
    }
    Ok(())
}

/// Note in the trace file, when the run traces to one, where socket `fd`'s
/// connection or datagram to `dst` port `port` went: what no system call's
/// result shows.
fn note_path(fd: i32, dst: &[u8], port: u16, how: &str) {
    if crate::trace::file().is_some() {
        crate::trace::note_to_file(&format!("socket {fd} to {dst:?} port {port}: {how}"));
    }
}

/// [`connect_prepare`] of `fd` (of `proto`) in the namespace whose record
/// is `from` (empty: the initial one, whose links' ports are `own`; a
/// namespace of fwe's, its record) to `a` (host address `hb`), an address
/// not of the loopback, where [`crate::netlinks::reach`] finds it:
///
/// - **beyond, on the Mac's networks:** the host's own connection, from
///   the socket bound to a port of the host's;
/// - **in a namespace:** the host port behind that namespace's port
///   (`ECONNREFUSED` for a stream to none, the sink for a datagram); in
///   the initial namespace, at a link's address with nothing of fwe's
///   bound there, the Mac's own port of that number on its loopback, and
///   at one of the Mac's addresses, the Mac's own. The socket's path is
///   recorded, the socket bound first if it is not.
///
/// A route in the initial namespace through no link of fwe's leaves the
/// socket the host's, as it was.
fn connect_link(
    fd: i32,
    from: &[u8],
    own: &Record<Net>,
    mark: u8,
    hb: &mut [u8],
    a: &Inet,
    proto: u8,
) -> Result<(), i32> {
    let dst = addr_of(hb, a.v6);
    let sunk = |hb: &mut [u8]| -> Result<u16, i32> {
        set_loopback(hb, a.v6);
        let s = sink(a.v6)?;
        set_port(hb, s);
        SUNK.lock().unwrap_or_else(|e| e.into_inner()).insert(fd, a.port);
        Ok(s)
    };
    // The socket's own end, if bound: its address (unless the wildcard
    // or a loopback one) and port.
    let (bound, sport) = match crate::fdmarks::marked(fd) {
        Some(crate::fdmarks::Mark::NetBound { port, .. }) => {
            let at = own.get().at.get(&(proto, port)).cloned();
            (at.filter(|x| !is_loopback(x)), port)
        }
        _ => (None, 0),
    };
    let r = match crate::netlinks::reach(from, proto, &dst, a.port, bound.as_deref(), sport) {
        Ok(r) => r,
        // A datagram nothing takes is lost.
        Err(e @ (errno::EHOSTUNREACH | errno::ETIMEDOUT)) if proto == UDP => {
            note_path(fd, &dst, a.port, &format!("lost (errno {e})"));
            return sunk(hb).map(|_| ());
        }
        Err(e) => {
            note_path(fd, &dst, a.port, &format!("refused (errno {e})"));
            return Err(e);
        }
    };
    let mac = r.ns.is_empty() && !r.beyond && !crate::netlinks::has_addr(b"", &r.dst);
    if r.beyond || mac {
        set_addr(hb, &r.dst);
        set_port(hb, r.dport);
    }
    if from.is_empty() && (r.beyond || mac) {
        // The host's own route, or one of the Mac's own addresses: the
        // socket is the host's.
        return Ok(());
    }
    if r.beyond {
        note_path(fd, &dst, a.port, &format!("beyond, to {:?} port {}", r.dst, r.dport));
        return own_end_beyond(fd, own, mark, proto, a.v6, r.src);
    }
    let (_, sport, shost) = own_end(fd, own, mark, proto, a.v6, r.src)?;
    let dhost = if mac {
        // One of the Mac's own addresses: its own sockets.
        r.dport
    } else {
        let there = table_of(&r.ns)?;
        let found = host_port(&there, proto, r.dport)
            .filter(|_| bound_at(&there.get(), proto, r.dport, &r.dst));
        match found {
            Some(h) => {
                set_loopback(hb, a.v6);
                set_port(hb, h);
                h
            }
            // A link's address in the initial namespace with nothing of
            // fwe's bound there: the Mac's own sockets, which listen on
            // every address, on its loopback.
            None if r.ns.is_empty() => {
                set_loopback(hb, a.v6);
                set_port(hb, r.dport);
                r.dport
            }
            None if proto == TCP => {
                note_path(fd, &dst, a.port, "refused: nothing bound there");
                return Err(errno::ECONNREFUSED);
            }
            None => {
                note_path(fd, &dst, a.port, "lost: nothing bound there");
                sunk(hb)?
            }
        }
    };
    note_path(
        fd,
        &dst,
        a.port,
        &format!(
            "reached namespace {:?} at {:?} port {}, host port {dhost}",
            String::from_utf8_lossy(&r.ns),
            r.dst,
            r.dport
        ),
    );
    let key = proto | if a.v6 { V6 } else { 0 };
    let path = crate::netlinks::Path {
        src: r.seen,
        sport: r.sport.unwrap_or(sport),
        dst,
        dport: a.port,
        dhost,
        owner: (0, 0),
    };
    crate::netlinks::set_path(key, shost, &r.ns, path);
    Ok(())
}

/// Where a connection from the Mac goes that comes to a socket of the
/// initial namespace listening at host address `local` from `peer`
/// ([`crate::forward`]): the host address to connect to (`to`, of `len`
/// bytes); whether that is a host address (the Mac's own, or one beyond
/// it), which a host connection reaches as any program's does; else the
/// path to record for the socket that connects (its protocol key, the
/// namespace it reaches, and the path).
#[cfg(not(target_os = "linux"))]
pub(crate) struct Inbound {
    pub to: [u8; 28],
    pub len: usize,
    pub host: bool,
    pub key: u8,
    pub ns: Vec<u8>,
    pub path: crate::netlinks::Path,
}

/// [`Inbound`] of a TCP connection from `peer` to `local`, if the initial
/// namespace's rules translate it (`None`: they do not, and the listening
/// socket's own it is). A client on the Mac itself (from its loopback or
/// one of its addresses) is, as Linux sees it, a process of the initial
/// namespace: its connection goes through that namespace's `output` and
/// `postrouting` hooks ([`crate::netlinks::reach`]). One from elsewhere on
/// the Mac's networks arrives: through `prerouting`
/// ([`crate::netlinks::arrive`]).
#[cfg(not(target_os = "linux"))]
pub(crate) fn inbound(local: &[u8], peer: &[u8]) -> Result<Option<Inbound>, i32> {
    let (Some(l), Some(p)) = (parse(local), parse(peer)) else { return Ok(None) };
    let mut to = [0u8; 28];
    let len = if l.v6 { 28 } else { 16 };
    to[..len].copy_from_slice(&local[..len]);
    let dst = addr_of(local, l.v6);
    let src = addr_of(peer, p.v6);
    let here = p.loopback
        || crate::host::interfaces().iter().any(|f| f.addrs.iter().any(|a| a.addr == src));
    let r = if here {
        crate::netlinks::reach(b"", TCP, &dst, l.port, Some(&src), p.port)?
    } else {
        crate::netlinks::arrive(TCP, &dst, l.port, &src, p.port)?
    };
    if r.dst == dst && r.dport == l.port {
        return Ok(None);
    }
    let mac = r.beyond || r.ns.is_empty() && !crate::netlinks::has_addr(b"", &r.dst);
    let dhost = if mac {
        set_addr(&mut to, &r.dst);
        r.dport
    } else {
        let there = table_of(&r.ns)?;
        let found = host_port(&there, TCP, r.dport)
            .filter(|_| bound_at(&there.get(), TCP, r.dport, &r.dst));
        set_loopback(&mut to, l.v6);
        match found {
            Some(h) => h,
            None if r.ns.is_empty() => r.dport,
            None => return Err(errno::ECONNREFUSED),
        }
    };
    set_port(&mut to, dhost);
    let path = crate::netlinks::Path {
        src: r.seen,
        sport: r.sport.unwrap_or(p.port),
        dst,
        dport: l.port,
        dhost,
        owner: (0, 0),
    };
    let key = TCP | if l.v6 { V6 } else { 0 };
    Ok(Some(Inbound { to, len, host: mac, key, ns: r.ns, path }))
}

/// Whether the initial namespace's rules translate a connection from the
/// Mac's loopback to a socket listening at host address `local` (on the
/// wildcard: one to the loopback).
#[cfg(not(target_os = "linux"))]
pub(crate) fn translated(local: &[u8]) -> bool {
    let Some(l) = parse(local) else { return false };
    let mut at = local.to_vec();
    if l.any {
        set_loopback(&mut at, l.v6);
    }
    let mut peer = at.clone();
    set_loopback(&mut peer, l.v6);
    // (An ephemeral port of the Mac's.)
    set_port(&mut peer, 49152);
    matches!(inbound(&at, &peer), Ok(Some(_)))
}

/// A host socket address of the wildcard or the loopback (`loopback`) of
/// IPv6 if `v6`, port 0, and its length.
pub(crate) fn host_address(v6: bool, loopback: bool) -> ([u8; 28], usize) {
    let fam = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let mut hb = [0u8; 28];
    let len = if v6 { 28 } else { 16 };
    #[cfg(target_os = "linux")]
    hb[0..2].copy_from_slice(&(fam as u16).to_ne_bytes());
    #[cfg(not(target_os = "linux"))]
    {
        hb[0] = len as u8;
        hb[1] = fam as u8;
    }
    if loopback {
        set_loopback(&mut hb, v6);
    }
    (hb, len)
}

/// Bind guest socket `fd` to host address `hb` of `len` bytes: its port.
fn bind_host(fd: i32, hb: &[u8], len: usize) -> Result<u16, i32> {
    // SAFETY: a valid address of the length given, on the guest's socket.
    if unsafe { libc::bind(fd, hb.as_ptr().cast(), len as libc::socklen_t) } != 0 {
        return Err(crate::host::errno_to_linux(crate::host::last_errno()));
    }
    host_port_of(fd, false).ok_or(errno::EINVAL)
}

/// Whether `a` is an IPv4 or IPv6 loopback address.
fn is_loopback(a: &[u8]) -> bool {
    a.first() == Some(&127) && a.len() == 4 || a == crate::netlink::LOOPBACK_V6
}

/// Socket `fd`'s own end, as it reaches another address than a loopback
/// one from the namespace whose ports are `own`, from address `src` its
/// route gives: its address (the one it is bound to, if not a loopback
/// one or the wildcard), its port in the namespace and the host's. A
/// socket bound to none is bound now, to a port of the namespace's that is
/// the host's loopback's (marked with `mark`).
fn own_end(
    fd: i32,
    own: &Record<Net>,
    mark: u8,
    proto: u8,
    v6: bool,
    src: Vec<u8>,
) -> Result<(Vec<u8>, u16, u16), i32> {
    if let Some(crate::fdmarks::Mark::NetBound { port, .. }) = crate::fdmarks::marked(fd) {
        let host = host_port_of(fd, false).ok_or(errno::EINVAL)?;
        let at = own.get().at.get(&(proto, port)).cloned();
        let src = at.filter(|a| !is_loopback(a)).unwrap_or(src);
        return Ok((src, port, host));
    }
    let (hb, len) = host_address(v6, true);
    let port = bind_host(fd, &hb, len)?;
    record_port(own, proto, port, port, Some(src.clone()));
    let key = proto | mark;
    crate::fdmarks::mark(fd, crate::fdmarks::Mark::NetBound { port, any: false, key });
    Ok((src, port, port))
}

/// Socket `fd`'s own end, as it reaches the Mac's networks beyond from the
/// namespace whose ports are `own`, from address `src`: a port of the
/// host's on every address, from which the host's connection leaves as
/// the Mac's; to the guest, a port of the namespace's at `src`.
fn own_end_beyond(
    fd: i32,
    own: &Record<Net>,
    mark: u8,
    proto: u8,
    v6: bool,
    src: Vec<u8>,
) -> Result<(), i32> {
    if matches!(crate::fdmarks::marked(fd), Some(crate::fdmarks::Mark::NetBound { .. })) {
        // Bound in the namespace (to the host's loopback): the host
        // answers for where that reaches.
        return Ok(());
    }
    let (hb, len) = host_address(v6, false);
    let port = bind_host(fd, &hb, len)?;
    record_port(own, proto, port, port, Some(src));
    let key = proto | mark;
    crate::fdmarks::mark(fd, crate::fdmarks::Mark::NetBound { port, any: false, key });
    Ok(())
}

/// The namespace port each socket last sent to, or connected to, where
/// nobody was bound (its datagrams went to [`sink`]): what its peer's
/// name reads as.
pub(crate) static SUNK: Mutex<std::collections::BTreeMap<i32, u16>> =
    Mutex::new(std::collections::BTreeMap::new());

/// This process's host loopback port (of IPv6 if `v6`) that nobody reads:
/// a datagram socket of fwe's bound to it and connected to itself, which
/// the host gives no one else's datagrams (it answers them with port
/// unreachable), held for as long as the process lives.
fn sink(v6: bool) -> Result<u16, i32> {
    static SINKS: [std::sync::OnceLock<Result<u16, i32>>; 2] =
        [std::sync::OnceLock::new(), std::sync::OnceLock::new()];
    *SINKS[v6 as usize].get_or_init(|| make_sink(v6))
}

fn make_sink(v6: bool) -> Result<u16, i32> {
    let fail = || crate::host::errno_to_linux(crate::host::last_errno());
    let fam = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    // SAFETY: plain host call.
    let s = unsafe { libc::socket(fam, libc::SOCK_DGRAM, 0) };
    if s < 0 {
        return Err(fail());
    }
    let s = crate::fdtable::reserve(s)?;
    let mut hb = [0u8; 28];
    let len = if v6 { 28 } else { 16 };
    #[cfg(target_os = "linux")]
    hb[0..2].copy_from_slice(&(fam as u16).to_ne_bytes());
    #[cfg(not(target_os = "linux"))]
    {
        hb[0] = len as u8;
        hb[1] = fam as u8;
    }
    set_loopback(&mut hb, v6);
    let mut hl = len as libc::socklen_t;
    // SAFETY: plain host calls on the socket made above, with a valid
    // address and out-parameters of the lengths given.
    let ok = unsafe {
        libc::bind(s, hb.as_ptr().cast(), len as libc::socklen_t) == 0
            && libc::getsockname(s, hb.as_mut_ptr().cast(), &mut hl) == 0
            && libc::connect(s, hb.as_ptr().cast(), hl) == 0
    };
    if !ok {
        let e = fail();
        // SAFETY: the socket made above.
        unsafe { libc::close(s) };
        return Err(e);
    }
    Ok(u16::from_be_bytes([hb[2], hb[3]]))
}

/// After datagram socket `fd` of a namespace sent or connected: a port the
/// host gave it then (it was bound to none) is recorded as the namespace's
/// too, as Linux binds one, so that what is sent back to it arrives.
pub fn used(fd: i32) {
    let Some(net) = current() else { return };
    if proto(fd) != UDP
        || crate::fdmarks::is_ping(fd)
        || matches!(crate::fdmarks::marked(fd), Some(crate::fdmarks::Mark::NetBound { .. }))
    {
        return;
    }
    let mut hb = [0u8; 128];
    let mut hl = hb.len() as libc::socklen_t;
    // SAFETY: valid out-parameters.
    if unsafe { libc::getsockname(fd, hb.as_mut_ptr().cast(), &mut hl) } != 0 {
        return;
    }
    let Some(a) = parse(&hb) else { return };
    if a.port == 0 {
        return;
    }
    let _ = net.update(|n| {
        n.ports.retain(|&(p, _), h| p != UDP || *h != a.port);
        n.ports.insert((UDP, a.port), a.port);
        Ok(())
    });
    crate::fdmarks::mark(fd, crate::fdmarks::Mark::NetBound { port: a.port, any: a.any, key: UDP });
}

/// A host address `hb` the guest is given back, as the namespace numbers
/// it: `local` for the socket's own (`getsockname`), else a peer's.
pub fn to_guest(fd: i32, hb: &mut [u8], local: bool) {
    let Some(a) = parse(hb) else { return };
    let net = current();
    let mark = crate::fdmarks::marked(fd);
    // A port fwe bound: of the namespace, of the initial namespace's links,
    // or a low loopback port of the host's that fwe mapped.
    if local && let Some(crate::fdmarks::Mark::NetBound { port, any, key }) = mark {
        set_port(hb, port);
        let table = match (&net, key & LINKS != 0) {
            (Some(n), _) => Some(&**n),
            (None, true) => host_links(),
            (None, false) => None,
        };
        if any {
            let zero = if a.v6 { 8..24 } else { 4..8 };
            hb[zero].iter_mut().for_each(|b| *b = 0);
        } else if let Some(at) = table.and_then(|t| t.get().at.get(&(key & !LINKS, port)).cloned())
        {
            set_addr(hb, &at);
        }
        return;
    }
    let proto = proto(fd);
    let dir: &[u8] = net.as_ref().map_or(&[][..], |n| n.dir());
    // Across links: who reached this namespace, or what this socket
    // reached, and where an accepted socket was reached.
    if crate::netlinks::any_paths() {
        let key = proto | if a.v6 { V6 } else { 0 };
        let found = if local {
            host_port_of(fd, true)
                .and_then(|peer| crate::netlinks::path_to(key, peer, dir))
                .map(|p| (p.dst, None))
        } else if let Some(p) = crate::netlinks::path_to(key, a.port, dir) {
            Some((p.src, Some(p.sport)))
        } else {
            host_port_of(fd, false)
                .and_then(|own| crate::netlinks::own_path(key, own))
                .filter(|p| p.dhost == a.port)
                .map(|p| (p.dst, Some(p.dport)))
        };
        if let Some((addr, port)) = found {
            set_addr(hb, &addr);
            if let Some(port) = port {
                set_port(hb, port);
                return;
            }
        }
    }
    let Some(net) = net else {
        // In the host's namespace, a low loopback port fwe mapped.
        if !local
            && a.loopback
            && a.port >= HOST_LOW
            && let Some(t) = host_low_ports()
        {
            let key = host_key(fd, &a);
            let found = t
                .get()
                .ports
                .iter()
                .find(|((p, _), h)| *p == key && **h == a.port)
                .map(|(k, _)| k.1);
            if let Some(port) = found {
                set_port(hb, port);
            }
        }
        return;
    };
    let found = net
        .get()
        .ports
        .iter()
        .find(|((p, _), h)| *p == proto && **h == a.port)
        .map(|((_, port), _)| *port);
    if let Some(port) = found {
        set_port(hb, port);
    } else if !local
        && proto == UDP
        && sink(a.v6) == Ok(a.port)
        && let Some(&port) = SUNK.lock().unwrap_or_else(|e| e.into_inner()).get(&fd)
    {
        // Connected where nobody was bound: the port it was given.
        set_port(hb, port);
    }
}

/// A socket with `mark`, bound in the namespace (to a port of the initial
/// namespace's links, or to a low loopback port of the host's that fwe
/// mapped), is closed: its port is free again unless another descriptor
/// of this process holds the socket, and its paths go.
pub fn closed(mark: Option<crate::fdmarks::Mark>) {
    let Some(crate::fdmarks::Mark::NetBound { port, key, .. }) = mark else { return };
    let net = current();
    let links = key & LINKS != 0;
    let key = key & !LINKS;
    let table: &Record<Net> = match (net.as_deref(), links) {
        (Some(n), _) => n,
        (None, true) => match host_links() {
            Some(t) => t,
            None => return,
        },
        (None, false) => match host_low_ports() {
            Some(t) => t,
            None => return,
        },
    };
    let host = table.get().ports.get(&(key, port)).copied();
    let _ = table.update(|n| {
        n.ports.remove(&(key, port));
        n.at.remove(&(key, port));
        Ok(())
    });
    if let Some(h) = host.filter(|_| (net.is_some() || links) && crate::netlinks::any_paths()) {
        crate::netlinks::forget_paths(key, h);
        crate::netlinks::forget_paths(key | V6, h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A socket made in a namespace belongs to it whichever namespace the
    /// thread is in when it uses the socket.
    #[test]
    fn a_socket_keeps_the_namespace_it_was_made_in() {
        let Ok(net) = Record::fresh("net", Net::default()) else { return };
        let net = Arc::new(net);
        set_thread(Some(Some(net.clone())));
        // SAFETY: plain host call.
        let inside = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        made(inside);
        set_thread(Some(None));
        // SAFETY: plain host call.
        let outside = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        made(outside);
        assert!(of(inside).is_some_and(|n| n.dir() == net.dir()));
        assert!(of(outside).is_none());
        // Used from the initial namespace, the first is its namespace's.
        assert!(as_socket(inside, current).is_some_and(|n| n.dir() == net.dir()));
        set_thread(Some(Some(net.clone())));
        assert!(as_socket(outside, current).is_none());
        set_thread(None);
        for fd in [inside, outside] {
            crate::fdmarks::closed(fd);
            // SAFETY: the sockets made above.
            unsafe { libc::close(fd) };
        }
    }
    /// A host IPv4 loopback address of `port`, host layout.
    fn loopback(port: u16) -> [u8; 16] {
        let mut hb = [0u8; 16];
        #[cfg(target_os = "linux")]
        hb[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        #[cfg(not(target_os = "linux"))]
        {
            hb[0] = 16;
            hb[1] = libc::AF_INET as u8;
        }
        set_loopback(&mut hb, false);
        set_port(&mut hb, port);
        hb
    }

    /// In a namespace, a datagram to a port nobody bound goes to the
    /// process's sink, never the host's port of that number; a stream is
    /// refused.
    #[test]
    fn nothing_sent_to_an_unbound_port_reaches_the_host() {
        let Ok(net) = Record::fresh("net", Net { lo_up: true, ..Net::default() }) else { return };
        set_thread(Some(Some(Arc::new(net))));
        // SAFETY: plain host calls.
        let (udp, tcp) = unsafe {
            (
                libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0),
                libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0),
            )
        };
        let mut hb = loopback(9999);
        assert_eq!(connect_prepare(udp, &mut hb), Ok(()));
        assert_eq!(u16::from_be_bytes([hb[2], hb[3]]), sink(false).unwrap());
        let mut hb = loopback(9999);
        assert_eq!(connect_prepare(tcp, &mut hb), Err(errno::ECONNREFUSED));
        set_thread(None);
        for fd in [udp, tcp] {
            // SAFETY: the sockets made above.
            unsafe { libc::close(fd) };
        }
    }
}
