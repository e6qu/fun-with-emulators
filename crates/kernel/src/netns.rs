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

pub(crate) static CURRENT: crate::firstlock::Mutex<Option<Arc<Record<Net>>>> =
    crate::firstlock::Mutex::new(None);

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

/// Whether the calling thread has a namespace of its own.
pub fn has_own() -> bool {
    THREAD.with(|t| t.borrow().is_some())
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
    // The initial namespace again, never left (a fork child's of a
    // process in it): nothing changes.
    if net.is_none() && !CURRENT.taken() {
        return;
    }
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
/// loopback or wildcard address, or (IPv6) an IPv4-mapped one.
struct Inet {
    v6: bool,
    port: u16,
    loopback: bool,
    any: bool,
    mapped: bool,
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
            mapped: false,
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
            mapped,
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

/// Make the address of an IPv6 socket's `hb` the IPv4-mapped loopback,
/// `::ffff:127.0.0.1`: where a dual-stack socket of a namespace is bound
/// on the host, which IPv4 clients reach too.
fn set_mapped_loopback(hb: &mut [u8]) {
    hb[8..24].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]);
}

/// Make the address the host's loopback: of IPv4, of IPv6, or for an IPv6
/// socket reaching IPv4 (`mapped`), the IPv4-mapped one.
fn set_host_loopback(hb: &mut [u8], v6: bool, mapped: bool) {
    if v6 && mapped {
        set_mapped_loopback(hb);
    } else {
        set_loopback(hb, v6);
    }
}

/// The address of host socket address `hb`: 4 bytes, or 16 for IPv6.
fn addr_of(hb: &[u8], v6: bool) -> Vec<u8> {
    if v6 { hb[8..24].to_vec() } else { hb[4..8].to_vec() }
}

/// Where a datagram that datagram socket `fd` received from host address
/// `from` was sent to, as the socket's namespace has it (`IP_PKTINFO`):
/// the address (4 bytes, or 16 for IPv6) and the index of the interface
/// that has it. That is the address the socket is bound to, else the one
/// the sender reached ([`crate::netlinks::Path`]), else, in a namespace of
/// fwe's, its loopback. `None`: a socket of the initial namespace with
/// none of these, which the Mac's own sockets reach; the host knows.
#[cfg(not(target_os = "linux"))]
pub(crate) fn destination(fd: i32, from: &[u8]) -> Option<(Vec<u8>, u32)> {
    let f = parse(from)?;
    let net = of(fd);
    let dir: &[u8] = net.as_ref().map_or(&[][..], |n| n.dir());
    let bound =
        match crate::fdmarks::marked_if(fd, |m| matches!(m, crate::fdmarks::Mark::NetBound { .. }))
        {
            Some(crate::fdmarks::Mark::NetBound { port, any: false, key }) => {
                let table = match (&net, key & LINKS != 0) {
                    (Some(n), _) => Some(&**n),
                    (None, true) => host_links(),
                    (None, false) => None,
                };
                table.and_then(|t| t.get().at.get(&(key & !LINKS, port)).cloned())
            }
            _ => None,
        };
    // An IPv6 socket's IPv4-mapped sender is an IPv4 one, or an IPv6
    // client of its on the IPv4-mapped loopback ([`connect_prepare`]).
    let proto = proto(fd);
    let keys: &[u8] = if !f.v6 {
        &[proto]
    } else if f.mapped {
        &[proto, proto | V6]
    } else {
        &[proto | V6]
    };
    let reached = bound.or_else(|| {
        keys.iter().find_map(|&k| crate::netlinks::path_to(k, f.port, dir)).map(|p| p.dst)
    });
    let dst = match reached {
        Some(d) => d,
        None if net.is_some() => {
            if f.v6 && !f.mapped {
                crate::netlink::LOOPBACK_V6.to_vec()
            } else {
                vec![127, 0, 0, 1]
            }
        }
        None => return None,
    };
    let ifs = crate::netlinks::interfaces_of(dir);
    let index = ifs
        .iter()
        .find(|i| i.addrs.iter().any(|a| a.addr == dst))
        .or_else(|| is_loopback(&dst).then(|| ifs.iter().find(|i| i.hw_type == 772)).flatten())
        .map_or(0, |i| i.index);
    Some((dst, index))
}

/// The device of index `index` of socket `fd`'s namespace a packet to
/// `dst` came through: its index and `ARPHRD_*` type (the loopback's for a
/// loopback address).
#[cfg(not(target_os = "linux"))]
pub(crate) fn device(fd: i32, index: u32, dst: &[u8]) -> (u32, u16) {
    let net = of(fd);
    let dir: &[u8] = net.as_ref().map_or(&[][..], |n| n.dir());
    let ifs = crate::netlinks::interfaces_of(dir);
    let found = ifs.iter().find(|i| index != 0 && i.index == index).or_else(|| {
        ifs.iter()
            .find(|i| i.addrs.iter().any(|a| a.addr == dst))
            .or_else(|| is_loopback(dst).then(|| ifs.iter().find(|i| i.hw_type == 772)).flatten())
    });
    match found {
        Some(i) => (i.index, i.hw_type),
        None => (index, if is_loopback(dst) { 772 } else { 1 }),
    }
}

/// Whether `addr` (4 bytes, or 16 for IPv6) is an address of socket
/// `fd`'s namespace, which a datagram can be sent from (`IP_PKTINFO`).
#[cfg(not(target_os = "linux"))]
pub(crate) fn is_local(fd: i32, addr: &[u8]) -> bool {
    let net = of(fd);
    let dir: &[u8] = net.as_ref().map_or(&[][..], |n| n.dir());
    is_loopback(addr)
        || crate::netlinks::interfaces_of(dir)
            .iter()
            .any(|i| i.addrs.iter().any(|a| a.addr == addr))
}

/// Whether socket `fd`'s namespace has an interface of index `index`.
#[cfg(not(target_os = "linux"))]
pub(crate) fn has_interface(fd: i32, index: u32) -> bool {
    let net = of(fd);
    let dir: &[u8] = net.as_ref().map_or(&[][..], |n| n.dir());
    crate::netlinks::interfaces_of(dir).iter().any(|i| i.index == index)
}

/// Host socket address `hb`'s address and port, for a trace note.
#[cfg(not(target_os = "linux"))]
pub(crate) fn shown(hb: &[u8]) -> Option<(Vec<u8>, u16)> {
    let a = parse(hb)?;
    Some((addr_of(hb, a.v6), a.port))
}

/// The address `hb` names as routing sees it: an IPv4-mapped IPv6 one as
/// its IPv4 address, which its packets are.
fn route_addr(hb: &[u8], a: &Inet) -> Vec<u8> {
    if a.mapped { hb[20..24].to_vec() } else { addr_of(hb, a.v6) }
}

/// Make the address of `hb` (of an IPv6 socket if `v6`) `a`: an IPv4
/// address in an IPv6 socket's is its IPv4-mapped one.
fn put_addr(hb: &mut [u8], a: &[u8], v6: bool) {
    if v6 && a.len() == 4 {
        hb[8..20].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
        hb[20..24].copy_from_slice(a);
    } else {
        set_addr(hb, a);
    }
}

/// Whether the namespace's port `port` of `proto` (of IPv4) is a
/// dual-stack IPv6 socket's ([`Net::dual`]), which holds the port of IPv6
/// too.
fn dual(net: &Net, proto: u8, port: u16) -> bool {
    net.dual.contains(&(proto, port))
}

/// The key of a port of `proto` in a namespace's table: of IPv6 (with
/// [`V6`]), or of IPv4, which a dual-stack IPv6 socket's port and one at
/// an IPv4-mapped address are too.
fn port_key(proto: u8, v6: bool) -> u8 {
    proto | if v6 { V6 } else { 0 }
}

/// The host port behind the namespace's port `port` of `proto` that a
/// client reaches at address `dst` (4 bytes, or 16 for IPv6): an IPv4
/// socket's or a dual-stack one's for IPv4; an IPv6 socket's, or a
/// dual-stack one's on the wildcard, for IPv6. Bound to an address, a
/// port is reached only at it.
fn lookup(net: &Net, proto: u8, port: u16, dst: &[u8]) -> Option<u16> {
    let at = |key: u8| {
        net.ports
            .get(&(key, port))
            .filter(|_| net.at.get(&(key, port)).is_none_or(|a| a == dst))
            .copied()
    };
    if dst.len() == 16 {
        at(port_key(proto, true)).or_else(|| at(proto).filter(|_| dual(net, proto, port)))
    } else {
        at(proto)
    }
}

/// Whether socket `fd` has a port on the host (is bound).
pub fn has_port(fd: i32) -> bool {
    host_port_of(fd, false).is_some_and(|p| p != 0)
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

/// The host port the namespace's port `port` of `proto` is bound to.
fn host_port(net: &Record<Net>, proto: u8, port: u16) -> Option<u16> {
    net.get().ports.get(&(proto, port)).copied()
}

/// Whether host loopback port `host` of `proto`, behind a port of a
/// namespace's or of the initial namespace's links, is still bound by
/// someone (a mapping to it is not stale), as a bind with `reuse` (the
/// binder's `SO_REUSEADDR`) sees it: Linux lets such a bind take a port
/// that only connections in `TIME_WAIT` hold, and so does the host's
/// probe. Every such host socket is at IPv4's loopback, or an IPv6 one at
/// the IPv4-mapped loopback, which a bind of IPv4's meets.
fn in_use(proto: u8, host: u16, reuse: bool) -> bool {
    let (mut hb, len) = host_address(false, true);
    set_port(&mut hb, host);
    let ty = if proto == UDP { libc::SOCK_DGRAM } else { libc::SOCK_STREAM };
    // SAFETY: plain host calls on a socket of our own, closed after.
    unsafe {
        let s = libc::socket(libc::AF_INET, ty, 0);
        if s < 0 {
            return true;
        }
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
        // (An IPv4-mapped address is the IPv4 one.)
        let addr = route_addr(hb, &a);
        if crate::netlinks::has_addr(b"", &addr) {
            let t = host_links().ok_or(errno::ENOMEM)?;
            let proto = proto(fd);
            if a.mapped && crate::net::v6_only(fd) {
                return Err(errno::EINVAL);
            }
            let key = port_key(proto, a.v6 && !a.mapped);
            if a.port != 0 {
                if a.port < crate::sysctl::unprivileged_port_start() && !may_low {
                    return Err(errno::EACCES);
                }
                if let Some(h) = host_port(t, key, a.port)
                    && in_use(proto, h, reuses_addr(fd))
                {
                    return Err(errno::EADDRINUSE);
                }
            }
            // An IPv6 socket on the IPv4-mapped loopback, as a
            // namespace's are, its `IPV6_V6ONLY` fwe's to keep.
            if a.v6 {
                crate::net::keep_v6only(fd);
            }
            set_host_loopback(hb, a.v6, a.v6);
            set_port(hb, 0);
            return Ok(Some(Plan {
                proto: key,
                port: a.port,
                any: false,
                at: Some(addr),
                links: true,
                dual: false,
            }));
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
    Ok(Some(Plan { proto: key, port: a.port, any: false, at: None, links: false, dual: false }))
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
    /// A dual-stack IPv6 socket's ([`Net::dual`]).
    dual: bool,
}

/// Before `bind` of `fd` to the host address `hb` (an inet one): check the
/// address and make it a host loopback address with an ephemeral port, as
/// the namespace's port is to be. `may_low` says the caller can bind a
/// port below 1024.
pub fn bind_prepare(fd: i32, hb: &mut [u8], may_low: bool) -> Result<Option<Plan>, i32> {
    let Some(net) = current() else { return host_bind_prepare(fd, hb, may_low) };
    let Some(a) = parse(hb) else { return Ok(None) };
    // (An IPv4-mapped address is the IPv4 one.)
    let addr = route_addr(hb, &a);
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
    // An IPv6 socket's port is of IPv4 where it takes IPv4: on the
    // wildcard unless it is `IPV6_V6ONLY` (dual-stack, holding the port of
    // IPv6 too), or at an IPv4-mapped address, which an `IPV6_V6ONLY`
    // one cannot bind.
    let only = a.v6 && crate::net::v6_only(fd);
    if a.mapped && only {
        return Err(errno::EINVAL);
    }
    let dual_stack = a.v6 && a.any && !only;
    let key = port_key(proto, a.v6 && !a.mapped && !dual_stack);
    if a.port != 0 {
        if a.port < crate::sysctl::unprivileged_port_start() && !may_low {
            return Err(errno::EACCES);
        }
        let reuse = reuses_addr(fd);
        let t = net.get();
        let held = |k: u8| host_port(&net, k, a.port).is_some_and(|h| in_use(proto, h, reuse));
        let v6 = port_key(proto, true);
        if held(key)
            || dual_stack && held(v6)
            || key == v6 && dual(&t, proto, a.port) && held(proto)
        {
            return Err(errno::EADDRINUSE);
        }
    }
    // An IPv6 socket's host socket is on the IPv4-mapped loopback, which
    // IPv4 and IPv6 clients alike reach: the table says which do.
    set_host_loopback(hb, a.v6, a.v6);
    set_port(hb, 0);
    Ok(Some(Plan {
        proto: key,
        port: a.port,
        any: a.any,
        at: (!a.any).then_some(addr),
        links: false,
        dual: dual_stack,
    }))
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
    record_port(table, plan.proto, port, host, plan.at, plan.dual);
    let key = plan.proto | if plan.links { LINKS } else { 0 };
    crate::fdmarks::mark(fd, crate::fdmarks::Mark::NetBound { port, any: plan.any, key });
}

/// Record port `port` of `proto` in `table` as host port `host`, bound to
/// address `at` (`None`: the wildcard).
fn record_port(
    table: &Record<Net>,
    proto: u8,
    port: u16,
    host: u16,
    at: Option<Vec<u8>>,
    dual: bool,
) {
    let _ = table.update(|n| {
        // (A mapping to the same host port is a stale one, of either
        // family: every host socket behind one is at IPv4's level.)
        n.ports.retain(|&(p, _), h| p & !V6 != proto & !V6 || *h != host);
        n.ports.insert((proto, port), host);
        n.at.retain(|k, _| n.ports.contains_key(k));
        n.dual.retain(|k| n.ports.contains_key(k));
        if dual {
            n.dual.insert((proto, port));
        } else {
            n.dual.remove(&(proto, port));
        }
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
    if crate::trace::file().is_some()
        && let Some(a) = parse(hb)
    {
        let at = current().map(|n| String::from_utf8_lossy(n.dir()).into_owned());
        note_path(fd, &addr_of(hb, a.v6), a.port, &format!("sent from namespace {at:?}"));
    }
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
    let dst = route_addr(hb, &a);
    // An IPv6 socket's host socket reaches the namespace's sockets on the
    // IPv4-mapped loopback, where theirs are ([`bind_prepare`]).
    match lookup(&net.get(), proto, a.port, &dst) {
        Some(h) => {
            // Of IPv6, or to another loopback address than 127.0.0.1: its
            // own end there first, its path naming both ends as they are
            // here ([`to_guest`]) and where it went ([`destination`]). Its
            // source is the address Linux's route gives: ::1, or
            // 127.0.0.1 for any IPv4 loopback address.
            let conv6 = a.v6 && !a.mapped;
            if conv6 || dst != [127, 0, 0, 1] {
                let key = port_key(proto, conv6);
                let src = if conv6 { dst.clone() } else { vec![127, 0, 0, 1] };
                let (src, sport, shost) = own_end(fd, &net, 0, key, a.v6, a.v6, src)?;
                let path = crate::netlinks::Path {
                    src,
                    sport,
                    dst: dst.clone(),
                    dport: a.port,
                    dhost: h,
                    owner: (0, 0),
                };
                crate::netlinks::set_path(key, shost, net.dir(), path);
            }
            // The host socket behind it is on the host's loopback (an IPv6
            // one at the IPv4-mapped loopback), whichever loopback address
            // of the namespace's it was reached at.
            set_host_loopback(hb, a.v6, a.v6);
            set_port(hb, h);
        }
        // A stream to a port nobody bound here is refused; a datagram goes
        // where nobody reads it.
        None if proto == TCP => return Err(errno::ECONNREFUSED),
        None => {
            set_host_loopback(hb, a.v6, a.v6);
            set_port(hb, sink(false)?);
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
    // (An IPv4-mapped address is IPv4 to the routes, its packets IPv4.)
    let dst = route_addr(hb, a);
    let marked =
        crate::fdmarks::marked_if(fd, |m| matches!(m, crate::fdmarks::Mark::NetBound { .. }));
    // An IPv6 socket of a namespace, or bound by fwe in the initial one, is
    // on the IPv4-mapped loopback; another of the initial namespace is the
    // host's own.
    let on_mapped =
        a.v6 && (!from.is_empty() || matches!(marked, Some(crate::fdmarks::Mark::NetBound { .. })));
    let sunk = |hb: &mut [u8]| -> Result<u16, i32> {
        set_host_loopback(hb, a.v6, on_mapped);
        let s = sink(a.v6 && !on_mapped)?;
        set_port(hb, s);
        SUNK.lock().unwrap_or_else(|e| e.into_inner()).insert(fd, a.port);
        Ok(s)
    };
    // The socket's own end, if bound: its address (unless the wildcard
    // or a loopback one) and port.
    let (bound, sport) = match marked {
        Some(crate::fdmarks::Mark::NetBound { port, key, .. }) => {
            let at = own.get().at.get(&(key & !LINKS, port)).cloned();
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
        put_addr(hb, &r.dst, a.v6);
        set_port(hb, r.dport);
    }
    // Of IPv6 (not to an IPv4-mapped address): its port of IPv6's.
    let conv6 = a.v6 && !a.mapped;
    let key = port_key(proto, conv6);
    if from.is_empty() && (r.beyond || mac) {
        // The host's own route, or one of the Mac's own addresses: the
        // socket is the host's.
        return Ok(());
    }
    if r.beyond {
        note_path(fd, &dst, a.port, &format!("beyond, to {:?} port {}", r.dst, r.dport));
        return own_end_beyond(fd, own, mark, key, a.v6, r.src);
    }
    // The host port behind the namespace's port reached: none for one of
    // the Mac's own addresses (its own sockets), nor for a link's address
    // of the initial namespace that nothing of fwe's is bound at.
    let target = if mac {
        None
    } else {
        let there = table_of(&r.ns)?;
        Some(lookup(&there.get(), proto, r.dport, &r.dst))
    };
    let macs = match target {
        None => true,
        Some(found) => found.is_none() && r.ns.is_empty(),
    };
    // An IPv6 socket reaches fwe's sockets (and its sink) on the
    // IPv4-mapped loopback; the Mac's own on its own loopback, unless to
    // an IPv4 address.
    let mapped = a.v6 && (a.mapped || !macs);
    let (_, sport, shost) = own_end(fd, own, mark, key, a.v6, mapped, r.src)?;
    let dhost = match target {
        // One of the Mac's own addresses: its own sockets.
        None => r.dport,
        Some(found) => match found {
            Some(h) => {
                set_host_loopback(hb, a.v6, mapped);
                set_port(hb, h);
                h
            }
            // A link's address in the initial namespace with nothing of
            // fwe's bound there: the Mac's own sockets, which listen on
            // every address, on its loopback.
            None if r.ns.is_empty() => {
                set_host_loopback(hb, a.v6, mapped);
                set_port(hb, r.dport);
                r.dport
            }
            None if proto == TCP => {
                note_path(fd, &dst, a.port, "refused: nothing bound there");
                return Err(errno::ECONNREFUSED);
            }
            // A datagram goes where nobody reads it, on no path.
            None => {
                note_path(fd, &dst, a.port, "lost: nothing bound there");
                return sunk(hb).map(|_| ());
            }
        },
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
    let Some(r) = walked(local, peer)? else { return Ok(None) };
    let (Some(l), Some(p)) = (parse(local), parse(peer)) else { return Ok(None) };
    let mut to = [0u8; 28];
    let len = if l.v6 { 28 } else { 16 };
    to[..len].copy_from_slice(&local[..len]);
    let dst = addr_of(local, l.v6);
    let mac = r.beyond || r.ns.is_empty() && !crate::netlinks::has_addr(b"", &r.dst);
    let dhost = if mac {
        set_addr(&mut to, &r.dst);
        r.dport
    } else {
        let there = table_of(&r.ns)?;
        // fwe's sockets, for an IPv6 connection on the IPv4-mapped
        // loopback ([`bind_prepare`]); the Mac's own on its own.
        let found = lookup(&there.get(), TCP, r.dport, &r.dst);
        set_host_loopback(&mut to, l.v6, l.v6 && found.is_some());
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

/// Where the initial namespace's rules send a TCP connection from `peer`
/// to `local` (host addresses): `None` where they leave it. Whether
/// anything listens there is the connection's own outcome ([`inbound`]).
#[cfg(not(target_os = "linux"))]
fn walked(local: &[u8], peer: &[u8]) -> Result<Option<crate::netlinks::Reach>, i32> {
    let (Some(l), Some(p)) = (parse(local), parse(peer)) else { return Ok(None) };
    let dst = addr_of(local, l.v6);
    let src = addr_of(peer, p.v6);
    let here = p.loopback
        || crate::host::interfaces().iter().any(|f| f.addrs.iter().any(|a| a.addr == src));
    let r = if here {
        crate::netlinks::reach(b"", TCP, &dst, l.port, Some(&src), p.port)?
    } else {
        crate::netlinks::arrive(TCP, &dst, l.port, &src, p.port)?
    };
    Ok((r.dst != dst || r.dport != l.port).then_some(r))
}

/// Whether the initial namespace's rules translate a connection from the
/// Mac's loopback to a socket listening at host address `local` (on the
/// wildcard: one to the loopback), whether or not anything listens where
/// they send it yet (a container's server starts after the socket for its
/// published port is made).
#[cfg(not(target_os = "linux"))]
pub(crate) fn translated(local: &[u8]) -> bool {
    matches!(translation(local), Ok(Some(_)))
}

/// Where the initial namespace's rules send a connection from the Mac's
/// loopback to a socket listening at host address `local` ([`translated`]):
/// `None` where they leave it.
#[cfg(not(target_os = "linux"))]
pub(crate) fn translation(local: &[u8]) -> Result<Option<crate::netlinks::Reach>, i32> {
    let Some(l) = parse(local) else { return Ok(None) };
    let mut at = local.to_vec();
    if l.any {
        set_loopback(&mut at, l.v6);
    }
    let mut peer = at.clone();
    set_loopback(&mut peer, l.v6);
    // (An ephemeral port of the Mac's.)
    set_port(&mut peer, 49152);
    walked(&at, &peer)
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

/// Socket `fd`'s own end (of IPv6 if `v6`, reaching IPv4 through the
/// IPv4-mapped loopback if `mapped`), as it reaches another address than
/// a loopback one from the namespace whose ports are `own`, from address
/// `src` its route gives: its address (the one it is bound to, if not a loopback
/// one or the wildcard), its port in the namespace and the host's. A
/// socket bound to none is bound now, to a port of the namespace's that is
/// the host's loopback's (marked with `mark`), under `key` ([`port_key`]).
fn own_end(
    fd: i32,
    own: &Record<Net>,
    mark: u8,
    key: u8,
    v6: bool,
    mapped: bool,
    src: Vec<u8>,
) -> Result<(Vec<u8>, u16, u16), i32> {
    if let Some(crate::fdmarks::Mark::NetBound { port, key, .. }) =
        crate::fdmarks::marked_if(fd, |m| matches!(m, crate::fdmarks::Mark::NetBound { .. }))
    {
        let host = host_port_of(fd, false).ok_or(errno::EINVAL)?;
        let at = own.get().at.get(&(key & !LINKS, port)).cloned();
        let src = at.filter(|a| !is_loopback(a)).unwrap_or(src);
        return Ok((src, port, host));
    }
    // An IPv6 socket reaching IPv4 on the IPv4-mapped loopback, which
    // that reaches.
    let (mut hb, len) = host_address(v6, true);
    if v6 && mapped {
        set_mapped_loopback(&mut hb);
    }
    let port = bind_host(fd, &hb, len)?;
    record_port(own, key, port, port, Some(src.clone()), false);
    crate::fdmarks::mark(fd, crate::fdmarks::Mark::NetBound { port, any: false, key: key | mark });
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
    key: u8,
    v6: bool,
    src: Vec<u8>,
) -> Result<(), i32> {
    if crate::fdmarks::marked_if(fd, |m| matches!(m, crate::fdmarks::Mark::NetBound { .. }))
        .is_some()
    {
        // Bound in the namespace (to the host's loopback): the host
        // answers for where that reaches.
        return Ok(());
    }
    let (hb, len) = host_address(v6, false);
    let port = bind_host(fd, &hb, len)?;
    record_port(own, key, port, port, Some(src), false);
    crate::fdmarks::mark(fd, crate::fdmarks::Mark::NetBound { port, any: false, key: key | mark });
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
        || crate::fdmarks::marked_if(fd, |m| matches!(m, crate::fdmarks::Mark::NetBound { .. }))
            .is_some()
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
    // On the wildcard: an IPv6 socket's port is dual-stack unless it is
    // `IPV6_V6ONLY`, as Linux binds one.
    let only = a.v6 && crate::net::v6_only(fd);
    let key = port_key(UDP, only);
    record_port(&net, key, a.port, a.port, None, a.v6 && !only);
    crate::fdmarks::mark(fd, crate::fdmarks::Mark::NetBound { port: a.port, any: a.any, key });
}

/// A host address `hb` the guest is given back, as the namespace numbers
/// it: `local` for the socket's own (`getsockname`), else a peer's.
pub fn to_guest(fd: i32, hb: &mut [u8], local: bool) {
    let Some(a) = parse(hb) else { return };
    let net = current();
    let mark =
        crate::fdmarks::marked_if(fd, |m| matches!(m, crate::fdmarks::Mark::NetBound { .. }));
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
            put_addr(hb, &at, a.v6);
        }
        return;
    }
    let proto = proto(fd);
    let dir: &[u8] = net.as_ref().map_or(&[][..], |n| n.dir());
    // Across links: who reached this namespace, or what this socket
    // reached, and where an accepted socket was reached.
    if crate::netlinks::any_paths() {
        // An IPv6 socket's IPv4-mapped name is of an IPv4 path (an IPv4
        // client of a dual-stack socket), or of an IPv6 client's of one
        // ([`connect_link`]).
        let keys: &[u8] = if !a.v6 {
            &[proto]
        } else if a.mapped {
            &[proto, proto | V6]
        } else {
            &[proto | V6]
        };
        let found = keys.iter().find_map(|&key| {
            if local {
                host_port_of(fd, true)
                    .and_then(|peer| crate::netlinks::path_to(key, peer, dir))
                    .map(|p| (p.dst, None))
            } else if let Some(p) = host_port_of(fd, false)
                .and_then(|own| crate::netlinks::own_path(key, own))
                .filter(|p| p.dhost == a.port)
            {
                // What this socket reached answers as the address it was
                // sent to, as conntrack undoes a DNAT on a reply.
                Some((p.dst, Some(p.dport)))
            } else {
                crate::netlinks::path_to(key, a.port, dir).map(|p| (p.src, Some(p.sport)))
            }
        });
        if let Some((addr, port)) = found {
            put_addr(hb, &addr, a.v6);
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
    // (Of either family: every host socket behind a port is at IPv4's
    // level.)
    let found = net
        .get()
        .ports
        .iter()
        .find(|((p, _), h)| *p & !V6 == proto && **h == a.port)
        .map(|((_, port), _)| *port);
    if let Some(port) = found {
        set_port(hb, port);
    } else if !local
        && proto == UDP
        && (sink(false) == Ok(a.port) || sink(a.v6) == Ok(a.port))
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
        n.dual.remove(&(key, port));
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

    /// The host's sockets behind fwe's ports are an IPv4 one at its
    /// loopback, or an IPv6 one at the IPv4-mapped loopback: the probe of
    /// a mapping's host port, a bind of IPv4's, meets either, and an IPv4
    /// client reaches the IPv6 one. In a process of its own: a process
    /// another test starts holds a copy of the listener until it execs,
    /// and the port is checked free once the test closes its own.
    #[test]
    fn an_ipv4_probe_meets_a_socket_at_the_mapped_loopback() {
        if !crate::alone::in_own_process(
            module_path!(),
            "an_ipv4_probe_meets_a_socket_at_the_mapped_loopback",
        ) {
            return;
        }
        let (mut hb, len) = host_address(true, false);
        set_mapped_loopback(&mut hb);
        // SAFETY: plain host calls on sockets of the test's own, closed
        // after.
        unsafe {
            let s = libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0);
            assert!(s >= 0);
            assert_eq!(libc::bind(s, hb.as_ptr().cast(), len as libc::socklen_t), 0);
            assert_eq!(libc::listen(s, 1), 0);
            let port = host_port_of(s, false).unwrap();
            assert!(in_use(TCP, port, false));
            assert!(in_use(TCP, port, true));
            let (mut to, tl) = host_address(false, true);
            set_port(&mut to, port);
            let c = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            assert_eq!(libc::connect(c, to.as_ptr().cast(), tl as libc::socklen_t), 0);
            // The connection on the port taken and aborted as it closes:
            // one left in the listener's queue goes when the peer's
            // packets are handled, which Linux does after the calls that
            // sent them return.
            let a = libc::accept(s, std::ptr::null_mut(), std::ptr::null_mut());
            assert!(a >= 0);
            let abort = libc::linger { l_onoff: 1, l_linger: 0 };
            let ll = std::mem::size_of::<libc::linger>() as libc::socklen_t;
            libc::setsockopt(a, libc::SOL_SOCKET, libc::SO_LINGER, (&raw const abort).cast(), ll);
            libc::close(a);
            libc::close(c);
            libc::close(s);
            assert!(!in_use(TCP, port, true), "port {port} taken: {}", holders(port));
        }
    }

    /// The host's TCP sockets on local port `port`, as Linux lists them
    /// (`/proc/net/tcp` and `tcp6`: state in hex, `06` TIME_WAIT, `0A`
    /// LISTEN), for a failure's message; none elsewhere.
    fn holders(port: u16) -> String {
        let at = format!(":{port:04X}");
        ["/proc/net/tcp", "/proc/net/tcp6"]
            .iter()
            .filter_map(|f| std::fs::read_to_string(f).ok())
            .flat_map(|t| t.lines().map(str::to_owned).collect::<Vec<_>>())
            .filter(|l| l.split_whitespace().nth(1).is_some_and(|local| local.ends_with(&at)))
            .collect::<Vec<_>>()
            .join("; ")
    }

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
