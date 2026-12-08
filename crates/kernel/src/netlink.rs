//! `AF_NETLINK` sockets of the `NETLINK_ROUTE` family, in a network
//! namespace of fwe's: what a container runtime asks of its loopback
//! interface.
//!
//! The guest's descriptor is one end of a host datagram socket pair, so
//! receiving from it, `poll` and `epoll` are the host's own. A request
//! the guest sends is answered at once: fwe writes each reply message to
//! the other end, where the guest receives it, as the kernel queues
//! replies on the socket. The namespace has one interface, `lo` (index
//! 1), which `RTM_GETLINK` describes (with the MTU `SIOCSIFMTU` gave it),
//! `RTM_NEWLINK` brings up or down and `RTM_NEWADDR` gives its own
//! addresses, 127.0.0.1/8 and ::1/128 (both with `CAP_NET_ADMIN`; bringing
//! it up gives them too, as Linux does), and whose addresses `RTM_GETADDR`
//! lists; `RTM_GETROUTE` dumps the namespace's routes or finds the one to
//! an address ([`crate::routes`]); `RTM_GETNEIGH` the host's neighbours
//! in the initial namespace, none in one of fwe's; any other request, or
//! address, is
//! answered with `EOPNOTSUPP`, as the kernel answers one it has no handler
//! for.
//!
//! In the initial network namespace, whose interfaces are the host's, fwe
//! describes each of them ([`crate::host::interfaces`], the host's `lo0`
//! as `lo`) with its addresses, as the interface requests (`SIOCGIFCONF`)
//! do: bringing `lo` up changes nothing, and any other change is refused
//! (`EPERM`). Such a socket also
//! carries what the kernel itself sends it: a message queue's
//! notification ([`crate::mqueue`]), for which [`bind_for_notify`] gives
//! the socket a host address another process can send to.
//!
//! A socket's own options (`SOL_NETLINK`) are Linux's, checked as Linux
//! checks them and kept, its groups too ([`setsockopt`], [`getsockopt`]);
//! no group is sent to.

use crate::fdmarks::{self, Mark};
use fwe_abi::{err, errno};
use std::collections::HashMap;
use std::sync::Mutex;

pub const AF_NETLINK: u64 = 16;
const NETLINK_ROUTE: u64 = 0;
/// `SOL_NETLINK`, the level of a netlink socket's own options.
pub const SOL_NETLINK: u64 = 270;

/// `SOL_NETLINK` options.
const NETLINK_ADD_MEMBERSHIP: u64 = 1;
const NETLINK_DROP_MEMBERSHIP: u64 = 2;
const NETLINK_LISTEN_ALL_NSID: u64 = 8;
const NETLINK_LIST_MEMBERSHIPS: u64 = 9;
const NETLINK_CAP_ACK: u64 = 10;
/// The options Linux keeps as a socket's flags, on or off:
/// `NETLINK_PKTINFO`, `NETLINK_BROADCAST_ERROR`, `NETLINK_NO_ENOBUFS`,
/// `NETLINK_LISTEN_ALL_NSID`, `NETLINK_CAP_ACK`, `NETLINK_EXT_ACK` and
/// `NETLINK_GET_STRICT_CHK`.
const FLAG_OPTIONS: [u64; 7] = [3, 4, 5, 8, 10, 11, 12];
/// The multicast groups of `NETLINK_ROUTE` (`RTNLGRP_MAX` of Linux 6.12).
const ROUTE_GROUPS: u32 = 36;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;
/// Neighbour attributes (`NDA_*`) and states (`NUD_*`).
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NDA_CACHEINFO: u16 = 3;
const NDA_PROBES: u16 = 4;
const NUD_INCOMPLETE: u16 = 0x01;
const NUD_REACHABLE: u16 = 0x02;
const NUD_PERMANENT: u16 = 0x80;
/// Route attributes (`RTA_*`).
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;
const RTA_PREF: u16 = 20;
/// A route found for one address (`ip route get`): `RTM_F_CLONED`, and
/// `RTCF_LOCAL` for a local one.
const RTM_F_CLONED: u32 = 0x200;
const RTCF_LOCAL: u32 = 0x8000_0000;

const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
/// A new request's flags: replace what is there, or fail if it is there.
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_RUNNING: u32 = 0x40;
const IFF_LOWER_UP: u32 = 0x10000;
const ARPHRD_LOOPBACK: u16 = 772;

use crate::host::{IfAddr, Interface};

const ARPHRD_ETHER: u16 = 1;
const IFA_BROADCAST: u16 = 4;
const IFLA_ADDRESS: u16 = 1;
const IFLA_BROADCAST: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINK: u16 = 5;
const IFLA_MASTER: u16 = 10;
const IFLA_TXQLEN: u16 = 13;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_PID: u16 = 19;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_LINK_NETNSID: u16 = 37;
/// `IFLA_LINKINFO`'s: the kind, its data, and a veth's peer in that.
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;
/// An attribute holding attributes (`NLA_F_NESTED`).
const NLA_F_NESTED: u16 = 0x8000;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;

/// The header every netlink message starts with.
const HEADER: usize = 16;

/// One netlink socket: the host end fwe answers through, the port it is
/// bound to, and the type the guest made it with.
pub(crate) struct Sock {
    peer: i32,
    port: u32,
    ty: i32,
    /// Its family: `NETLINK_ROUTE`, or `NETLINK_NETFILTER`
    /// ([`crate::nftables`]).
    protocol: u8,
    /// Who opened it, whose `CAP_NET_ADMIN` changing a link needs.
    opener: Opener,
    /// The network namespace it was made in, which it answers for (none:
    /// the initial one).
    net: Option<std::sync::Arc<crate::shared::Record<crate::ns::Net>>>,
    /// The host path the guest's end is bound to, once a message queue's
    /// notification is to come to it ([`bind_for_notify`]), and the host
    /// process that bound it (which alone removes it: a fork child that
    /// closes its copy leaves it).
    bound: Option<(Vec<u8>, i32)>,
    /// Its `SOL_NETLINK` options.
    opts: Opts,
}

/// The credentials a netlink socket was opened with, which Linux asks a
/// capability of (`netlink_ns_capable`): the opener's user namespace (its
/// record's directory), effective uid, and whether its effective set had
/// `CAP_NET_ADMIN`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Opener {
    pub userns: Vec<u8>,
    pub euid: u32,
    pub net_admin: bool,
}

impl Opener {
    fn encode(&self, e: &mut crate::snapshot::Enc) {
        e.bytes(&self.userns);
        e.u32(self.euid);
        e.bool(self.net_admin);
    }

    fn decode(d: &mut crate::snapshot::Dec) -> Opener {
        Opener { userns: d.bytes(), euid: d.u32(), net_admin: d.bool() }
    }

    /// Whether it has `CAP_NET_ADMIN` over network namespace `net` (its
    /// record's directory; empty: the initial one).
    fn admin_over(&self, net: &[u8]) -> bool {
        let owner = if net.is_empty() { Vec::new() } else { crate::ns::owner_dir(net) };
        crate::userns::capable_of(&self.userns, &owner, self.euid, self.net_admin)
    }
}

/// A netlink socket's own options, as Linux keeps them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Opts {
    /// The flag options set: bit `n` for option `n` ([`FLAG_OPTIONS`]).
    flags: u32,
    /// The multicast groups joined, bit `n` for group `n + 1`; `None`
    /// until the socket first names a group (by `bind` or
    /// `NETLINK_ADD_MEMBERSHIP`), as Linux has no groups for it till then.
    groups: Option<u64>,
}

impl Opts {
    fn encode(&self, e: &mut crate::snapshot::Enc) {
        e.u32(self.flags);
        e.bool(self.groups.is_some());
        e.u64(self.groups.unwrap_or(0));
    }

    fn decode(d: &mut crate::snapshot::Dec) -> Opts {
        let flags = d.u32();
        let (some, groups) = (d.bool(), d.u64());
        Opts { flags, groups: some.then_some(groups) }
    }

    fn has(&self, opt: u64) -> bool {
        self.flags & (1 << opt) != 0
    }
}

/// The most a socket's queue holds, and the largest request: Linux's
/// default socket buffer.
const BUFFER: usize = 212_992;

/// `NLM_F_CAPPED`: an acknowledgement carries only the request's header.
const NLM_F_CAPPED: u16 = 0x100;

/// The sockets, by the inode of the guest's end (which its duplicates
/// share).
pub(crate) static SOCKS: Mutex<Option<HashMap<u64, Sock>>> = Mutex::new(None);

fn socks<R>(f: impl FnOnce(&mut HashMap<u64, Sock>) -> R) -> R {
    let mut g = SOCKS.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(HashMap::new))
}

#[allow(clippy::unnecessary_cast)] // `ino_t` differs by host
fn inode(fd: i32) -> Option<u64> {
    // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-parameter.
    (unsafe { libc::fstat(fd, &mut st) } == 0).then_some(st.st_ino as u64)
}

/// Whether `fd` is one of fwe's netlink sockets.
pub fn is(fd: i32) -> bool {
    fdmarks::any_marks() && fdmarks::marked_if(fd, |m| *m == Mark::Netlink).is_some()
}

/// `socket(AF_NETLINK, type_, protocol)`: `type_` with its
/// `SOCK_NONBLOCK` and `SOCK_CLOEXEC`.
pub(crate) fn socket(type_: u64, protocol: u64, opener: Opener) -> i64 {
    use fwe_abi::socket::{SOCK_CLOEXEC, SOCK_NONBLOCK};
    let net = crate::netns::current();
    let base = (type_ & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) as i32;
    // SOCK_RAW and SOCK_DGRAM.
    if base != 3 && base != 2 {
        return err(errno::ESOCKTNOSUPPORT);
    }
    if protocol != NETLINK_ROUTE && protocol != crate::nftables::NETLINK_NETFILTER {
        return err(errno::EPROTONOSUPPORT);
    }
    let mut pair = [0i32; 2];
    // SAFETY: a valid out-array of two descriptors.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, pair.as_mut_ptr()) } != 0 {
        return crate::host::last_error();
    }
    let peer = match crate::fdtable::reserve(pair[1]) {
        Ok(p) => p,
        Err(e) => {
            // SAFETY: closing the descriptor just made.
            unsafe { libc::close(pair[0]) };
            return err(e);
        }
    };
    let fd = pair[0];
    room(fd, peer);
    // SAFETY: plain host calls on the new descriptor.
    unsafe {
        if type_ & SOCK_CLOEXEC != 0 {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        if type_ & SOCK_NONBLOCK != 0 {
            libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
        }
    }
    let Some(ino) = inode(fd) else { return err(errno::EBADF) };
    fdmarks::mark(fd, Mark::Netlink);
    crate::net::fresh(fd);
    socks(|m| {
        m.insert(
            ino,
            Sock {
                peer,
                port: 0,
                ty: base,
                protocol: protocol as u8,
                opener,
                net,
                bound: None,
                opts: Opts::default(),
            },
        )
    });
    fd as i64
}

/// Room for the replies a burst of requests queues on guest end `fd`, sent
/// from fwe's end `peer`, as on Linux (a host datagram socket holds 4 KiB,
/// and drops the rest).
fn room(fd: i32, peer: i32) {
    for (end, opt) in [(fd, libc::SO_RCVBUF), (peer, libc::SO_SNDBUF)] {
        let v = BUFFER as libc::c_int;
        // SAFETY: a valid option value.
        unsafe {
            libc::setsockopt(end, libc::SOL_SOCKET, opt, (&v as *const libc::c_int).cast(), 4)
        };
    }
}

/// Give netlink socket `fd` a host address another process can send to,
/// `path` (a path no other socket is given), unless it has one: the
/// address it has. A message queue's
/// notification for the socket is sent there ([`notify`]).
///
/// The guest's end of a host socket pair can have no address, so it is
/// replaced: a new datagram socket bound to `path` takes the descriptor
/// (its flags kept), and fwe's end is a new one connected to it.
pub fn bind_for_notify(fd: i32, path: &[u8]) -> Result<Vec<u8>, i32> {
    let ino = inode(fd).ok_or(errno::EBADF)?;
    if let Some((p, _)) = socks(|m| m.get(&ino).and_then(|s| s.bound.clone())) {
        return Ok(p);
    }
    let fresh = || {
        // SAFETY: plain host call.
        let s = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
        if s < 0 { Err(crate::host::errno_to_linux(crate::host::last_errno())) } else { Ok(s) }
    };
    let close = |s: i32| {
        // SAFETY: a descriptor made here.
        unsafe { libc::close(s) };
    };
    let fail = || crate::host::errno_to_linux(crate::host::last_errno());
    let own = fresh()?;
    if let Ok(c) = std::ffi::CString::new(path) {
        // SAFETY: a NUL-terminated path in fwe's private directory.
        unsafe { libc::unlink(c.as_ptr()) };
    }
    // SAFETY: a valid address of the length given.
    let bound = crate::net::at_unix_path(path, |a, l| unsafe { libc::bind(own, a, l) });
    if bound != Ok(0) {
        close(own);
        return Err(bound.err().unwrap_or_else(fail));
    }
    let peer = match fresh() {
        Ok(p) => p,
        Err(e) => {
            close(own);
            return Err(e);
        }
    };
    // SAFETY: as above.
    let joined = crate::net::at_unix_path(path, |a, l| unsafe { libc::connect(peer, a, l) });
    let peer = match (joined, crate::fdtable::reserve(peer)) {
        (Ok(0), Ok(p)) => p,
        (_, r) => {
            close(own);
            if let Ok(p) = r {
                close(p);
            }
            return Err(errno::ENOBUFS);
        }
    };
    room(own, peer);
    // SAFETY: plain host calls on the guest's descriptor and the new one,
    // which takes its number.
    let moved = unsafe {
        let fd_flags = libc::fcntl(fd, libc::F_GETFD);
        let fl_flags = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(own, libc::F_SETFL, fl_flags & libc::O_NONBLOCK);
        let r = libc::dup2(own, fd);
        libc::fcntl(fd, libc::F_SETFD, fd_flags & libc::FD_CLOEXEC);
        libc::close(own);
        r == fd
    };
    if !moved {
        close(peer);
        return Err(fail());
    }
    let new_ino = inode(fd).ok_or(errno::EBADF)?;
    fdmarks::mark(fd, Mark::Netlink);
    socks(|m| {
        if let Some(mut s) = m.remove(&ino) {
            close(s.peer);
            s.peer = peer;
            s.bound = Some((path.to_vec(), crate::host::pid().get()));
            m.insert(new_ino, s);
        }
    });
    Ok(path.to_vec())
}

/// Send `cookie` to the netlink socket bound at host `path` (by
/// [`bind_for_notify`], in any process), as the kernel sends a message
/// queue's notification. Whether it was sent.
pub fn notify(path: &[u8], cookie: &[u8]) -> bool {
    // SAFETY: plain host call.
    let s = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
    if s < 0 {
        return false;
    }
    // SAFETY: a valid buffer and address of the lengths given.
    let r = crate::net::at_unix_path(path, |a, l| unsafe {
        libc::sendto(s, cookie.as_ptr().cast(), cookie.len(), 0, a, l) as i32
    });
    // SAFETY: the descriptor made here.
    unsafe { libc::close(s) };
    r == Ok(cookie.len() as i32)
}

/// The socket's type, as the guest made it (`SO_TYPE`).
pub fn sock_type(fd: i32) -> Option<i32> {
    let ino = inode(fd)?;
    socks(|m| m.get(&ino).map(|s| s.ty))
}

/// A port nobody has: this process's pid for its first socket, then
/// numbers below zero, as Linux assigns them.
fn fresh_port(taken: &HashMap<u64, Sock>) -> u32 {
    let pid = crate::thread::tgid() as u32;
    if !taken.values().any(|s| s.port == pid) {
        return pid;
    }
    let mut p = u32::MAX;
    while taken.values().any(|s| s.port == p) {
        p -= 1;
    }
    p
}

/// `bind(fd, addr, len)`: a `sockaddr_nl`, its port 0 for one of fwe's
/// choosing.
pub fn bind(fd: i32, addr: u64, len: u64) -> i64 {
    if len < 12 {
        return err(errno::EINVAL);
    }
    let Ok(a) = crate::uaccess::read::<[u32; 3]>(addr) else { return err(errno::EFAULT) };
    if a[0] & 0xffff != AF_NETLINK as u32 {
        return err(errno::EINVAL);
    }
    let Some(ino) = inode(fd) else { return err(errno::EBADF) };
    socks(|m| {
        let port = if a[1] == 0 { fresh_port(m) } else { a[1] };
        if a[1] != 0 && m.iter().any(|(i, s)| *i != ino && s.port == port) {
            return err(errno::EADDRINUSE);
        }
        match m.get_mut(&ino) {
            // Bound already (explicitly, or by a send): Linux refuses.
            Some(s) if s.port != 0 && s.port != port => err(errno::EINVAL),
            Some(s) => {
                s.port = port;
                // The groups named, the first 32 (those the family has),
                // replace the socket's first 32.
                let groups = u64::from(a[2]) & ((1 << ROUTE_GROUPS) - 1);
                if groups != 0 || s.opts.groups.is_some_and(|g| g as u32 != 0) {
                    let had = s.opts.groups.unwrap_or(0);
                    s.opts.groups = Some(had & !0xffff_ffff | groups);
                }
                0
            }
            None => err(errno::EBADF),
        }
    })
}

/// `setsockopt(fd, level, name, optval, optlen)` of a level other than
/// `SOL_SOCKET`, as Linux's `netlink_setsockopt` takes it: only
/// `SOL_NETLINK`, and of it the options Linux has (`ENOPROTOOPT` for
/// others, `NETLINK_RX_RING` and `NETLINK_TX_RING` among them). A flag
/// option is kept on or off; a group is joined or left (one past the
/// family's is `EINVAL`); `NETLINK_LISTEN_ALL_NSID` needs
/// `CAP_NET_BROADCAST` (`broadcast`). Of what they change, fwe acts on
/// `NETLINK_CAP_ACK` (an error's acknowledgement carries the request's
/// header only); the kernel sends nothing to the groups fwe answers for.
pub fn setsockopt(
    fd: i32,
    level: u64,
    name: u64,
    optval: u64,
    optlen: u64,
    broadcast: bool,
) -> i64 {
    if level != SOL_NETLINK {
        return err(errno::ENOPROTOOPT);
    }
    let val = if optlen as u32 >= 4 {
        match crate::uaccess::read::<u32>(optval) {
            Ok(v) => v,
            Err(_) => return err(errno::EFAULT),
        }
    } else {
        0
    };
    let Some(ino) = inode(fd) else { return err(errno::EBADF) };
    let change = |f: &mut dyn FnMut(&mut Opts)| {
        socks(|m| match m.get_mut(&ino) {
            Some(s) => {
                f(&mut s.opts);
                0
            }
            None => err(errno::EBADF),
        })
    };
    match name {
        NETLINK_ADD_MEMBERSHIP | NETLINK_DROP_MEMBERSHIP => {
            if val == 0 || val > ROUTE_GROUPS {
                return err(errno::EINVAL);
            }
            change(&mut |o| {
                let g = o.groups.unwrap_or(0);
                let bit = 1u64 << (val - 1);
                o.groups = Some(if name == NETLINK_ADD_MEMBERSHIP { g | bit } else { g & !bit });
            })
        }
        NETLINK_LISTEN_ALL_NSID if !broadcast => err(errno::EPERM),
        n if FLAG_OPTIONS.contains(&n) => {
            if (optlen as u32) < 4 {
                return err(errno::EINVAL);
            }
            change(&mut |o| {
                if val != 0 {
                    o.flags |= 1 << n;
                } else {
                    o.flags &= !(1 << n);
                }
            })
        }
        _ => err(errno::ENOPROTOOPT),
    }
}

/// `getsockopt(fd, level, name, optval, optlen)` of a level other than
/// `SOL_SOCKET`, as Linux's `netlink_getsockopt` gives it: a flag option
/// as 0 or 1; `NETLINK_LIST_MEMBERSHIPS` the groups joined, as many
/// 32-bit words of them as there is room for, and the room they take
/// (none before the socket first names a group).
pub fn getsockopt(fd: i32, level: u64, name: u64, optval: u64, optlen: u64) -> i64 {
    if level != SOL_NETLINK {
        return err(errno::ENOPROTOOPT);
    }
    let Ok(len) = crate::uaccess::read::<i32>(optlen) else { return err(errno::EFAULT) };
    if len < 0 {
        return err(errno::EINVAL);
    }
    let Some(ino) = inode(fd) else { return err(errno::EBADF) };
    let Some(opts) = socks(|m| m.get(&ino).map(|s| s.opts)) else { return err(errno::EBADF) };
    let put = |at: u64, v: u32| crate::uaccess::write(at, v).map_err(|_| err(errno::EFAULT));
    let r = match name {
        n if FLAG_OPTIONS.contains(&n) => {
            if len < 4 {
                return err(errno::EINVAL);
            }
            put(optlen, 4).and_then(|()| put(optval, u32::from(opts.has(n))))
        }
        NETLINK_LIST_MEMBERSHIPS => {
            let groups = opts.groups.map_or(0, |_| ROUTE_GROUPS);
            let words = groups.div_ceil(32);
            let g = opts.groups.unwrap_or(0);
            let mut r = Ok(());
            for w in 0..words {
                if (len as u32) < (w + 1) * 4 {
                    break;
                }
                r = r.and_then(|()| put(optval + u64::from(w) * 4, (g >> (32 * w)) as u32));
            }
            r.and_then(|()| put(optlen, groups.div_ceil(8).next_multiple_of(4)))
        }
        _ => return err(errno::ENOPROTOOPT),
    };
    match r {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// `getsockname` (or `getpeername`, `peer`: the kernel, port 0) into the
/// `sockaddr_nl` at `addr`, its room at `len`.
pub fn getname(fd: i32, addr: u64, len: u64, peer: bool) -> i64 {
    let port = if peer { 0 } else { port_of(fd) };
    write_name(addr, len, port)
}

fn port_of(fd: i32) -> u32 {
    let Some(ino) = inode(fd) else { return 0 };
    socks(|m| {
        // Bound on first use, as Linux binds a socket that sends unbound.
        let fresh = fresh_port(m);
        m.get_mut(&ino).map_or(0, |s| {
            if s.port == 0 {
                s.port = fresh;
            }
            s.port
        })
    })
}

/// Write a `sockaddr_nl` of port `port` to `addr`, its room at `len` (a
/// guest `socklen_t`).
pub fn write_name(addr: u64, len: u64, port: u32) -> i64 {
    let Ok(room) = crate::uaccess::read::<u32>(len) else { return err(errno::EFAULT) };
    let mut b = [0u8; 12];
    b[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    b[4..8].copy_from_slice(&port.to_ne_bytes());
    let n = (room as usize).min(12);
    if crate::uaccess::write_from(addr, &b[..n]).is_err()
        || crate::uaccess::write(len, 12u32).is_err()
    {
        return err(errno::EFAULT);
    }
    0
}

/// The length of the next message waiting on `fd`, if one is (macOS's
/// `SO_NREAD` gives a datagram socket's first).
pub fn next_len(fd: i32) -> Option<usize> {
    #[cfg(target_os = "macos")]
    {
        let mut n: libc::c_int = 0;
        let mut l = 4 as libc::socklen_t;
        // SAFETY: valid out-parameters.
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NREAD,
                (&mut n as *mut libc::c_int).cast(),
                &mut l,
            )
        };
        (r == 0 && n > 0).then_some(n as usize)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = fd;
        None
    }
}

/// Whether a request of `len` bytes is too large for a socket (Linux's
/// `EMSGSIZE`): checked before anything is copied for it.
pub fn too_large(len: u64) -> bool {
    len > BUFFER as u64
}

/// Write the sockets into an exec state or fork snapshot (`exec`: the
/// host ends survive the host `execve` that re-executes fwe).
pub(crate) fn save(e: &mut crate::snapshot::Enc, exec: bool) {
    socks(|m| {
        e.u64(m.len() as u64);
        for (&ino, s) in m.iter() {
            if exec {
                // SAFETY: plain host call on fwe's own descriptor.
                unsafe { libc::fcntl(s.peer, libc::F_SETFD, 0) };
            }
            e.u64(ino);
            e.i32(s.peer);
            e.u32(s.port);
            e.i32(s.ty);
            e.u8(s.protocol);
            s.opener.encode(e);
            crate::shared::save_opt(e, &s.net);
            e.bool(s.bound.is_some());
            let (path, by) = s.bound.clone().unwrap_or_default();
            e.bytes(&path);
            e.i32(by);
            s.opts.encode(e);
        }
    });
}

/// What [`save`] wrote, in the new process: each socket keeps the
/// namespace it was made in.
pub(crate) fn load(d: &mut crate::snapshot::Dec) {
    let n = d.count(34);
    let mut read = Vec::new();
    for _ in 0..n {
        let (ino, peer, port, ty, protocol) = (d.u64(), d.i32(), d.u32(), d.i32(), d.u8());
        let opener = Opener::decode(d);
        let net = crate::shared::load_opt(d).ok().flatten();
        let (some, path, by) = (d.bool(), d.bytes(), d.i32());
        let opts = Opts::decode(d);
        read.push((
            ino,
            Sock { peer, port, ty, protocol, opener, net, bound: some.then_some((path, by)), opts },
        ));
    }
    socks(|m| {
        for (ino, s) in read {
            // SAFETY: plain host call on fwe's own descriptor.
            if unsafe { libc::fcntl(s.peer, libc::F_SETFD, libc::FD_CLOEXEC) } == 0 {
                m.insert(ino, s);
            }
        }
    });
}

/// What netlink socket `fd` takes to another process it is passed to
/// ([`crate::scm`]): its port, type, namespace and address, and fwe's end,
/// through which the receiver answers it too.
#[cfg(not(target_os = "linux"))]
pub(crate) fn export(fd: i32) -> Option<crate::scm::Export> {
    if !is(fd) {
        return None;
    }
    let ino = inode(fd)?;
    socks(|m| {
        let s = m.get(&ino)?;
        let mut e = crate::snapshot::Enc::new();
        e.u32(s.port);
        e.i32(s.ty);
        e.u8(s.protocol);
        s.opener.encode(&mut e);
        crate::shared::save_opt(&mut e, &s.net);
        let (path, by) = s.bound.clone().unwrap_or_default();
        e.bool(s.bound.is_some());
        e.bytes(&path);
        e.i32(by);
        s.opts.encode(&mut e);
        Some(crate::scm::Export {
            kind: crate::scm::kind::NETLINK,
            state: e.into_bytes(),
            companions: vec![s.peer],
            placeholder: false,
        })
    })
}

/// Make received descriptor `fd` the netlink socket an [`export`]
/// described: whether it was.
#[cfg(not(target_os = "linux"))]
pub(crate) fn import(fd: i32, d: &mut crate::snapshot::Dec, companions: Vec<i32>) -> bool {
    let [peer] = companions[..] else {
        for c in companions {
            // SAFETY: descriptors received for this socket.
            unsafe { libc::close(c) };
        }
        return false;
    };
    let Ok(peer) = crate::fdtable::reserve(peer) else { return false };
    let (port, ty, protocol) = (d.u32(), d.i32(), d.u8());
    let opener = Opener::decode(d);
    let net = crate::shared::load_opt(d).ok().flatten();
    let (some, path, by) = (d.bool(), d.bytes(), d.i32());
    let opts = Opts::decode(d);
    let Some(ino) = inode(fd) else {
        // SAFETY: fwe's end, received above.
        unsafe { libc::close(peer) };
        return false;
    };
    fdmarks::mark(fd, Mark::Netlink);
    let bound = some.then_some((path, by));
    socks(|m| m.insert(ino, Sock { peer, port, ty, protocol, opener, net, bound, opts }));
    true
}

/// `fd` is closed: its host end goes with the last of its descriptors.
pub fn closed(fd: i32) {
    if !is(fd) || fdmarks::shared_elsewhere(fd) {
        return;
    }
    let Some(ino) = inode(fd) else { return };
    if let Some(s) = socks(|m| m.remove(&ino)) {
        // SAFETY: the host end is fwe's own.
        unsafe { libc::close(s.peer) };
        // Its address (one no other socket is given) goes with it, in the
        // process that bound it.
        let me = crate::host::pid().get();
        let path = s.bound.filter(|&(_, by)| by == me).map(|(p, _)| p);
        if let Some(c) = path.and_then(|p| std::ffi::CString::new(p).ok()) {
            // SAFETY: a NUL-terminated path in fwe's private directory.
            unsafe { libc::unlink(c.as_ptr()) };
        }
    }
}

/// A message: its header for `seq` and `port`, then `body`.
pub(crate) fn message(ty: u16, flags: u16, seq: u32, port: u32, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(HEADER + body.len());
    m.extend_from_slice(&((HEADER + body.len()) as u32).to_ne_bytes());
    m.extend_from_slice(&ty.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&port.to_ne_bytes());
    m.extend_from_slice(body);
    m
}

/// An attribute: its length and type, its value, padded to 4 bytes.
pub(crate) fn attr(out: &mut Vec<u8>, ty: u16, value: &[u8]) {
    out.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&ty.to_ne_bytes());
    out.extend_from_slice(value);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// The attributes of the message body `b` after its fixed part of `fixed`
/// bytes, as (type, value).
pub(crate) fn attrs(b: &[u8], fixed: usize) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut at = fixed;
    while at + 4 <= b.len() {
        let len = u16::from_ne_bytes([b[at], b[at + 1]]) as usize;
        let ty = u16::from_ne_bytes([b[at + 2], b[at + 3]]) & 0x3fff;
        if len < 4 || at + len > b.len() {
            break;
        }
        out.push((ty, &b[at + 4..at + len]));
        at += (len + 3) & !3;
    }
    out
}

/// The interfaces a socket of namespace `net` sees: in one of fwe's, its
/// own ([`namespace_interfaces`]); in the initial one, the host's, as
/// `SIOCGIFCONF` and the other interface requests see them.
fn interfaces(
    net: &Option<std::sync::Arc<crate::shared::Record<crate::ns::Net>>>,
) -> Vec<Interface> {
    match net {
        Some(net) => namespace_interfaces(&net.get(), net.dir()),
        None => crate::netlinks::interfaces_of(b""),
    }
}

/// The interfaces of a namespace of fwe's (`n`, whose record is `dir`):
/// its `lo`, up or not as the namespace has it, with the MTU `SIOCSIFMTU`
/// gave it, then its links ([`crate::netlinks`]).
pub(crate) fn namespace_interfaces(n: &crate::ns::Net, dir: &[u8]) -> Vec<Interface> {
    let mut v = vec![lo(n)];
    v.extend(crate::netlinks::interfaces(dir));
    v
}

/// The routes of namespace `net`, whose interfaces are `ifs`, beside each
/// address's own ([`crate::netlinks::main_routes`]).
fn main_routes(
    net: &Option<std::sync::Arc<crate::shared::Record<crate::ns::Net>>>,
    ifs: &[Interface],
) -> Vec<crate::host::HostRoute> {
    crate::netlinks::main_routes(net.as_ref().map_or(&b""[..], |n| n.dir()), ifs)
}

/// `::1`.
pub(crate) const LOOPBACK_V6: [u8; 16] = {
    let mut a = [0u8; 16];
    a[15] = 1;
    a
};

/// A namespace's `lo`: up or not, with the addresses it has, its MTU
/// (0: Linux's 65536).
fn lo(n: &crate::ns::Net) -> Interface {
    let (up, mtu) = (n.lo_up, n.lo_mtu);
    let mut addrs = Vec::new();
    if n.lo_v4 {
        addrs.push(IfAddr { addr: vec![127, 0, 0, 1], prefix: 8, broadcast: None });
    }
    if n.lo_v6 {
        addrs.push(IfAddr { addr: LOOPBACK_V6.to_vec(), prefix: 128, broadcast: None });
    }
    Interface {
        name: b"lo".to_vec(),
        index: 1,
        flags: IFF_LOOPBACK | if up { IFF_UP | IFF_RUNNING | IFF_LOWER_UP } else { 0 },
        mtu: if mtu == 0 { 65536 } else { mtu },
        hw_type: ARPHRD_LOOPBACK,
        hw_addr: vec![0; 6],
        addrs,
        ..Default::default()
    }
}

/// The family an address or route dump of `family` covers: one Linux has
/// no handler for (`AF_PACKET`, as Firefox asks) is dumped as
/// `AF_UNSPEC`, every family, as Linux's `rtnetlink_rcv_msg` falls back to
/// it; one it has (MPLS's, multicast routing's, the bridge's...) and fwe
/// has nothing of stays itself, and so dumps nothing.
fn dump_family(family: u8) -> u8 {
    const HANDLED: [u8; 8] = [2, 7, 10, 28, 35, 45, 128, 129];
    if HANDLED.contains(&family) { family } else { 0 }
}

/// A neighbour's `RTM_NEWNEIGH` body (`ndmsg` and its attributes).
fn neighbour_body(n: &crate::host::HostNeighbour) -> Vec<u8> {
    let state = if n.permanent {
        NUD_PERMANENT
    } else if n.lladdr.is_empty() {
        NUD_INCOMPLETE
    } else {
        NUD_REACHABLE
    };
    let mut b = vec![n.family as u8, 0, 0, 0];
    b.extend_from_slice(&(n.index as i32).to_ne_bytes());
    b.extend_from_slice(&state.to_ne_bytes());
    // No flags; `RTN_UNICAST`.
    b.extend_from_slice(&[0, 1]);
    attr(&mut b, NDA_DST, &n.addr);
    if !n.lladdr.is_empty() {
        attr(&mut b, NDA_LLADDR, &n.lladdr);
    }
    // When it was confirmed, used and updated, and its references: not
    // kept by the host.
    attr(&mut b, NDA_CACHEINFO, &[0; 16]);
    attr(&mut b, NDA_PROBES, &0u32.to_ne_bytes());
    b
}

/// A route's `RTM_NEWROUTE` body (`rtmsg` and its attributes), with
/// `flags`.
fn route_body(r: &crate::routes::Route, flags: u32) -> Vec<u8> {
    let mut b = vec![r.family, r.prefix, 0, 0, r.table, r.protocol, r.scope, r.kind];
    b.extend_from_slice(&flags.to_ne_bytes());
    attr(&mut b, RTA_TABLE, &u32::from(r.table).to_ne_bytes());
    if r.prefix > 0 {
        attr(&mut b, RTA_DST, &r.dst);
    }
    if let Some(m) = r.metric {
        attr(&mut b, RTA_PRIORITY, &m.to_ne_bytes());
    }
    if let Some(src) = &r.prefsrc {
        attr(&mut b, RTA_PREFSRC, src);
    }
    if let Some(g) = &r.gateway {
        attr(&mut b, RTA_GATEWAY, g);
    }
    attr(&mut b, RTA_OIF, &r.oif.to_ne_bytes());
    if r.family == 10 {
        // `ICMPV6_ROUTER_PREF_MEDIUM`.
        attr(&mut b, RTA_PREF, &[0]);
    }
    b
}

/// An interface's `RTM_NEWLINK` body.
fn link_body(f: &Interface) -> Vec<u8> {
    let mut b = Vec::new();
    b.push(0); // family
    b.push(0);
    b.extend_from_slice(&f.hw_type.to_ne_bytes());
    b.extend_from_slice(&f.index.to_ne_bytes());
    b.extend_from_slice(&f.flags.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes()); // change
    let mut name = f.name.clone();
    name.push(0);
    attr(&mut b, IFLA_IFNAME, &name);
    attr(&mut b, IFLA_MTU, &f.mtu.to_ne_bytes());
    attr(&mut b, IFLA_TXQLEN, &1000u32.to_ne_bytes());
    // IF_OPER_UNKNOWN as Linux reports for an up loopback, UP for another
    // running, LOWERLAYERDOWN for a virtual link up whose other end is
    // not, else DOWN.
    let state = match (
        f.flags & IFF_UP != 0,
        f.flags & IFF_LOOPBACK != 0,
        f.flags & IFF_RUNNING != 0,
        f.kind.is_empty(),
    ) {
        (true, true, ..) => 0,
        (true, false, true, _) => 6,
        (true, false, false, false) => 5,
        _ => 2,
    };
    attr(&mut b, IFLA_OPERSTATE, &[state]);
    attr(&mut b, IFLA_ADDRESS, &f.hw_addr);
    let ether = f.hw_type == ARPHRD_ETHER;
    attr(&mut b, IFLA_BROADCAST, &vec![if ether { 0xff } else { 0 }; f.hw_addr.len()]);
    if f.link != 0 {
        attr(&mut b, IFLA_LINK, &f.link.to_ne_bytes());
    }
    if let Some(id) = f.link_netnsid {
        attr(&mut b, IFLA_LINK_NETNSID, &id.to_ne_bytes());
    }
    if f.master != 0 {
        attr(&mut b, IFLA_MASTER, &f.master.to_ne_bytes());
    }
    if !f.kind.is_empty() {
        let mut info = Vec::new();
        attr(&mut info, IFLA_INFO_KIND, &f.kind);
        attr(&mut b, IFLA_LINKINFO | NLA_F_NESTED, &info);
    }
    b
}

/// The `RTM_NEWADDR` bodies of interface `f`'s addresses of `family` (0
/// for both): an `ifaddrmsg` (family, prefix, `IFA_F_PERMANENT`, scope,
/// index), then the address, for IPv4 also the local address, any
/// broadcast address and the interface's name.
fn addr_bodies(f: &Interface, family: u8) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for a in &f.addrs {
        let v4 = a.addr.len() == 4;
        let fam = if v4 { 2 } else { 10 };
        if family != 0 && family != fam {
            continue;
        }
        let loopback = if v4 { a.addr[0] == 127 } else { a.addr[..15].iter().all(|&b| b == 0) };
        let link = !v4 && a.addr[0] == 0xfe && a.addr[1] & 0xc0 == 0x80;
        // RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE.
        let scope = if loopback {
            254
        } else if link {
            253
        } else {
            0
        };
        let mut b = vec![fam, a.prefix, 0x80, scope];
        b.extend_from_slice(&f.index.to_ne_bytes());
        attr(&mut b, IFA_ADDRESS, &a.addr);
        if v4 {
            attr(&mut b, IFA_LOCAL, &a.addr);
            if let Some(bc) = a.broadcast {
                attr(&mut b, IFA_BROADCAST, &bc);
            }
            let mut name = f.name.clone();
            name.push(0);
            attr(&mut b, IFA_LABEL, &name);
        }
        out.push(b);
    }
    out
}

/// A request the guest sent on `fd` (`data`, one or more messages):
/// answered on the socket. Returns the bytes taken, or the error.
pub fn send(fd: i32, data: &[u8]) -> i64 {
    if too_large(data.len() as u64) {
        return err(errno::EMSGSIZE);
    }
    let Some(ino) = inode(fd) else { return err(errno::EBADF) };
    let port = port_of(fd);
    let Some((peer, opener, net, opts, protocol)) = socks(|m| {
        m.get(&ino).map(|s| (s.peer, s.opener.clone(), s.net.clone(), s.opts, s.protocol))
    }) else {
        return err(errno::EBADF);
    };
    let here = net.as_ref().map(|n| n.dir().to_vec()).unwrap_or_default();
    let admin = opener.admin_over(&here);
    if u64::from(protocol) == crate::nftables::NETLINK_NETFILTER {
        let cap = opts.has(NETLINK_CAP_ACK);
        for r in crate::nftables::request(&here, admin, port, cap, data) {
            reply(fd, peer, &r);
        }
        return data.len() as i64;
    }
    let mut replies: Vec<Vec<u8>> = Vec::new();
    let mut at = 0;
    while at + HEADER <= data.len() {
        let len = u32::from_ne_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        if len < HEADER || at + len > data.len() {
            break;
        }
        let ty = u16::from_ne_bytes([data[at + 4], data[at + 5]]);
        let flags = u16::from_ne_bytes([data[at + 6], data[at + 7]]);
        let seq = u32::from_ne_bytes(data[at + 8..at + 12].try_into().unwrap());
        let head = &data[at..at + HEADER];
        let body = &data[at + HEADER..at + len];
        // An acknowledgement (the request's header, capped) or an error
        // (the whole request, unless `NETLINK_CAP_ACK` caps it too), as
        // Linux sends them.
        let whole = &data[at..at + len];
        let ack = |code: i32| {
            let mut b = (-code).to_ne_bytes().to_vec();
            let flags = if code == 0 || opts.has(NETLINK_CAP_ACK) {
                b.extend_from_slice(head);
                NLM_F_CAPPED
            } else {
                b.extend_from_slice(whole);
                0
            };
            message(NLMSG_ERROR, flags, seq, port, &b)
        };
        let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
        let links = if matches!(
            ty,
            RTM_GETLINK
                | RTM_NEWLINK
                | RTM_SETLINK
                | RTM_DELLINK
                | RTM_GETADDR
                | RTM_NEWADDR
                | RTM_DELADDR
                | RTM_NEWROUTE
                | RTM_GETROUTE
                | RTM_GETNEIGH
        ) {
            interfaces(&net)
        } else {
            Vec::new()
        };
        let done = || message(NLMSG_DONE, NLM_F_MULTI, seq, port, &0i32.to_ne_bytes());
        let result: Result<Vec<Vec<u8>>, i32> = match ty {
            RTM_GETLINK if dump => {
                let mut out: Vec<Vec<u8>> = links
                    .iter()
                    .map(|f| message(RTM_NEWLINK, NLM_F_MULTI, seq, port, &link_body(f)))
                    .collect();
                out.push(done());
                Ok(out)
            }
            RTM_GETLINK => match named(&links, body) {
                Some(f) => Ok(vec![message(RTM_NEWLINK, 0, seq, port, &link_body(f))]),
                None => Err(errno::ENODEV),
            },
            // Every change needs `CAP_NET_ADMIN` over the namespace, which
            // Linux asks first.
            RTM_NEWLINK | RTM_SETLINK | RTM_DELLINK | RTM_NEWADDR | RTM_DELADDR | RTM_NEWROUTE
            | RTM_DELROUTE
                if !admin =>
            {
                Err(errno::EPERM)
            }
            RTM_NEWLINK => new_link(&net, &opener, flags, body, &links, false),
            // A change to a link that is there, as Linux's `rtnl_setlink`:
            // never a new one, whatever kind or flags it names.
            RTM_SETLINK => match named(&links, body) {
                None => Err(errno::ENODEV),
                Some(_) => new_link(&net, &opener, 0, body, &links, true),
            },
            RTM_DELLINK => match named(&links, body) {
                None => Err(errno::ENODEV),
                // Neither `lo` nor a host's interface has a way to go.
                Some(f) if f.kind.is_empty() => Err(errno::EOPNOTSUPP),
                Some(f) => crate::netlinks::delete(&here, f.index).map(|()| Vec::new()),
            },
            RTM_GETADDR => {
                let family = dump_family(body.first().copied().unwrap_or(0));
                let mut out: Vec<Vec<u8>> = links
                    .iter()
                    .flat_map(|f| addr_bodies(f, family))
                    .map(|b| message(RTM_NEWADDR, NLM_F_MULTI, seq, port, &b))
                    .collect();
                out.push(done());
                Ok(out)
            }
            RTM_NEWADDR => new_addr(&net, flags, body, &links),
            RTM_DELADDR => del_addr(&net, body, &links),
            RTM_NEWROUTE => new_route(&here, flags, body, &links),
            RTM_DELROUTE => del_route(&here, body),
            RTM_GETROUTE => {
                let host = main_routes(&net, &links);
                let routes = crate::routes::table(&links, &host);
                let family = dump_family(body.first().copied().unwrap_or(0));
                if dump {
                    let mut out: Vec<Vec<u8>> = routes
                        .iter()
                        .filter(|r| family == 0 || r.family == family)
                        .map(|r| message(RTM_NEWROUTE, NLM_F_MULTI, seq, port, &route_body(r, 0)))
                        .collect();
                    out.push(done());
                    Ok(out)
                } else {
                    let to =
                        attrs(body, 12).into_iter().find(|&(t, _)| t == RTA_DST).map(|(_, v)| v);
                    match to.filter(|a| a.len() == 4 || a.len() == 16) {
                        None => Err(errno::EINVAL),
                        Some(addr) => match crate::routes::lookup(&routes, addr) {
                            None => Err(errno::ENETUNREACH),
                            Some(r) => {
                                let local = r.kind == crate::routes::RTN_LOCAL;
                                let found = crate::routes::Route {
                                    table: crate::routes::MAIN,
                                    protocol: 0,
                                    scope: 0,
                                    dst: addr.to_vec(),
                                    prefix: (addr.len() * 8) as u8,
                                    prefsrc: if local {
                                        r.prefsrc.clone()
                                    } else {
                                        crate::routes::source(&links, r.oif, addr)
                                    },
                                    metric: None,
                                    ..r.clone()
                                };
                                let flags = RTM_F_CLONED
                                    | if local && addr.len() == 4 { RTCF_LOCAL } else { 0 };
                                Ok(vec![message(
                                    RTM_NEWROUTE,
                                    0,
                                    seq,
                                    port,
                                    &route_body(&found, flags),
                                )])
                            }
                        },
                    }
                }
            }
            RTM_GETNEIGH => {
                // A namespace of fwe's has `lo` alone, which has none.
                let all = if net.is_none() { crate::host::neighbours() } else { Vec::new() };
                let family = body.first().copied().unwrap_or(0);
                let mine = all.iter().filter(|n| family == 0 || u16::from(family) == n.family);
                if dump {
                    let mut out: Vec<Vec<u8>> = mine
                        .map(|n| message(RTM_NEWNEIGH, NLM_F_MULTI, seq, port, &neighbour_body(n)))
                        .collect();
                    out.push(done());
                    Ok(out)
                } else {
                    let to =
                        attrs(body, 12).into_iter().find(|&(t, _)| t == NDA_DST).map(|(_, v)| v);
                    match mine.into_iter().find(|n| Some(&n.addr[..]) == to) {
                        Some(n) => {
                            Ok(vec![message(RTM_NEWNEIGH, 0, seq, port, &neighbour_body(n))])
                        }
                        None => Err(errno::ENOENT),
                    }
                }
            }
            _ => Err(errno::EOPNOTSUPP),
        };
        match result {
            Ok(msgs) => {
                replies.extend(msgs);
                // A dump ends with its NLMSG_DONE, never an ACK.
                if flags & NLM_F_ACK != 0 && !dump {
                    replies.push(ack(0));
                }
            }
            Err(e) => replies.push(ack(e)),
        }
        at += (len + 3) & !3;
    }
    for r in replies {
        reply(fd, peer, &r);
    }
    data.len() as i64
}

/// Send message `r` to the guest's netlink socket `fd` from its host end
/// `peer`, through the socket's filter, as the kernel's `netlink_unicast`
/// runs it ([`crate::sockfilter`]): one it drops is not sent, one it trims
/// is sent cut.
fn reply(fd: i32, peer: i32, r: &[u8]) {
    let keep = match crate::sockfilter::own_entry(fd) {
        Some((h, entry)) => {
            let mut p = crate::sockfilter::Packet::plain(r);
            p.cookie = h;
            p.uid = entry.uid;
            p.pass(&entry, 1) as usize
        }
        None => r.len(),
    };
    if keep > 0 {
        // SAFETY: a valid buffer of at least `keep` bytes; the host end is
        // fwe's.
        unsafe { libc::send(peer, r.as_ptr().cast(), keep, 0) };
    }
}

/// An `ifaddrmsg` request body's interface index and address
/// (`IFA_LOCAL`, else `IFA_ADDRESS`), which is its family's length.
fn addr_of(body: &[u8]) -> Result<(u32, Vec<u8>), i32> {
    if body.len() < 8 {
        return Err(errno::EINVAL);
    }
    let index = u32::from_ne_bytes(body[4..8].try_into().unwrap());
    let all = attrs(body, 8);
    let a = all
        .iter()
        .find(|(t, _)| *t == IFA_LOCAL)
        .or_else(|| all.iter().find(|(t, _)| *t == IFA_ADDRESS))
        .map(|(_, a)| a.to_vec())
        .ok_or(errno::EINVAL)?;
    match (body[0], a.len()) {
        (2, 4) | (10, 16) => Ok((index, a)),
        (2 | 10, _) => Err(errno::EINVAL),
        _ => Err(errno::EAFNOSUPPORT),
    }
}

/// `RTM_NEWADDR`, its `ifaddrmsg` body `body`, in a namespace whose
/// interfaces are `links`, as Linux gives an address: `EEXIST` if the
/// interface has it, unless replaced (`NLM_F_REPLACE` without
/// `NLM_F_EXCL`). `lo` takes only its own addresses, 127.0.0.1/8 and
/// ::1/128 (another is one fwe's `lo` cannot serve: `EOPNOTSUPP`); a link
/// of fwe's ([`crate::netlinks`]) any. The host's interfaces are not the
/// guest's to change.
fn new_addr(
    net: &Option<std::sync::Arc<crate::shared::Record<crate::ns::Net>>>,
    flags: u16,
    body: &[u8],
    links: &[Interface],
) -> Result<Vec<Vec<u8>>, i32> {
    let (index, local) = addr_of(body)?;
    let f = links.iter().find(|f| f.index == index).ok_or(errno::ENODEV)?;
    let here = net.as_ref().map_or(&b""[..], |n| n.dir());
    let replace = flags & NLM_F_REPLACE != 0 && flags & NLM_F_EXCL == 0;
    if !f.kind.is_empty() {
        let prefix = body[1];
        if prefix as usize > local.len() * 8 {
            return Err(errno::EINVAL);
        }
        let broadcast = attrs(body, 8)
            .into_iter()
            .find(|(t, v)| *t == IFA_BROADCAST && v.len() == 4)
            .map(|(_, v)| [v[0], v[1], v[2], v[3]]);
        let a = IfAddr { addr: local, prefix, broadcast };
        return crate::netlinks::add_addr(here, index, a, replace).map(|()| Vec::new());
    }
    let Some(net) = net.as_ref() else { return Err(errno::EPERM) };
    let v4 = match (body[1], &local[..]) {
        (8, [127, 0, 0, 1]) => true,
        (128, a) if a == LOOPBACK_V6 => false,
        _ => return Err(errno::EOPNOTSUPP),
    };
    net.update(|n| {
        let has = if v4 { n.lo_v4 } else { n.lo_v6 };
        if has && !replace {
            return Err(errno::EEXIST);
        }
        if v4 {
            n.lo_v4 = true;
        } else {
            n.lo_v6 = true;
        }
        Ok(())
    })
    .map(|()| Vec::new())
}

/// `RTM_DELADDR`, its `ifaddrmsg` body `body`, in a namespace whose
/// interfaces are `links`: the address taken from the interface
/// (`EADDRNOTAVAIL` if it has it not). The host's interfaces are not the
/// guest's to change.
fn del_addr(
    net: &Option<std::sync::Arc<crate::shared::Record<crate::ns::Net>>>,
    body: &[u8],
    links: &[Interface],
) -> Result<Vec<Vec<u8>>, i32> {
    let (index, local) = addr_of(body)?;
    let f = links.iter().find(|f| f.index == index).ok_or(errno::ENODEV)?;
    if !f.kind.is_empty() {
        let here = net.as_ref().map_or(&b""[..], |n| n.dir());
        return crate::netlinks::del_addr(here, index, &local).map(|()| Vec::new());
    }
    let Some(net) = net.as_ref() else { return Err(errno::EPERM) };
    net.update(|n| {
        match &local[..] {
            [127, 0, 0, 1] if n.lo_v4 => n.lo_v4 = false,
            a if a == LOOPBACK_V6 && n.lo_v6 => n.lo_v6 = false,
            _ => return Err(errno::EADDRNOTAVAIL),
        }
        Ok(())
    })
    .map(|()| Vec::new())
}

/// An `rtmsg` request body's route: its family, destination and prefix,
/// gateway, interface and metric (`RTA_PRIORITY`; Linux's default for
/// the family where none is given).
fn route_of(body: &[u8]) -> Result<(crate::host::HostRoute, Option<u32>), i32> {
    if body.len() < 12 {
        return Err(errno::EINVAL);
    }
    let (family, prefix) = (body[0], body[1]);
    let n = match family {
        2 => 4,
        10 => 16,
        _ => return Err(errno::EAFNOSUPPORT),
    };
    if prefix as usize > n * 8 {
        return Err(errno::EINVAL);
    }
    let all = attrs(body, 12);
    let get = |t: u16| all.iter().find(|(x, _)| *x == t).map(|(_, v)| *v);
    let word = |v: &[u8]| v.get(..4).map(|b| u32::from_ne_bytes(b.try_into().unwrap()));
    let dst = match get(RTA_DST) {
        Some(d) if d.len() == n => d.to_vec(),
        Some(_) => return Err(errno::EINVAL),
        None => vec![0; n],
    };
    let gateway = match get(RTA_GATEWAY) {
        Some(g) if g.len() == n => Some(g.to_vec()),
        Some(_) => return Err(errno::EINVAL),
        None => None,
    };
    let index = get(RTA_OIF).and_then(word).unwrap_or(0);
    let metric = get(RTA_PRIORITY).and_then(word);
    let route = crate::host::HostRoute { family: u16::from(family), dst, prefix, gateway, index };
    Ok((route, metric))
}

/// The table an `rtmsg` request body names (`RTA_TABLE` over its own
/// byte): the main one, or none (`RT_TABLE_UNSPEC`), which is the main one
/// too. A namespace of fwe's has no other (`EOPNOTSUPP`).
fn main_table(body: &[u8]) -> Result<(), i32> {
    let table = attrs(body, 12)
        .into_iter()
        .find(|(t, _)| *t == RTA_TABLE)
        .and_then(|(_, v)| v.get(..4).map(|b| u32::from_ne_bytes(b.try_into().unwrap())))
        .unwrap_or(u32::from(body[4]));
    if table == 0 || table == u32::from(crate::routes::MAIN) {
        Ok(())
    } else {
        Err(errno::EOPNOTSUPP)
    }
}

/// `RTM_NEWROUTE`, its `rtmsg` body `body`, in the namespace whose record
/// is `here` (empty: the initial one), whose interfaces are `links`: a
/// unicast route added to its main table ([`crate::netlinks::add_route`]);
/// `EEXIST` for one it has with `NLM_F_EXCL`, or without
/// `NLM_F_REPLACE`; `ENOENT` for one it has not without `NLM_F_CREATE`.
/// Other kinds of route (`blackhole`, `unreachable`...) and other tables
/// fwe has none of (`EOPNOTSUPP`).
fn new_route(
    here: &[u8],
    flags: u16,
    body: &[u8],
    links: &[Interface],
) -> Result<Vec<Vec<u8>>, i32> {
    let (route, metric) = route_of(body)?;
    main_table(body)?;
    if body[7] != crate::routes::RTN_UNICAST {
        return Err(errno::EOPNOTSUPP);
    }
    let metric = metric.unwrap_or(if route.family == 10 { 1024 } else { 0 });
    let has = crate::netlinks::routes_of(here)
        .iter()
        .any(|r| r.family == route.family && r.dst == route.dst && r.prefix == route.prefix);
    if !has && flags & NLM_F_CREATE == 0 {
        return Err(errno::ENOENT);
    }
    let replace = flags & NLM_F_REPLACE != 0 && flags & NLM_F_EXCL == 0;
    crate::netlinks::add_route(here, links, route, metric, replace).map(|()| Vec::new())
}

/// `RTM_DELROUTE`, its `rtmsg` body `body`, in the namespace whose record
/// is `here`: a route added there taken away (`ESRCH` for none).
fn del_route(here: &[u8], body: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    let (route, metric) = route_of(body)?;
    main_table(body)?;
    let index = (route.index != 0).then_some(route.index);
    crate::netlinks::del_route(here, route.family, &route.dst, route.prefix, index, metric)
        .map(|()| Vec::new())
}

/// A string attribute's value, without its terminator.
fn text(v: &[u8]) -> &[u8] {
    v.split(|&b| b == 0).next().unwrap_or_default()
}

/// The network namespace `IFLA_NET_NS_PID` or `IFLA_NET_NS_FD` among
/// attributes `all` names (its record's directory; empty: the initial
/// one), if one does.
fn target_ns(all: &[(u16, &[u8])]) -> Result<Option<Vec<u8>>, i32> {
    let get = |t: u16| all.iter().find(|(x, _)| *x == t).map(|(_, v)| *v);
    let word = |v: &[u8]| v.get(..4).map(|b| i32::from_ne_bytes(b.try_into().unwrap()));
    if let Some(v) = get(IFLA_NET_NS_PID) {
        let pid = word(v).ok_or(errno::EINVAL)?;
        let host = (pid > 0).then(|| crate::pidns::to_host(pid)).flatten().ok_or(errno::ESRCH)?;
        let rec = crate::procreg::read(host).ok_or(errno::ESRCH)?;
        return Ok(Some(crate::nsfd::dir_among(b"net", &rec.ns).unwrap_or_default()));
    }
    if let Some(v) = get(IFLA_NET_NS_FD) {
        let fd = word(v).ok_or(errno::EINVAL)?;
        let n = crate::nsfd::of(fd).filter(|n| n.kind == fwe_abi::clone::CLONE_NEWNET);
        return Ok(Some(n.ok_or(errno::EINVAL)?.dir.unwrap_or_default()));
    }
    Ok(None)
}

/// The `IFF_UP` an `ifinfomsg` (`flags`, `change`) gives an interface up
/// or not (`was`), as Linux combines them: none if both are 0, the flags
/// alone if `change` is 0, else what `change` covers.
fn combined_up(flags: u32, change: u32, was: bool) -> Option<bool> {
    if flags == 0 && change == 0 {
        None
    } else if change == 0 || change & IFF_UP != 0 {
        Some(flags & IFF_UP != 0)
    } else {
        Some(was)
    }
}

/// `RTM_NEWLINK` (or, `set`, `RTM_SETLINK`), its `ifinfomsg` body
/// `body`, in a namespace whose interfaces are `links`, its caller allowed
/// to change it:
///
/// - **An interface that is** is changed: `lo` brought up or down, its
///   MTU set; a link of fwe's brought up or down, renamed, its MTU set,
///   made a bridge's port (`IFLA_MASTER`) or moved to another namespace
///   (`IFLA_NET_NS_PID`, `IFLA_NET_NS_FD`, over which `opener` needs
///   `CAP_NET_ADMIN`). `EEXIST` with `NLM_F_EXCL`; for `RTM_NEWLINK`,
///   `EOPNOTSUPP` for another kind than its own. A host's: only up,
///   which it is.
/// - **A new one** (`NLM_F_CREATE`, never with `set`) is made of its kind
///   (`IFLA_LINKINFO`): a veth pair, whose other end `VETH_INFO_PEER`
///   describes, or a bridge, in the namespace or the one it names, made a
///   bridge's port (`IFLA_MASTER`) and brought up as asked; any other
///   kind is `EOPNOTSUPP`.
fn new_link(
    net: &Option<std::sync::Arc<crate::shared::Record<crate::ns::Net>>>,
    opener: &Opener,
    flags: u16,
    body: &[u8],
    links: &[Interface],
    set: bool,
) -> Result<Vec<Vec<u8>>, i32> {
    if body.len() < 16 {
        return Err(errno::EINVAL);
    }
    let here = net.as_ref().map(|n| n.dir().to_vec()).unwrap_or_default();
    let want = u32::from_ne_bytes(body[8..12].try_into().unwrap());
    let change = u32::from_ne_bytes(body[12..16].try_into().unwrap());
    let all = attrs(body, 16);
    let get = |t: u16| all.iter().find(|(x, _)| *x == t).map(|(_, v)| *v);
    let info = get(IFLA_LINKINFO).map(|v| attrs(v, 0)).unwrap_or_default();
    let kind = info.iter().find(|(t, _)| *t == IFLA_INFO_KIND).map(|(_, v)| text(v));
    let name = get(IFLA_IFNAME).map(text).filter(|n| !n.is_empty());
    let mtu =
        get(IFLA_MTU).and_then(|v| v.get(..4)).map(|b| u32::from_ne_bytes(b.try_into().unwrap()));
    let to = target_ns(&all)?;
    if let Some(t) = &to
        && !opener.admin_over(t)
    {
        return Err(errno::EPERM);
    }
    let Some(f) = named(links, body) else {
        if flags & NLM_F_CREATE == 0 {
            return Err(errno::ENODEV);
        }
        let ns = to.unwrap_or(here);
        let mtu = mtu.unwrap_or(crate::netlinks::MTU);
        let made = match kind {
            Some(b"veth") => {
                let data = info.iter().find(|(t, _)| *t == IFLA_INFO_DATA).map(|(_, v)| *v);
                let peer = data.map(|d| attrs(d, 0)).and_then(|a| {
                    a.into_iter().find(|(t, _)| *t == VETH_INFO_PEER).map(|(_, v)| v)
                });
                let (pname, pns, pmtu) = match peer {
                    Some(p) if p.len() >= 16 => {
                        let pa = attrs(p, 16);
                        let pget = |t: u16| pa.iter().find(|(x, _)| *x == t).map(|(_, v)| *v);
                        let pns = target_ns(&pa)?;
                        if let Some(t) = &pns
                            && !opener.admin_over(t)
                        {
                            return Err(errno::EPERM);
                        }
                        let pname = pget(IFLA_IFNAME).map(text).filter(|n| !n.is_empty());
                        let pmtu = pget(IFLA_MTU)
                            .and_then(|v| v.get(..4))
                            .map(|b| u32::from_ne_bytes(b.try_into().unwrap()));
                        (pname, pns, pmtu)
                    }
                    Some(_) => return Err(errno::EINVAL),
                    None => (None, None, None),
                };
                let pns = pns.unwrap_or_else(|| ns.clone());
                crate::netlinks::add_veth(&ns, name, &pns, pname, mtu, pmtu.unwrap_or(mtu))?.0
            }
            Some(b"bridge") => crate::netlinks::add_bridge(&ns, name, mtu)?,
            _ => return Err(errno::EOPNOTSUPP),
        };
        // As Linux's `rtnl_newlink`: made a bridge's port (`IFLA_MASTER`),
        // as netavark makes a container's veth, and brought up; the new
        // link gone again if that fails.
        let mut then = Vec::new();
        if let Some(m) = get(IFLA_MASTER).and_then(|v| v.get(..4)) {
            then.push(crate::netlinks::Change::Master(u32::from_ne_bytes(m.try_into().unwrap())));
        }
        if let Some(up) = combined_up(want, change, false) {
            then.push(crate::netlinks::Change::Up(up));
        }
        if !then.is_empty()
            && let Err(e) = crate::netlinks::change(&ns, made, &then)
        {
            let _ = crate::netlinks::delete(&ns, made);
            return Err(e);
        }
        return Ok(Vec::new());
    };
    if flags & NLM_F_EXCL != 0 {
        return Err(errno::EEXIST);
    }
    if !set && kind.is_some_and(|k| k != &f.kind[..]) {
        return Err(errno::EOPNOTSUPP);
    }
    let up = combined_up(want, change, f.flags & IFF_UP != 0);
    if f.kind.is_empty() {
        // `lo`, or a host's interface.
        let Some(net) = net else {
            // The host's are not the guest's to change; up, they stay.
            return match up {
                None | Some(true) if mtu.is_none() && to.is_none() => Ok(Vec::new()),
                _ => Err(errno::EPERM),
            };
        };
        if to.is_some_and(|t| t != here) {
            // A namespace's `lo` stays in it.
            return Err(errno::EINVAL);
        }
        if mtu.is_some_and(|m| m < 68) {
            return Err(errno::EINVAL);
        }
        return net
            .update(|n| {
                if let Some(up) = up {
                    n.set_lo_up(up);
                }
                if let Some(m) = mtu {
                    n.lo_mtu = m;
                }
                Ok(())
            })
            .map(|()| Vec::new());
    }
    use crate::netlinks::Change;
    let mut changes = Vec::new();
    // As Linux's `do_setlink`: the move first, then the rest, there.
    if let Some(t) = to {
        changes.push(Change::Move(t));
    }
    if let Some(m) = mtu {
        changes.push(Change::Mtu(m));
    }
    if let Some(n) = name
        && n != &f.name[..]
    {
        changes.push(Change::Name(n.to_vec()));
    }
    if let Some(m) = get(IFLA_MASTER).and_then(|v| v.get(..4)) {
        changes.push(Change::Master(u32::from_ne_bytes(m.try_into().unwrap())));
    }
    if let Some(up) = up {
        changes.push(Change::Up(up));
    }
    crate::netlinks::change(&here, f.index, &changes).map(|()| Vec::new())
}

/// The interface an `ifinfomsg` request body names: by its index, or with
/// none by its name (`IFLA_IFNAME`).
fn named<'a>(links: &'a [Interface], body: &[u8]) -> Option<&'a Interface> {
    if body.len() < 16 {
        return None;
    }
    let index = u32::from_ne_bytes(body[4..8].try_into().unwrap());
    if index != 0 {
        return links.iter().find(|f| f.index == index);
    }
    let name = attrs(body, 16).into_iter().find(|(t, _)| *t == IFLA_IFNAME)?.1;
    let name = name.split(|&b| b == 0).next()?;
    links.iter().find(|f| f.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A namespace's `lo`, brought up, of MTU `mtu`.
    fn lo_up(mtu: u32) -> Interface {
        let mut n = crate::ns::Net { lo_mtu: mtu, ..Default::default() };
        n.set_lo_up(true);
        lo(&n)
    }

    #[test]
    fn finds_lo_by_index_or_name() {
        let links = [lo_up(0)];
        let mut body = vec![0u8; 16];
        body[4..8].copy_from_slice(&1i32.to_ne_bytes());
        assert!(named(&links, &body).is_some());
        let mut body = vec![0u8; 16];
        attr(&mut body, IFLA_IFNAME, b"lo\0");
        assert!(named(&links, &body).is_some());
        let mut body = vec![0u8; 16];
        attr(&mut body, IFLA_IFNAME, b"eth0\0");
        assert!(named(&links, &body).is_none());
    }

    #[test]
    fn link_message_parses_back() {
        let b = link_body(&lo_up(1280));
        let a = attrs(&b, 16);
        assert!(a.iter().any(|(t, v)| *t == IFLA_IFNAME && *v == b"lo\0"));
        // The MTU `SIOCSIFMTU` set.
        assert!(a.iter().any(|(t, v)| *t == IFLA_MTU && *v == 1280u32.to_ne_bytes()));
        assert_eq!(u32::from_ne_bytes(b[8..12].try_into().unwrap()) & IFF_UP, IFF_UP);
    }

    /// In the initial namespace, the links and addresses netlink lists are
    /// the host's, as `SIOCGIFCONF` lists them.
    #[test]
    fn the_initial_namespace_lists_the_hosts_interfaces() {
        let links = interfaces(&None);
        let host = crate::host::interfaces();
        assert_eq!(links, host);
        assert!(links.iter().any(|f| f.name == b"lo" && f.flags & IFF_LOOPBACK != 0));
        let v4: usize = links.iter().map(|f| addr_bodies(f, 2).len()).sum();
        let want = host.iter().flat_map(|f| &f.addrs).filter(|a| a.addr.len() == 4).count();
        assert_eq!(v4, want);
    }

    /// A netlink socket's own options are Linux's: others are
    /// `ENOPROTOOPT`, a flag is kept on or off, a group needs to be one the
    /// family has, `NETLINK_LISTEN_ALL_NSID` needs `CAP_NET_BROADCAST`, and
    /// the groups joined read back as Linux lists them.
    #[test]
    fn options_are_linuxs() {
        let fd = socket(3, 0, Opener { net_admin: true, ..Opener::default() }) as i32;
        assert!(fd >= 0);
        let set = |name: u64, v: u32, len: u64, broadcast: bool| {
            setsockopt(fd, SOL_NETLINK, name, (&raw const v) as u64, len, broadcast)
        };
        let get = |name: u64, room: u32| {
            let mut v = [0u32; 4];
            let mut len = room;
            let r = getsockopt(fd, SOL_NETLINK, name, v.as_mut_ptr() as u64, (&raw mut len) as u64);
            (r, len, v)
        };
        assert_eq!(set(6, 1, 4, true), err(errno::ENOPROTOOPT));
        assert_eq!(setsockopt(fd, 0, 1, 0, 0, true), err(errno::ENOPROTOOPT));
        assert_eq!(get(13, 4).0, err(errno::ENOPROTOOPT));
        assert_eq!(set(11, 1, 2, true), err(errno::EINVAL));
        assert_eq!(set(8, 1, 4, false), err(errno::EPERM));
        assert_eq!(get(9, 16), (0, 0, [0; 4]));
        assert_eq!(set(11, 1, 4, true), 0);
        assert_eq!(get(11, 4), (0, 4, [1, 0, 0, 0]));
        assert_eq!(get(11, 2).0, err(errno::EINVAL));
        assert_eq!(set(11, 0, 4, true), 0);
        assert_eq!(get(11, 4).2[0], 0);
        assert_eq!(set(1, 0, 4, true), err(errno::EINVAL));
        assert_eq!(set(1, ROUTE_GROUPS + 1, 4, true), err(errno::EINVAL));
        assert_eq!(set(1, ROUTE_GROUPS, 4, true), 0);
        assert_eq!(set(1, 2, 4, true), 0);
        assert_eq!(get(9, 16), (0, 8, [2, 1 << (ROUTE_GROUPS - 33), 0, 0]));
        // Room for one word: the first, and the room all of them take.
        assert_eq!(get(9, 4), (0, 8, [2, 0, 0, 0]));
        assert_eq!(set(2, 2, 4, true), 0);
        assert_eq!(get(9, 16).2[0], 0);
        closed(fd);
        // SAFETY: the socket made here.
        unsafe { libc::close(fd) };
    }
}
