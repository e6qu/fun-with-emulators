//! The virtual links of fwe's network namespaces: veth pairs and bridges,
//! their addresses, and the paths between namespaces that sockets take.
//!
//! - **Links** are records every fwe process shares ([`Links`]): each has
//!   its namespace (the namespace record's directory), its index there
//!   (`lo` is 1; the rest count up from 2, as Linux numbers them in a
//!   namespace), name, kind, whether it is up, MTU and addresses. A veth
//!   end names its other end; a bridge port names its bridge. A link goes
//!   with its namespace, a veth end with its other end, as on Linux.
//! - **Carrier:** a veth end runs (`IFF_RUNNING`, `IFF_LOWER_UP`) while
//!   both ends are up; a bridge while one of its ports runs.
//! - **Reaching an address** ([`reach`]): the namespace's routes (its
//!   interfaces' own, and each address's network on its link) find the
//!   link toward it; the links joined to that link, through veth pairs and
//!   bridges that are up, are its network segment; the namespace of the
//!   link there that has the address is where a connection goes.
//! - **No packet passes through fwe.** A socket's traffic stays on the
//!   host's loopback ([`crate::netns`]): a namespace's bound port is a
//!   host loopback port, and a connection to another namespace's address
//!   is one to the host port behind it there. A path ([`Paths`]) records,
//!   for the host port of a socket that reached another namespace, its
//!   address and port as the namespaces number them, so each side sees
//!   the other's address as on Linux.
//! - **The initial namespace** is the host's: its interfaces are the
//!   Mac's, beside which links of fwe's can be made there (its namespace
//!   directory is empty), numbered from [`INITIAL_INDEX`] so that they
//!   never take a Mac interface's index, nor its name.

use crate::host::{HostRoute, IfAddr, Interface};
use crate::shared::{Data, Record};
use crate::snapshot::{Dec, Enc};
use fwe_abi::errno;
use std::collections::{BTreeMap, BTreeSet};

/// A link's kind.
pub const VETH: u8 = 1;
pub const BRIDGE: u8 = 2;

const IFF_UP: u32 = 0x1;
const IFF_BROADCAST: u32 = 0x2;
const IFF_RUNNING: u32 = 0x40;
const IFF_MULTICAST: u32 = 0x1000;
const IFF_LOWER_UP: u32 = 0x10000;
const ARPHRD_ETHER: u16 = 1;
/// An Ethernet link's MTU, which a new link has.
pub const MTU: u32 = 1500;
/// The first index of a link of fwe's in the initial namespace, above any
/// the Mac gives its interfaces.
pub const INITIAL_INDEX: u32 = 4096;
/// The longest interface name (`IFNAMSIZ` less its terminator).
const NAME_MAX: usize = 15;

/// One link.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Link {
    /// Its identity among every namespace's links.
    pub id: u64,
    /// Its namespace: the namespace record's directory.
    pub ns: Vec<u8>,
    pub index: u32,
    pub name: Vec<u8>,
    pub kind: u8,
    /// A veth end's other end (its `id`).
    pub peer: u64,
    /// A bridge port's bridge (its `id`; 0: none).
    pub master: u64,
    pub up: bool,
    pub mtu: u32,
    pub addrs: Vec<IfAddr>,
}

impl Link {
    /// Its hardware address: locally administered, from its identity.
    pub fn mac(&self) -> [u8; 6] {
        let i = self.id.to_be_bytes();
        [0x02, 0x66, i[4], i[5], i[6], i[7]]
    }
}

/// Every namespace's links.
#[derive(Clone, Default, Debug)]
pub struct Links {
    next_id: u64,
    /// The next index of each namespace (none yet: 2).
    indexes: BTreeMap<Vec<u8>, u32>,
    links: Vec<Link>,
    /// The id each namespace has for another a link of its is tied to
    /// (`IFLA_LINK_NETNSID`), by (namespace, other): Linux's
    /// `peernet2id_alloc`, the lowest free from 0.
    nsids: BTreeMap<(Vec<u8>, Vec<u8>), i32>,
    /// The routes added to each namespace's main table (`RTM_NEWROUTE`),
    /// each through a link of fwe's (or a namespace's `lo`).
    routes: Vec<Added>,
    /// The namespaces bound to paths in the live mount tables, each with
    /// its table's record, as they were at the last change of the links or
    /// of a binding ([`crate::shared::bound_namespaces`]).
    bound: Vec<(Vec<u8>, Vec<u8>)>,
}

/// A route added to namespace `ns`, with its metric.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Added {
    pub ns: Vec<u8>,
    pub route: HostRoute,
    pub metric: u32,
}

fn put_addr(e: &mut Enc, a: &IfAddr) {
    e.bytes(&a.addr);
    e.u8(a.prefix);
    e.bool(a.broadcast.is_some());
    e.bytes(&a.broadcast.unwrap_or_default());
}

fn get_addr(d: &mut Dec) -> IfAddr {
    let addr = d.bytes();
    let prefix = d.u8();
    let has = d.bool();
    let b = d.bytes();
    let broadcast = (has && b.len() == 4).then(|| [b[0], b[1], b[2], b[3]]);
    IfAddr { addr, prefix, broadcast }
}

impl Data for Links {
    fn encode(&self, e: &mut Enc) {
        e.u64(self.next_id);
        e.u64(self.indexes.len() as u64);
        for (ns, i) in &self.indexes {
            e.bytes(ns);
            e.u32(*i);
        }
        e.u64(self.links.len() as u64);
        for l in &self.links {
            e.u64(l.id);
            e.bytes(&l.ns);
            e.u32(l.index);
            e.bytes(&l.name);
            e.u8(l.kind);
            e.u64(l.peer);
            e.u64(l.master);
            e.bool(l.up);
            e.u32(l.mtu);
            e.u64(l.addrs.len() as u64);
            for a in &l.addrs {
                put_addr(e, a);
            }
        }
        e.u64(self.nsids.len() as u64);
        for ((a, b), id) in &self.nsids {
            e.bytes(a);
            e.bytes(b);
            e.i32(*id);
        }
        e.u64(self.routes.len() as u64);
        for r in &self.routes {
            e.bytes(&r.ns);
            e.u32(u32::from(r.route.family));
            e.bytes(&r.route.dst);
            e.u8(r.route.prefix);
            e.bool(r.route.gateway.is_some());
            e.bytes(r.route.gateway.as_deref().unwrap_or_default());
            e.u32(r.route.index);
            e.u32(r.metric);
        }
        e.u64(self.bound.len() as u64);
        for (ns, table) in &self.bound {
            e.bytes(ns);
            e.bytes(table);
        }
    }

    fn decode(d: &mut Dec) -> Self {
        let next_id = d.u64();
        let n = d.count(12);
        let indexes = (0..n).map(|_| (d.bytes(), d.u32())).collect();
        let n = d.count(48);
        let links = (0..n)
            .map(|_| {
                let (id, ns, index, name) = (d.u64(), d.bytes(), d.u32(), d.bytes());
                let (kind, peer, master, up, mtu) = (d.u8(), d.u64(), d.u64(), d.bool(), d.u32());
                let k = d.count(18);
                let addrs = (0..k).map(|_| get_addr(d)).collect();
                Link { id, ns, index, name, kind, peer, master, up, mtu, addrs }
            })
            .collect();
        let n = d.count(12);
        let nsids = (0..n).map(|_| ((d.bytes(), d.bytes()), d.i32())).collect();
        let n = d.count(26);
        let routes = (0..n)
            .map(|_| {
                let (ns, family, dst, prefix) = (d.bytes(), d.u32() as u16, d.bytes(), d.u8());
                let (via, gateway) = (d.bool(), d.bytes());
                let (index, metric) = (d.u32(), d.u32());
                let gateway = via.then_some(gateway);
                Added { ns, route: HostRoute { family, dst, prefix, gateway, index }, metric }
            })
            .collect();
        let n = d.count(16);
        let bound = (0..n).map(|_| (d.bytes(), d.bytes())).collect();
        Links { next_id, indexes, links, nsids, routes, bound }
    }
}

/// The name of a record every fwe process shares: under test, one of the
/// test process's own, as the namespaces its tests make are only its.
fn shared_name(name: &str) -> String {
    #[cfg(test)]
    return format!("{name}-test-{}", std::process::id());
    #[cfg(not(test))]
    name.to_owned()
}

/// The record of every namespace's links.
fn record() -> Option<&'static Record<Links>> {
    static R: std::sync::OnceLock<Option<Record<Links>>> = std::sync::OnceLock::new();
    R.get_or_init(|| Record::named(&shared_name("netlinks"), 0, Links::default).ok()).as_ref()
}

/// The namespaces that are, as Linux keeps one while anything holds it:
/// the initial one, those a process is in or holds (by a thread, a
/// namespace descriptor or a socket: [`crate::procreg`]), the caller's
/// own, and those bound to paths (`bound`, [`fresh_bound`]) in a table
/// that is (a live namespace's, or an initial one).
fn live_namespaces(bound: &[(Vec<u8>, Vec<u8>)]) -> BTreeSet<Vec<u8>> {
    let mut live: BTreeSet<Vec<u8>> = BTreeSet::from([Vec::new()]);
    for (_, r) in crate::procreg::all() {
        live.extend(r.ns);
        live.extend(r.held);
    }
    if let Some(n) = crate::netns::current() {
        live.insert(n.dir().to_vec());
    }
    let initial = format!("v{}-mnt-init-", crate::shared::FORMAT).into_bytes();
    let held = bound.iter().filter(|(_, table)| {
        live.contains(table)
            || table.rsplit(|&b| b == b'/').next().is_some_and(|n| n.starts_with(&initial))
    });
    let held: Vec<Vec<u8>> = held.map(|(ns, _)| ns.clone()).collect();
    live.extend(held);
    #[cfg(test)]
    live.extend(tests::LIVE.lock().unwrap().iter().cloned());
    live
}

/// A mount that bound a network namespace to a path went: the links take
/// the bindings as they are now, and those of a namespace nothing holds
/// any more go.
pub fn bindings_changed() {
    let _ = update(|_| Ok(()));
}

/// The namespaces bound to paths in the mount tables of the namespaces
/// processes are in or hold, and in the initial tables, now.
fn fresh_bound() -> Vec<(Vec<u8>, Vec<u8>)> {
    let held: BTreeSet<Vec<u8>> = crate::procreg::all()
        .into_iter()
        .flat_map(|(_, r)| r.ns.into_iter().chain(r.held))
        .collect();
    crate::shared::bound_namespaces(&held)
}

/// The links that still are, of `all`, in namespaces `alive`: those of a
/// namespace that is, a veth end with its other end; a port whose bridge
/// went is a port of none.
fn live(all: &[Link], alive: &BTreeSet<Vec<u8>>) -> Vec<Link> {
    let mut v: Vec<Link> = all.iter().filter(|l| alive.contains(&l.ns)).cloned().collect();
    let ids: BTreeSet<u64> = v.iter().map(|l| l.id).collect();
    v.retain(|l| l.kind != VETH || ids.contains(&l.peer));
    let ids: BTreeSet<u64> = v.iter().map(|l| l.id).collect();
    for l in &mut v {
        if l.master != 0 && !ids.contains(&l.master) {
            l.master = 0;
        }
    }
    v
}

/// Every link that still is.
fn all() -> Vec<Link> {
    let Some(r) = record() else { return Vec::new() };
    let t = r.get();
    if t.links.is_empty() {
        return Vec::new();
    }
    live(&t.links, &live_namespaces(&t.bound))
}

/// The id namespace `ns` has for namespace `other`, if it has one.
fn nsid(ns: &[u8], other: &[u8]) -> Option<i32> {
    record()?.get().nsids.get(&(ns.to_vec(), other.to_vec())).copied()
}

/// Change the links with `f`, those that went with their namespaces
/// dropped first.
fn update<R>(f: impl FnOnce(&mut Links) -> Result<R, i32>) -> Result<R, i32> {
    let r = record().ok_or(errno::ENOMEM)?;
    let bound = fresh_bound();
    let alive = live_namespaces(&bound);
    r.update(|t| {
        t.bound = bound;
        t.links = live(&t.links, &alive);
        t.indexes.retain(|ns, _| alive.contains(ns));
        t.nsids.retain(|(a, b), _| alive.contains(a) && alive.contains(b));
        let out = f(t)?;
        // A route goes with its link, as Linux flushes a device's routes
        // when it goes down, moves or goes away.
        let links = &t.links;
        t.routes.retain(|r| {
            alive.contains(&r.ns)
                && (r.route.index == 1 && !r.ns.is_empty()
                    || links.iter().any(|l| l.ns == r.ns && l.index == r.route.index && l.up))
        });
        Ok(out)
    })
}

/// The routes added to namespace `ns`'s main table.
pub fn routes_of(ns: &[u8]) -> Vec<HostRoute> {
    let Some(r) = record() else { return Vec::new() };
    let t = r.get();
    let mut v: Vec<&Added> = t.routes.iter().filter(|r| r.ns == ns).collect();
    v.sort_by_key(|r| r.metric);
    v.into_iter().map(|r| r.route.clone()).collect()
}

/// The routes of namespace `ns`, whose interfaces are `ifs`, beside each
/// address's own ([`crate::routes::table`]'s): in the initial namespace
/// the host's, then each link of fwe's address's network and the routes
/// added there.
pub fn main_routes(ns: &[u8], ifs: &[Interface]) -> Vec<HostRoute> {
    let mut v = if ns.is_empty() { crate::host::routes() } else { Vec::new() };
    v.extend(connected(ifs));
    v.extend(routes_of(ns));
    v
}

/// Add route `route` (of metric `metric`) to namespace `ns`, whose
/// interfaces are `ifs`, as Linux's `fib_table_insert` does: through the
/// interface `route.index` names, or the one its gateway is on (0: find
/// it); `EEXIST` for one to the same destination and metric unless
/// `replace`, `ENETUNREACH` for a gateway no link reaches, `ENETDOWN`
/// for an interface that is down, `ENODEV` for none. In the initial
/// namespace only through a link of fwe's: the Mac's routes are not the
/// guest's to change (`EPERM`).
pub fn add_route(
    ns: &[u8],
    ifs: &[Interface],
    mut route: HostRoute,
    metric: u32,
    replace: bool,
) -> Result<(), i32> {
    if let Some(g) = route.gateway.clone() {
        // The gateway is on a link: one of the namespace's networks.
        let on: Vec<HostRoute> = connected(ifs)
            .into_iter()
            .filter(|c| c.gateway.is_none() && crate::routes::within(&g, &c.dst, c.prefix))
            .collect();
        let found = on.iter().find(|c| route.index == 0 || c.index == route.index);
        match found {
            Some(c) => route.index = c.index,
            None => return Err(errno::ENETUNREACH),
        }
    }
    let f = ifs.iter().find(|f| f.index == route.index).ok_or(errno::ENODEV)?;
    if ns.is_empty() && f.kind.is_empty() {
        return Err(errno::EPERM);
    }
    if f.flags & IFF_UP == 0 {
        return Err(errno::ENETDOWN);
    }
    update(|t| {
        let same = |r: &Added| {
            r.ns == ns
                && r.route.family == route.family
                && r.route.dst == route.dst
                && r.route.prefix == route.prefix
                && r.metric == metric
        };
        match t.routes.iter().position(same) {
            Some(_) if !replace => Err(errno::EEXIST),
            Some(i) => {
                t.routes[i].route = route.clone();
                Ok(())
            }
            None => {
                t.routes.push(Added { ns: ns.to_vec(), route: route.clone(), metric });
                Ok(())
            }
        }
    })
}

/// Delete namespace `ns`'s added route to `dst`/`prefix` of `family`
/// (through interface `index` and of `metric` where given): `ESRCH` if
/// there is none.
pub fn del_route(
    ns: &[u8],
    family: u16,
    dst: &[u8],
    prefix: u8,
    index: Option<u32>,
    metric: Option<u32>,
) -> Result<(), i32> {
    update(|t| {
        let at = t
            .routes
            .iter()
            .position(|r| {
                r.ns == ns
                    && r.route.family == family
                    && r.route.dst == dst
                    && r.route.prefix == prefix
                    && index.is_none_or(|i| i == r.route.index)
                    && metric.is_none_or(|m| m == r.metric)
            })
            .ok_or(errno::ESRCH)?;
        t.routes.remove(at);
        Ok(())
    })
}

/// Whether link `l` runs: up, and for a veth its other end up too, for a
/// bridge one of its ports running.
fn carrier(l: &Link, all: &[Link]) -> bool {
    if !l.up {
        return false;
    }
    match l.kind {
        VETH => all.iter().any(|p| p.id == l.peer && p.up),
        BRIDGE => all.iter().any(|p| p.master == l.id && p.id != l.id && carrier(p, all)),
        _ => false,
    }
}

/// The links of namespace `ns`, by index.
pub fn of(ns: &[u8]) -> Vec<Link> {
    let mut v: Vec<Link> = all().into_iter().filter(|l| l.ns == ns).collect();
    v.sort_by_key(|l| l.index);
    v
}

/// The interfaces of namespace `ns`'s links (its `lo` aside), as the
/// interface requests and netlink show them.
pub fn interfaces(ns: &[u8]) -> Vec<Interface> {
    let all = all();
    let mut v: Vec<&Link> = all.iter().filter(|l| l.ns == ns).collect();
    v.sort_by_key(|l| l.index);
    v.into_iter().map(|l| interface(l, &all)).collect()
}

/// Link `l` as an interface.
fn interface(l: &Link, all: &[Link]) -> Interface {
    let running = carrier(l, all);
    let flags = IFF_BROADCAST
        | IFF_MULTICAST
        | if l.up { IFF_UP } else { 0 }
        | if running { IFF_RUNNING | IFF_LOWER_UP } else { 0 };
    let addrs = l
        .addrs
        .iter()
        .map(|a| IfAddr {
            broadcast: a.broadcast.or_else(|| broadcast_of(&a.addr, a.prefix)),
            ..a.clone()
        })
        .collect();
    let index_of = |id: u64| all.iter().find(|p| p.id == id).map_or(0, |p| p.index);
    let peer = all.iter().find(|p| l.kind == VETH && p.id == l.peer);
    Interface {
        name: l.name.clone(),
        index: l.index,
        flags,
        mtu: l.mtu,
        hw_type: ARPHRD_ETHER,
        hw_addr: l.mac().to_vec(),
        addrs,
        kind: if l.kind == VETH { b"veth".to_vec() } else { b"bridge".to_vec() },
        link: peer.map_or(0, |p| p.index),
        link_netnsid: peer.filter(|p| p.ns != l.ns).and_then(|p| nsid(&l.ns, &p.ns)),
        master: if l.master != 0 { index_of(l.master) } else { 0 },
    }
}

/// An IPv4 address's network's broadcast address, below a /31.
fn broadcast_of(addr: &[u8], prefix: u8) -> Option<[u8; 4]> {
    let a: [u8; 4] = addr.try_into().ok()?;
    if prefix >= 31 {
        return None;
    }
    let host = u32::MAX >> prefix;
    Some((u32::from_be_bytes(a) | host).to_be_bytes())
}

/// `a`'s network of `prefix` bits.
fn network(a: &[u8], prefix: u8) -> Vec<u8> {
    a.iter()
        .enumerate()
        .map(|(i, &b)| {
            let bits = (prefix as usize).saturating_sub(i * 8).min(8);
            b & if bits == 0 { 0 } else { 0xffu8 << (8 - bits) }
        })
        .collect()
}

/// The routes Linux makes for the addresses of the links of fwe's among
/// interfaces `ifs` that are up: each address's network, on its link (a
/// host interface's are the host's own routes).
pub fn connected(ifs: &[Interface]) -> Vec<HostRoute> {
    let mut out = Vec::new();
    for f in ifs.iter().filter(|f| f.flags & IFF_UP != 0 && !f.kind.is_empty()) {
        for a in &f.addrs {
            let family = if a.addr.len() == 4 { 2 } else { 10 };
            out.push(HostRoute {
                family,
                dst: network(&a.addr, a.prefix),
                prefix: a.prefix,
                gateway: None,
                index: f.index,
            });
        }
    }
    out
}

/// Whether interface name `name` is one a link can have.
fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && name != b"."
        && name != b".."
        && !name.iter().any(|&b| b == b'/' || b == b':' || b.is_ascii_whitespace() || b == 0)
}

/// Whether namespace `ns` has an interface named `name`: `lo`, in the
/// initial namespace one of the Mac's, or a link of fwe's.
fn taken(t: &Links, ns: &[u8], name: &[u8]) -> bool {
    name == b"lo"
        || t.links.iter().any(|l| l.ns == ns && l.name == name)
        || ns.is_empty() && crate::host::interfaces().iter().any(|f| f.name == name)
}

/// The first free name of `prefix` with a number (`veth0`, `veth1`...).
fn free_name(t: &Links, ns: &[u8], prefix: &str) -> Vec<u8> {
    (0..)
        .map(|n| format!("{prefix}{n}").into_bytes())
        .find(|n| !taken(t, ns, n))
        .unwrap_or_default()
}

/// Give namespaces `a` and `b` ids for each other, unless they are one or
/// have them.
fn tie(t: &mut Links, a: &[u8], b: &[u8]) {
    if a == b {
        return;
    }
    for (x, y) in [(a, b), (b, a)] {
        if t.nsids.contains_key(&(x.to_vec(), y.to_vec())) {
            continue;
        }
        let used: BTreeSet<i32> =
            t.nsids.iter().filter(|((v, _), _)| v == x).map(|(_, &id)| id).collect();
        let id = (0..).find(|i| !used.contains(i)).unwrap_or(0);
        t.nsids.insert((x.to_vec(), y.to_vec()), id);
    }
}

/// The index the links of namespace `ns` start at.
fn first_index(ns: &[u8]) -> u32 {
    if ns.is_empty() { INITIAL_INDEX } else { 2 }
}

/// The next index of namespace `ns`, taken.
fn next_index(t: &mut Links, ns: &[u8]) -> u32 {
    let next = t.indexes.entry(ns.to_vec()).or_insert(first_index(ns));
    let i = *next;
    *next += 1;
    i
}

/// A new link of `kind` named `name` (or a free name), in `ns`.
fn new_link(
    t: &mut Links,
    ns: &[u8],
    name: Option<&[u8]>,
    kind: u8,
    mtu: u32,
) -> Result<Link, i32> {
    let name = match name {
        Some(n) if !valid_name(n) => return Err(errno::EINVAL),
        Some(n) if taken(t, ns, n) => return Err(errno::EEXIST),
        Some(n) => n.to_vec(),
        None => free_name(t, ns, if kind == VETH { "veth" } else { "bridge" }),
    };
    t.next_id += 1;
    Ok(Link {
        id: t.next_id,
        ns: ns.to_vec(),
        index: next_index(t, ns),
        name,
        kind,
        peer: 0,
        master: 0,
        up: false,
        mtu,
        addrs: Vec::new(),
    })
}

/// Make a veth pair, both ends down: one named `name` in namespace `ns`
/// of MTU `mtu`, the other named `peer_name` in `peer_ns` of MTU
/// `peer_mtu` (a free name where none is given). Their indexes.
pub fn add_veth(
    ns: &[u8],
    name: Option<&[u8]>,
    peer_ns: &[u8],
    peer_name: Option<&[u8]>,
    mtu: u32,
    peer_mtu: u32,
) -> Result<(u32, u32), i32> {
    let made = update(|t| {
        let mut a = new_link(t, ns, name, VETH, mtu)?;
        // The other end's name, free in its namespace beside this one's.
        let same = (peer_ns == ns).then(|| a.name.clone());
        let pname = match (peer_name, &same) {
            (Some(n), Some(an)) if n == &an[..] => return Err(errno::EEXIST),
            _ => peer_name,
        };
        let mut b = new_link(t, peer_ns, pname, VETH, peer_mtu)?;
        if pname.is_none() && same.as_deref() == Some(&b.name[..]) {
            t.links.push(a.clone());
            b.name = free_name(t, peer_ns, "veth");
            t.links.pop();
        }
        a.peer = b.id;
        b.peer = a.id;
        tie(t, ns, peer_ns);
        let made = (a.index, b.index);
        t.links.push(a);
        t.links.push(b);
        Ok(made)
    })?;
    crate::sysctl::interface_made(ns, made.0);
    crate::sysctl::interface_made(peer_ns, made.1);
    Ok(made)
}

/// Make a bridge named `name` (or a free name) in namespace `ns`, down.
/// Its index.
pub fn add_bridge(ns: &[u8], name: Option<&[u8]>, mtu: u32) -> Result<u32, i32> {
    let index = update(|t| {
        let l = new_link(t, ns, name, BRIDGE, mtu)?;
        let index = l.index;
        t.links.push(l);
        Ok(index)
    })?;
    crate::sysctl::interface_made(ns, index);
    Ok(index)
}

/// A change to a link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Up(bool),
    Mtu(u32),
    Name(Vec<u8>),
    /// A port of the bridge of this index in the link's namespace (0:
    /// of none).
    Master(u32),
    /// Into the namespace whose record is this directory.
    Move(Vec<u8>),
}

/// Make `changes` to link `index` of namespace `ns`, all or none.
pub fn change(ns: &[u8], index: u32, changes: &[Change]) -> Result<(), i32> {
    // Where a move took the link: a new interface there.
    let mut moved = None;
    update(|t| {
        let at =
            t.links.iter().position(|l| l.ns == ns && l.index == index).ok_or(errno::ENODEV)?;
        for c in changes {
            match c {
                Change::Up(up) => t.links[at].up = *up,
                Change::Mtu(m) => {
                    if !(68..=65535).contains(m) {
                        return Err(errno::EINVAL);
                    }
                    t.links[at].mtu = *m;
                }
                Change::Name(n) => {
                    if !valid_name(n) {
                        return Err(errno::EINVAL);
                    }
                    let here = t.links[at].ns.clone();
                    if t.links[at].name != *n && taken(t, &here, n) {
                        return Err(errno::EEXIST);
                    }
                    t.links[at].name = n.clone();
                }
                Change::Master(0) => t.links[at].master = 0,
                Change::Master(m) => {
                    let here = t.links[at].ns.clone();
                    let b = t
                        .links
                        .iter()
                        .find(|l| l.ns == here && l.index == *m)
                        .ok_or(errno::ENODEV)?;
                    if b.kind != BRIDGE || t.links[at].kind == BRIDGE {
                        return Err(errno::EINVAL);
                    }
                    t.links[at].master = b.id;
                }
                Change::Move(to) => {
                    if *to == t.links[at].ns {
                        continue;
                    }
                    if taken(t, to, &t.links[at].name) {
                        return Err(errno::EEXIST);
                    }
                    // As Linux moves a device: down, its addresses gone,
                    // a port of no bridge, at its index where that is free
                    // there.
                    let id = t.links[at].id;
                    let keep = t.links[at].index;
                    let free = keep >= first_index(to)
                        && !t.links.iter().any(|l| l.ns == *to && l.index == keep);
                    let index = if free {
                        let next = t.indexes.entry(to.clone()).or_insert(first_index(to));
                        *next = (*next).max(keep + 1);
                        keep
                    } else {
                        next_index(t, to)
                    };
                    for l in t.links.iter_mut().filter(|l| l.master == id) {
                        l.master = 0;
                    }
                    if t.links[at].kind == VETH
                        && let Some(p) = t.links.iter().find(|p| p.id == t.links[at].peer)
                    {
                        let other = p.ns.clone();
                        tie(t, to, &other);
                    }
                    let l = &mut t.links[at];
                    l.ns = to.clone();
                    l.index = index;
                    l.up = false;
                    l.addrs.clear();
                    l.master = 0;
                    moved = Some((to.clone(), index));
                }
            }
        }
        Ok(())
    })?;
    if let Some((to, index)) = moved {
        crate::sysctl::interface_made(&to, index);
    }
    Ok(())
}

/// Delete link `index` of namespace `ns`: a veth end with its other end,
/// a bridge leaving its ports in none.
pub fn delete(ns: &[u8], index: u32) -> Result<(), i32> {
    update(|t| {
        let l = t.links.iter().find(|l| l.ns == ns && l.index == index).ok_or(errno::ENODEV)?;
        let (id, peer) = (l.id, l.peer);
        t.links.retain(|l| l.id != id && !(l.kind == VETH && l.id == peer));
        for l in t.links.iter_mut().filter(|l| l.master == id) {
            l.master = 0;
        }
        Ok(())
    })
}

/// Give link `index` of namespace `ns` address `a`: `EEXIST` if it has
/// it, unless `replace`.
pub fn add_addr(ns: &[u8], index: u32, a: IfAddr, replace: bool) -> Result<(), i32> {
    update(|t| {
        let l = t.links.iter_mut().find(|l| l.ns == ns && l.index == index).ok_or(errno::ENODEV)?;
        match l.addrs.iter().position(|x| x.addr == a.addr) {
            Some(_) if !replace => Err(errno::EEXIST),
            Some(i) => {
                l.addrs[i] = a;
                Ok(())
            }
            None => {
                l.addrs.push(a);
                Ok(())
            }
        }
    })
}

/// Take address `addr` from link `index` of namespace `ns`.
pub fn del_addr(ns: &[u8], index: u32, addr: &[u8]) -> Result<(), i32> {
    update(|t| {
        let l = t.links.iter_mut().find(|l| l.ns == ns && l.index == index).ok_or(errno::ENODEV)?;
        let before = l.addrs.len();
        l.addrs.retain(|x| x.addr != addr);
        if l.addrs.len() == before { Err(errno::EADDRNOTAVAIL) } else { Ok(()) }
    })
}

/// Whether namespace `ns` has links of fwe's, as recorded (cheaply: those
/// of namespaces that went with them are counted until the next change).
pub fn any_in(ns: &[u8]) -> bool {
    record().is_some_and(|r| r.get().links.iter().any(|l| l.ns == ns))
}

/// Whether namespace `ns` has address `addr` on one of its links.
pub fn has_addr(ns: &[u8], addr: &[u8]) -> bool {
    all().iter().any(|l| l.ns == ns && l.addrs.iter().any(|a| a.addr == addr))
}

/// Where an address is, from a namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reach {
    /// The namespace that has it (its record's directory; empty: the
    /// initial one), unless it is beyond, on the Mac's networks.
    pub ns: Vec<u8>,
    pub beyond: bool,
    /// The address the connection leaves from, in the namespace it starts
    /// in, and the one it arrives from, as the far side sees it.
    pub src: Vec<u8>,
    pub seen: Vec<u8>,
    /// The address and port it arrives at: the one asked for, or where a
    /// namespace on the way translates it to.
    pub dst: Vec<u8>,
    pub dport: u16,
    /// The port it arrives from, where a namespace on the way translates
    /// the socket's.
    pub sport: Option<u16>,
}

/// The interfaces of the namespace whose record is `ns` (empty: the
/// initial one, the Mac's and fwe's links there).
pub fn interfaces_of(ns: &[u8]) -> Vec<Interface> {
    if ns.is_empty() {
        let mut v = crate::host::interfaces();
        v.extend(interfaces(ns));
        return v;
    }
    match Record::<crate::ns::Net>::join(ns, 0) {
        Ok(n) => crate::netlink::namespace_interfaces(&n.get(), ns),
        Err(_) => interfaces(ns),
    }
}

/// The route the namespace whose record is `ns`, of interfaces `ifs`,
/// takes to `dst`.
fn route_in(ns: &[u8], ifs: &[Interface], dst: &[u8]) -> Result<crate::routes::Route, i32> {
    let routes = crate::routes::table(ifs, &main_routes(ns, ifs));
    crate::routes::lookup(&routes, dst).cloned().ok_or(errno::ENETUNREACH)
}

/// Whether the namespace whose record is `ns` forwards IPv4 or IPv6
/// (`v6`) packets not its own that arrive on interface `iif`
/// ([`crate::sysctl::forwarding`]).
fn forwards(ns: &[u8], v6: bool, iif: u32) -> bool {
    let rec = if ns.is_empty() { None } else { Record::<crate::ns::Net>::join(ns, 0).ok() };
    if !ns.is_empty() && rec.is_none() {
        return false;
    }
    crate::sysctl::forwarding(rec.as_ref(), v6, iif)
}

/// The interface of `ifs` whose index is `index`, as a hook sees it.
fn iface(ifs: &[Interface], index: u32) -> Option<crate::nfeval::Iface> {
    let f = ifs.iter().find(|f| f.index == index)?;
    Some(crate::nfeval::Iface {
        index,
        name: f.name.clone(),
        kind: f.kind.clone(),
        loopback: f.hw_type == 772,
    })
}

/// A namespace's routes, as its rules ask of them (`fib`, `addrtype`).
struct NsRoutes<'a> {
    ns: &'a [u8],
    ifs: &'a [Interface],
}

impl crate::nfeval::Routes for NsRoutes<'_> {
    fn addr_type(&self, a: &[u8]) -> u8 {
        // `RTN_UNREACHABLE` where there is no route.
        route_in(self.ns, self.ifs, a).map_or(7, |r| r.kind)
    }
    fn route(&self, a: &[u8]) -> Option<crate::nfeval::Iface> {
        iface(self.ifs, route_in(self.ns, self.ifs, a).ok()?.oif)
    }
    fn addr_of(&self, index: u32, v6: bool) -> Option<Vec<u8>> {
        let f = self.ifs.iter().find(|f| f.index == index)?;
        let n = if v6 { 16 } else { 4 };
        f.addrs.iter().find(|a| a.addr.len() == n).map(|a| a.addr.clone())
    }
}

/// Run hook `hook` of the namespace whose record is `ns` (of interfaces
/// `ifs`) over packet `p`, translating it as a NAT chain binds it (`nat`:
/// that kind is not bound yet): the error a sender sees where it is
/// dropped (`dropped`) or rejected.
fn run_hook(
    ns: &[u8],
    ifs: &[Interface],
    hook: u32,
    nat: bool,
    p: &mut crate::nfeval::Packet,
    dropped: i32,
) -> Result<(), i32> {
    use crate::nfeval::{Nat, Outcome};
    let Some(rs) = crate::nftables::ruleset(ns) else { return Ok(()) };
    let rs = rs.get();
    if rs.tables.is_empty() {
        return Ok(());
    }
    let routes = NsRoutes { ns, ifs };
    let nat = match crate::nfeval::hook(&rs, hook, p, nat, &routes) {
        Outcome::Accept(None) => return Ok(()),
        Outcome::Accept(Some(n)) => n,
        Outcome::Drop => return Err(dropped),
        Outcome::Reject(e) => return Err(e),
    };
    let v6 = p.v6;
    match nat {
        Nat::Dnat(addr, port) => {
            p.daddr = addr.unwrap_or_else(|| p.daddr.clone());
            p.dport = port.unwrap_or(p.dport);
            p.dnat = true;
        }
        Nat::Redirect(port) => {
            // To this host: its loopback for one of its own, else the
            // address it came in on.
            p.daddr = match &p.iif {
                Some(i) if hook == crate::nfeval::PREROUTING => {
                    crate::nfeval::Routes::addr_of(&routes, i.index, v6).ok_or(dropped)?
                }
                _ if v6 => crate::netlink::LOOPBACK_V6.to_vec(),
                _ => vec![127, 0, 0, 1],
            };
            p.dport = port.unwrap_or(p.dport);
            p.dnat = true;
        }
        Nat::Snat(addr, port) => {
            p.saddr = addr.unwrap_or_else(|| p.saddr.clone());
            p.sport = port.unwrap_or(p.sport);
        }
        Nat::Masquerade(port) => {
            let out = p.oif.as_ref().map(|o| o.index).ok_or(dropped)?;
            p.saddr = crate::nfeval::Routes::addr_of(&routes, out, v6).ok_or(dropped)?;
            p.sport = port.unwrap_or(p.sport);
        }
    }
    Ok(())
}

/// The most namespaces a connection passes through, as a packet's hop
/// limit would end it.
const HOPS: usize = 16;

/// Where address `dst`, port `dport` is from the namespace whose record
/// is `ns`, for a connection of `proto` from a socket bound to address
/// `bound` (if not the wildcard) and port `sport` (0: none yet), as Linux
/// routes and filters its first packet there:
///
/// - **routes:** by the namespace's route, to the namespace on that
///   link's network segment that has the address or the route's gateway;
///   through a gateway's namespace by its own route, if it forwards;
///   through the initial namespace's own (the Mac's) routes, to the Mac's
///   networks beyond, for a connection that leaves from one of the Mac's
///   own addresses (translated so by a rule: a reply to any other would
///   not find its way back);
/// - **rules** ([`crate::nfeval`]): each namespace's on the way, at its
///   hooks (`output` and `postrouting` where it starts; `prerouting`,
///   then `input`, or `forward` and `postrouting`, in each it reaches),
///   translating its addresses and ports as they bind it.
///
/// `ENETUNREACH` where a namespace has no route, `EHOSTUNREACH` where
/// nothing on the segment has the address or gateway (or the hops run
/// out), `ETIMEDOUT` where a namespace that does not forward, or a rule,
/// drops it on the way, `EPERM` where a rule drops it where it starts; a
/// rule that rejects it, its error.
pub fn reach(
    ns: &[u8],
    proto: u8,
    dst: &[u8],
    dport: u16,
    bound: Option<&[u8]>,
    sport: u16,
) -> Result<Reach, i32> {
    use crate::nfeval::{INPUT, OUTPUT, POSTROUTING, PREROUTING};
    let v6 = dst.len() == 16;
    let mut p = crate::nfeval::Packet {
        v6,
        proto,
        daddr: dst.to_vec(),
        dport,
        sport,
        ..Default::default()
    };
    let at = ns.to_vec();
    let ifs = interfaces_of(&at);
    let mut r = route_in(&at, &ifs, dst)?;
    let local = |r: &crate::routes::Route| r.kind == crate::routes::RTN_LOCAL;
    let src = match bound {
        Some(b) => b.to_vec(),
        None if local(&r) => r.prefsrc.clone().unwrap_or_else(|| dst.to_vec()),
        None => r
            .prefsrc
            .clone()
            .or_else(|| crate::routes::source(&ifs, r.oif, dst))
            .ok_or(errno::ENETUNREACH)?,
    };
    p.saddr = src.clone();
    p.oif = iface(&ifs, r.oif);
    p.orig = (p.saddr.clone(), p.daddr.clone(), p.sport, p.dport);
    let rules = |at: &[u8]| crate::nftables::any(at);
    if rules(&at) {
        run_hook(&at, &ifs, OUTPUT, true, &mut p, errno::EPERM)?;
        if p.daddr != dst {
            r = route_in(&at, &ifs, &p.daddr)?;
            p.oif = iface(&ifs, r.oif);
        }
        run_hook(&at, &ifs, POSTROUTING, true, &mut p, errno::EPERM)?;
    }
    let done = |at: Vec<u8>, beyond: bool, p: &crate::nfeval::Packet| Reach {
        ns: at,
        beyond,
        src: src.clone(),
        seen: p.saddr.clone(),
        dst: p.daddr.clone(),
        dport: p.dport,
        sport: (p.sport != sport).then_some(p.sport),
    };
    if local(&r) {
        if rules(&at) {
            // Delivered through the loopback; its translations are bound.
            p.iif = ifs.iter().find(|f| f.hw_type == 772).and_then(|f| iface(&ifs, f.index));
            p.oif = None;
            run_hook(&at, &ifs, PREROUTING, false, &mut p, errno::ETIMEDOUT)?;
            run_hook(&at, &ifs, INPUT, false, &mut p, errno::ETIMEDOUT)?;
        }
        return Ok(done(at, false, &p));
    }
    travel(at, r, p, done)
}

/// Where a connection of `proto` from `src`, port `sport`, to `dst`, port
/// `dport`, goes that arrives at the initial namespace from the Mac's
/// networks (a client elsewhere on them reaching the Mac): in by the
/// interface its replies would leave by, through the namespace's
/// `prerouting` hook, then to the namespace that has the address it is
/// sent to, as [`reach`] finds it.
pub fn arrive(proto: u8, dst: &[u8], dport: u16, src: &[u8], sport: u16) -> Result<Reach, i32> {
    let v6 = dst.len() == 16;
    let mut p = crate::nfeval::Packet {
        v6,
        proto,
        saddr: src.to_vec(),
        daddr: dst.to_vec(),
        dport,
        sport,
        ..Default::default()
    };
    let ifs = interfaces_of(b"");
    let back = route_in(b"", &ifs, src)?;
    let done = |at: Vec<u8>, beyond: bool, p: &crate::nfeval::Packet| Reach {
        ns: at,
        beyond,
        src: src.to_vec(),
        seen: p.saddr.clone(),
        dst: p.daddr.clone(),
        dport: p.dport,
        sport: (p.sport != sport).then_some(p.sport),
    };
    match enter(b"", &ifs, back.oif, &mut p)? {
        None => Ok(done(Vec::new(), false, &p)),
        Some(r) => travel(Vec::new(), r, p, done),
    }
}

/// Packet `p` arriving at the namespace whose record is `at`, of
/// interfaces `ifs`, on interface `iif`: its `prerouting` hook, then its
/// route. `None` if it is the namespace's own (its `input` hook passed),
/// else the route it is forwarded by (its `forward` and `postrouting`
/// hooks passed); `ETIMEDOUT` where the namespace does not forward it, or
/// a rule drops it.
fn enter(
    at: &[u8],
    ifs: &[Interface],
    iif: u32,
    p: &mut crate::nfeval::Packet,
) -> Result<Option<crate::routes::Route>, i32> {
    use crate::nfeval::{FORWARD, INPUT, POSTROUTING, PREROUTING};
    // A connection of this namespace's own, as its conntrack sees it.
    p.iif = iface(ifs, iif);
    p.oif = None;
    p.orig = (p.saddr.clone(), p.daddr.clone(), p.sport, p.dport);
    p.dnat = false;
    // (A packet's mark stays in the namespace that set it.)
    p.mark = 0;
    let rules = crate::nftables::any(at);
    if rules {
        run_hook(at, ifs, PREROUTING, true, p, errno::ETIMEDOUT)?;
    }
    let r = route_in(at, ifs, &p.daddr)?;
    if r.kind == crate::routes::RTN_LOCAL {
        if rules {
            run_hook(at, ifs, INPUT, true, p, errno::ETIMEDOUT)?;
        }
        return Ok(None);
    }
    if !forwards(at, p.v6, iif) {
        return Err(errno::ETIMEDOUT);
    }
    p.oif = iface(ifs, r.oif);
    if rules {
        run_hook(at, ifs, FORWARD, false, p, errno::ETIMEDOUT)?;
        run_hook(at, ifs, POSTROUTING, true, p, errno::ETIMEDOUT)?;
    }
    Ok(Some(r))
}

/// Packet `p` leaving the namespace whose record is `at` by route `r`, hop
/// by hop ([`HOPS`] at most) to the namespace that takes it ([`enter`]),
/// or out by one of the Mac's interfaces to its networks; `done` makes the
/// result of where it ends.
fn travel(
    mut at: Vec<u8>,
    mut r: crate::routes::Route,
    mut p: crate::nfeval::Packet,
    done: impl Fn(Vec<u8>, bool, &crate::nfeval::Packet) -> Reach,
) -> Result<Reach, i32> {
    let all = all();
    for _ in 0..HOPS {
        let Some(link) = all.iter().find(|l| l.ns == at && l.index == r.oif) else {
            // One of the Mac's interfaces: its networks beyond, for a
            // connection from one of its own addresses.
            if at.is_empty() {
                let mac = crate::host::interfaces()
                    .iter()
                    .any(|f| f.addrs.iter().any(|a| a.addr == p.saddr));
                if !mac {
                    return Err(errno::ETIMEDOUT);
                }
                return Ok(done(at, true, &p));
            }
            return Err(errno::ENETUNREACH);
        };
        let next = r.gateway.clone().unwrap_or_else(|| p.daddr.clone());
        let owner = segment(&all, link.id)
            .into_iter()
            .find(|l| {
                l.id != link.id && l.master == 0 && l.up && l.addrs.iter().any(|a| a.addr == next)
            })
            .ok_or(errno::EHOSTUNREACH)?;
        at = owner.ns.clone();
        let ifs = interfaces_of(&at);
        match enter(&at, &ifs, owner.index, &mut p)? {
            None => return Ok(done(at, false, &p)),
            Some(next) => r = next,
        }
    }
    Err(errno::EHOSTUNREACH)
}

/// The links joined to link `from` (it among them) through veth pairs and
/// bridges that run: its network segment. Empty if `from` does not run.
fn segment(all: &[Link], from: u64) -> Vec<&Link> {
    let by_id: BTreeMap<u64, &Link> = all.iter().map(|l| (l.id, l)).collect();
    let Some(&start) = by_id.get(&from) else { return Vec::new() };
    if !carrier(start, all) {
        return Vec::new();
    }
    let mut seen = BTreeSet::from([from]);
    let mut todo = vec![start];
    let mut out = Vec::new();
    while let Some(l) = todo.pop() {
        out.push(l);
        let mut next: Vec<&Link> = Vec::new();
        if l.kind == VETH
            && let Some(&p) = by_id.get(&l.peer)
            && p.up
            && l.up
        {
            next.push(p);
        }
        if l.master != 0
            && let Some(&b) = by_id.get(&l.master)
            && b.up
            && l.up
        {
            next.push(b);
        }
        if l.kind == BRIDGE && l.up {
            next.extend(all.iter().filter(|p| p.master == l.id && p.up));
        }
        for n in next {
            if seen.insert(n.id) {
                todo.push(n);
            }
        }
    }
    out
}

/// A socket's path to another address of fwe's namespaces than a
/// loopback one: where it is and what it reached, as the namespaces
/// number them, so that each side sees the other's address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Path {
    /// Its own address and port.
    pub src: Vec<u8>,
    pub sport: u16,
    /// The address and port it last reached there, and the host port
    /// behind them.
    pub dst: Vec<u8>,
    pub dport: u16,
    pub dhost: u16,
    /// Its process (pid and start time): a path of one that ended is
    /// stale.
    pub owner: (i32, u64),
}

/// Every path, by the socket's protocol key (`crate::netns`'s, with its
/// IPv6 bit), its host port, and the namespace it reached (its record's
/// directory).
#[derive(Clone, Default, Debug)]
pub struct Paths {
    by_port: BTreeMap<(u8, u16, Vec<u8>), Path>,
}

impl Data for Paths {
    fn encode(&self, e: &mut Enc) {
        e.u64(self.by_port.len() as u64);
        for ((k, port, ns), p) in &self.by_port {
            e.u8(*k);
            e.u32(u32::from(*port));
            e.bytes(ns);
            e.bytes(&p.src);
            e.u32(u32::from(p.sport));
            e.bytes(&p.dst);
            e.u32(u32::from(p.dport));
            e.u32(u32::from(p.dhost));
            e.i32(p.owner.0);
            e.u64(p.owner.1);
        }
    }

    fn decode(d: &mut Dec) -> Self {
        let n = d.count(44);
        let by_port = (0..n)
            .map(|_| {
                let key = (d.u8(), d.u32() as u16, d.bytes());
                let (src, sport) = (d.bytes(), d.u32() as u16);
                let (dst, dport, dhost) = (d.bytes(), d.u32() as u16, d.u32() as u16);
                let owner = (d.i32(), d.u64());
                (key, Path { src, sport, dst, dport, dhost, owner })
            })
            .collect();
        Paths { by_port }
    }
}

fn paths() -> Option<&'static Record<Paths>> {
    static R: std::sync::OnceLock<Option<Record<Paths>>> = std::sync::OnceLock::new();
    R.get_or_init(|| Record::named(&shared_name("netpaths"), 0, Paths::default).ok()).as_ref()
}

/// This process, as a path names its owner.
fn me() -> (i32, u64) {
    (crate::host::pid().get(), crate::procreg::own_start().unwrap_or(0))
}

/// Whether path `p` is this process's or a running one's.
fn current_path(p: &Path, me: (i32, u64)) -> bool {
    p.owner == me || crate::procreg::alive_kept(p.owner)
}

/// Record the path of this process's socket of protocol key `key` at host
/// port `port` to namespace `to_ns`.
pub fn set_path(key: u8, port: u16, to_ns: &[u8], mut p: Path) {
    let Some(r) = paths() else { return };
    let me = me();
    p.owner = me;
    let k = (key, port, to_ns.to_vec());
    if r.get().by_port.get(&k) == Some(&p) {
        return;
    }
    let _ = r.update(|t| {
        // Those of processes that ended go.
        t.by_port.retain(|_, q| current_path(q, me));
        t.by_port.insert(k, p);
        Ok(())
    });
}

/// The path of the socket of protocol key `key` at host port `port` to
/// namespace `to_ns`, if its process still runs.
pub fn path_to(key: u8, port: u16, to_ns: &[u8]) -> Option<Path> {
    let r = paths()?.get();
    let p = r.by_port.get(&(key, port, to_ns.to_vec()))?;
    current_path(p, me()).then(|| p.clone())
}

/// A path of this process's socket of protocol key `key` at host port
/// `port`, to whichever namespace.
pub fn own_path(key: u8, port: u16) -> Option<Path> {
    let r = paths()?.get();
    let me = me();
    r.by_port
        .range((key, port, Vec::new())..)
        .take_while(|((k, p, _), _)| *k == key && *p == port)
        .map(|(_, p)| p)
        .find(|p| p.owner == me)
        .cloned()
}

/// Whether any path is recorded (no socket of most processes has one).
pub fn any_paths() -> bool {
    paths().is_some_and(|r| !r.get().by_port.is_empty())
}

/// This process's socket of protocol key `key` at host port `port` is
/// closed: its paths go.
pub fn forget_paths(key: u8, port: u16) {
    let Some(r) = paths() else { return };
    let me = me();
    let mine = |&(k, p, _): &(u8, u16, Vec<u8>), q: &Path| k == key && p == port && q.owner == me;
    if !r.get().by_port.iter().any(|(k, q)| mine(k, q)) {
        return;
    }
    let _ = r.update(|t| {
        t.by_port.retain(|k, q| !mine(k, q));
        Ok(())
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ns::Net;

    /// The namespaces a test has, which no process record lists.
    pub(super) static LIVE: std::sync::Mutex<BTreeSet<Vec<u8>>> =
        std::sync::Mutex::new(BTreeSet::new());

    /// A fresh namespace record and its directory, a live namespace.
    fn ns() -> (Record<Net>, Vec<u8>) {
        let mut n = Net::default();
        n.set_lo_up(true);
        let r = Record::fresh("net", n).unwrap();
        let dir = r.dir().to_vec();
        LIVE.lock().unwrap().insert(dir.clone());
        (r, dir)
    }

    fn v4(a: [u8; 4], prefix: u8) -> IfAddr {
        IfAddr { addr: a.to_vec(), prefix, broadcast: None }
    }

    /// Namespace `ns` reached from `src`.
    fn reached(ns: &[u8], src: [u8; 4], dst: [u8; 4]) -> Reach {
        Reach {
            ns: ns.to_vec(),
            beyond: false,
            src: src.to_vec(),
            seen: src.to_vec(),
            dst: dst.to_vec(),
            dport: 80,
            sport: None,
        }
    }

    /// Two namespaces joined by a veth pair reach each other's addresses
    /// once both ends are up, from the address on their own end; neither
    /// reaches an address nothing has, nor one off its networks.
    #[test]
    fn a_veth_pair_joins_two_namespaces() {
        if !crate::alone::in_own_process(module_path!(), "a_veth_pair_joins_two_namespaces") {
            return;
        }
        let ((_ra, a), (_rb, b)) = (ns(), ns());
        add_veth(&a, Some(b"va"), &b, Some(b"vb"), MTU, MTU).unwrap();
        let (ia, ib) = (of(&a)[0].index, of(&b)[0].index);
        add_addr(&a, ia, v4([10, 0, 0, 1], 24), false).unwrap();
        add_addr(&b, ib, v4([10, 0, 0, 2], 24), false).unwrap();
        assert_eq!(add_addr(&b, ib, v4([10, 0, 0, 2], 24), false), Err(errno::EEXIST));
        // Down: no route.
        assert_eq!(reach(&a, 6, &[10, 0, 0, 2], 80, None, 0), Err(errno::ENETUNREACH));
        change(&a, ia, &[Change::Up(true)]).unwrap();
        // Up, its other end down: no carrier.
        assert_eq!(reach(&a, 6, &[10, 0, 0, 2], 80, None, 0), Err(errno::EHOSTUNREACH));
        change(&b, ib, &[Change::Up(true)]).unwrap();
        assert_eq!(
            reach(&a, 6, &[10, 0, 0, 2], 80, None, 0),
            Ok(reached(&b, [10, 0, 0, 1], [10, 0, 0, 2]))
        );
        assert_eq!(
            reach(&b, 6, &[10, 0, 0, 2], 80, None, 0),
            Ok(reached(&b, [10, 0, 0, 2], [10, 0, 0, 2]))
        );
        assert_eq!(reach(&a, 6, &[10, 0, 0, 3], 80, None, 0), Err(errno::EHOSTUNREACH));
        assert_eq!(reach(&a, 6, &[10, 0, 1, 2], 80, None, 0), Err(errno::ENETUNREACH));
        let shown = &interfaces(&a)[0];
        assert_eq!(shown.flags & (IFF_UP | IFF_RUNNING), IFF_UP | IFF_RUNNING);
        assert_eq!((shown.kind.as_slice(), shown.link), (&b"veth"[..], ib));
        // Deleting one end deletes the other.
        delete(&b, ib).unwrap();
        assert!(of(&a).is_empty() && of(&b).is_empty());
    }

    /// Namespaces whose veth ends are ports of one bridge, in a third,
    /// reach each other through it while it and its ports are up.
    #[test]
    fn a_bridge_joins_its_ports() {
        if !crate::alone::in_own_process(module_path!(), "a_bridge_joins_its_ports") {
            return;
        }
        let ((_rh, hub), (_ra, a), (_rb, b)) = (ns(), ns(), ns());
        add_bridge(&hub, Some(b"br0"), MTU).unwrap();
        add_veth(&hub, Some(b"pa"), &a, Some(b"eth0"), MTU, MTU).unwrap();
        add_veth(&hub, Some(b"pb"), &b, Some(b"eth0"), MTU, MTU).unwrap();
        let idx = |ns: &[u8], name: &[u8]| of(ns).iter().find(|l| l.name == name).unwrap().index;
        let br = idx(&hub, b"br0");
        for p in [b"pa", b"pb"] {
            change(&hub, idx(&hub, p), &[Change::Master(br), Change::Up(true)]).unwrap();
        }
        for (n, last) in [(&a, 1), (&b, 2)] {
            let i = idx(n, b"eth0");
            add_addr(n, i, v4([10, 1, 0, last], 24), false).unwrap();
            change(n, i, &[Change::Up(true)]).unwrap();
        }
        // The bridge down: the segment ends at its ports.
        assert_eq!(reach(&a, 6, &[10, 1, 0, 2], 80, None, 0), Err(errno::EHOSTUNREACH));
        change(&hub, br, &[Change::Up(true)]).unwrap();
        assert_eq!(
            reach(&a, 6, &[10, 1, 0, 2], 80, None, 0),
            Ok(reached(&b, [10, 1, 0, 1], [10, 1, 0, 2]))
        );
        assert_eq!(interfaces(&hub)[2].master, br);
        // A port taken out of the bridge parts the segment.
        change(&hub, idx(&hub, b"pb"), &[Change::Master(0)]).unwrap();
        assert_eq!(reach(&a, 6, &[10, 1, 0, 2], 80, None, 0), Err(errno::EHOSTUNREACH));
    }

    /// A link moved to another namespace goes down and loses its
    /// addresses; a name taken there refuses the move.
    #[test]
    fn a_moved_link_starts_afresh() {
        if !crate::alone::in_own_process(module_path!(), "a_moved_link_starts_afresh") {
            return;
        }
        let ((_ra, a), (_rb, b)) = (ns(), ns());
        add_veth(&a, Some(b"x"), &a, Some(b"y"), MTU, MTU).unwrap();
        add_bridge(&b, Some(b"y"), MTU).unwrap();
        let y = of(&a).iter().find(|l| l.name == b"y").unwrap().index;
        add_addr(&a, y, v4([10, 2, 0, 1], 24), false).unwrap();
        change(&a, y, &[Change::Up(true)]).unwrap();
        assert_eq!(change(&a, y, &[Change::Move(b.clone())]), Err(errno::EEXIST));
        change(&a, y, &[Change::Name(b"z".to_vec()), Change::Move(b.clone())]).unwrap();
        let z = of(&b).into_iter().find(|l| l.name == b"z").unwrap();
        assert!(!z.up && z.addrs.is_empty());
        assert_eq!(of(&a).len(), 1);
    }

    /// A namespace behind a gateway's is reached by a default route only
    /// while the gateway forwards; the gateway's rules translate on the
    /// way: a DNAT of its own address to the namespace beyond, and a
    /// masquerade out to it.
    #[test]
    fn a_gateway_forwards_and_translates() {
        use crate::nfeval::tests::{base, daddr_is, dnat, expr};
        use crate::nfeval::{POSTROUTING, PREROUTING};
        if !crate::alone::in_own_process(module_path!(), "a_gateway_forwards_and_translates") {
            return;
        }
        let ((_ra, a), (rg, g), (_rs, s)) = (ns(), ns(), ns());
        add_veth(&a, Some(b"eth0"), &g, Some(b"va"), MTU, MTU).unwrap();
        add_veth(&g, Some(b"vs"), &s, Some(b"eth0"), MTU, MTU).unwrap();
        let idx = |ns: &[u8], name: &[u8]| of(ns).iter().find(|l| l.name == name).unwrap().index;
        for (n, name, addr) in [
            (&a, &b"eth0"[..], [10, 3, 0, 2]),
            (&g, b"va", [10, 3, 0, 1]),
            (&g, b"vs", [10, 4, 0, 1]),
            (&s, b"eth0", [10, 4, 0, 2]),
        ] {
            let i = idx(n, name);
            add_addr(n, i, v4(addr, 24), false).unwrap();
            change(n, i, &[Change::Up(true)]).unwrap();
        }
        let default = crate::host::HostRoute {
            family: 2,
            dst: vec![0; 4],
            prefix: 0,
            gateway: Some(vec![10, 3, 0, 1]),
            index: 0,
        };
        add_route(&a, &interfaces_of(&a), default, 0, false).unwrap();
        // The gateway does not forward: it drops the connection.
        assert_eq!(reach(&a, 6, &[10, 4, 0, 2], 80, None, 0), Err(errno::ETIMEDOUT));
        crate::sysctl::conf_write(&rg, false, None, b"forwarding", "1");
        assert_eq!(
            reach(&a, 6, &[10, 4, 0, 2], 80, None, 0),
            Ok(reached(&s, [10, 3, 0, 2], [10, 4, 0, 2]))
        );
        // Its own port 80 sent on to the namespace beyond's 8080, from its
        // own address there.
        let nat = crate::nftables::Table {
            family: crate::nftables::IPV4,
            name: b"nat".to_vec(),
            chains: vec![
                base(
                    "pre",
                    "nat",
                    PREROUTING,
                    -100,
                    1,
                    vec![[daddr_is([10, 3, 0, 1]), dnat([10, 4, 0, 2], 8080)].concat()],
                ),
                base("post", "nat", POSTROUTING, 100, 1, vec![expr("masq", &[])]),
            ],
            ..crate::nftables::Table::default()
        };
        crate::nftables::ruleset(&g)
            .unwrap()
            .update(|r| {
                r.tables = vec![nat];
                Ok(())
            })
            .unwrap();
        assert_eq!(
            reach(&a, 6, &[10, 3, 0, 1], 80, None, 0),
            Ok(Reach {
                seen: vec![10, 4, 0, 1],
                dport: 8080,
                ..reached(&s, [10, 3, 0, 2], [10, 4, 0, 2])
            })
        );
    }

    /// Interface settings as Linux keeps them: a new interface takes
    /// `default`'s, `all`'s `forwarding` sets every interface's and
    /// `default`'s, and IPv4 forwards by the interface a packet comes in
    /// on.
    #[test]
    fn interfaces_take_their_settings_as_linux_gives_them() {
        use crate::sysctl::{conf_read, conf_write, forwarding};
        if !crate::alone::in_own_process(
            module_path!(),
            "interfaces_take_their_settings_as_linux_gives_them",
        ) {
            return;
        }
        let (r, n) = ns();
        let old = add_bridge(&n, Some(b"old"), MTU).unwrap();
        conf_write(&r, false, Some(old), b"rp_filter", "2");
        conf_write(&r, false, Some(crate::sysctl::DEFAULT_INDEX), b"arp_ignore", "1");
        let new = add_bridge(&n, Some(b"new"), MTU).unwrap();
        // The new one has `default`'s, not the old one's.
        assert_eq!(conf_read(&r, false, Some(new), b"arp_ignore"), "1");
        assert_eq!(conf_read(&r, false, Some(new), b"rp_filter"), "0");
        assert_eq!(conf_read(&r, false, Some(old), b"arp_ignore"), "0");
        assert!(!forwarding(Some(&r), false, old));
        conf_write(&r, false, None, b"forwarding", "1");
        for i in [Some(old), Some(new), None] {
            assert_eq!(conf_read(&r, false, i, b"forwarding"), "1");
        }
        // One interface's own, set apart from the rest.
        conf_write(&r, false, Some(old), b"forwarding", "0");
        assert!(!forwarding(Some(&r), false, old) && forwarding(Some(&r), false, new));
        // IPv6 forwards by `all`'s, any value but 0.
        conf_write(&r, true, None, b"forwarding", "2");
        assert!(forwarding(Some(&r), true, old));
    }

    /// A namespace's links go with it, and a veth end in another with them.
    #[test]
    fn links_go_with_their_namespace() {
        if !crate::alone::in_own_process(module_path!(), "links_go_with_their_namespace") {
            return;
        }
        let ((_ra, a), (_rb, b)) = (ns(), ns());
        add_veth(&a, None, &b, None, MTU, MTU).unwrap();
        assert_eq!(of(&b).len(), 1);
        assert_eq!(interfaces(&b)[0].name, b"veth0");
        LIVE.lock().unwrap().remove(&a);
        assert!(of(&b).is_empty());
    }
}
