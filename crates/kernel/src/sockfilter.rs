//! Socket filters (`SO_ATTACH_FILTER`, `SO_ATTACH_BPF`) as Linux keeps
//! them: a socket's own, shared by every descriptor of it in every process,
//! run on each packet that arrives at it.
//!
//! **The registry.** The host keeps nothing of a filter, so fwe keeps each
//! in a record every fwe process shares, by the socket's host handle
//! ([`crate::procpid::socket_id`], the same in every process): the program
//! (a classic one's instructions, or an eBPF one's with the identities of
//! the maps it loads, which any process opens by name:
//! [`crate::memobj::open`]), whether it is locked (`SO_LOCK_FILTER`), the
//! host address the socket is bound to (how a sender that is not connected
//! to it finds it), and the processes that hold it (a host pid and start
//! time). A process holds a socket while it has a descriptor of it: it
//! attached the filter, made it by `accept` from a filtered listener,
//! inherited it through `fork` or `execve`, or was passed it. It lets go
//! with its last descriptor of the socket, or by ending. Then, and when no
//! process it names is alive, the fwe processes are asked whether they
//! have the socket (one that had it before its filter was attached, a
//! `fork` sibling of the attacher, is not named): those that do hold it
//! from then on, and with none the socket is gone, and its entry with it
//! (or with the collector, [`collect`]). The host hands a closed socket's
//! handle to the next socket made at once, so a socket fwe makes drops any
//! entry under its handle ([`made`]): that is a socket gone's, one whose
//! last holder was killed, say. Each process notes the handle of
//! each socket it holds an entry for in what it keeps of the socket
//! ([`crate::sockstate::State::filter`]), which goes along through
//! `execve` and, with the entry, to a process the socket is passed to.
//!
//! **Where a filter runs.** Where the packet enters fwe, as the packet
//! Linux would hand it ([`Packet`]):
//! - a Unix datagram (and `SOCK_SEQPACKET`) socket's, in the sender, before
//!   the host sends (as Linux runs it, in the sender): a datagram it drops
//!   is not sent, and the sender is told it was; one it trims is sent cut;
//! - a UDP socket's, as the socket receives: a datagram it drops is taken
//!   from the host socket and thrown away, before `recv` or a readiness
//!   check sees it, as it never arrived;
//! - a TCP socket's, on the bytes that arrived and are not yet read, as
//!   one segment: what it drops is held back (Linux's peer sends it again,
//!   and the stream waits), what it trims is read in pieces;
//! - a TCP listener's, on each connection's SYN: in the process that
//!   connects, for one of fwe's (`net::syn_held`), where a SYN it drops is
//!   sent again on Linux's schedule (`TCP_SYNCNT`'s) and the connection
//!   waits, ending in `ETIMEDOUT`; at `accept` for one from the Mac
//!   (`net::syn_at_accept`), which is held back from the listener's queue
//!   while its SYNs are dropped, and closed when Linux would give up. A
//!   connection whose SYN it let in is not filtered again at `accept`
//!   ([`syn_passed`]);
//! - a netlink socket's, on each message fwe makes for it: one it drops is
//!   not sent, one it trims is sent cut.
//!
//! A Unix stream socket's filter never runs, as on Linux.

use crate::snapshot::{Dec, Enc};
use fwe_abi::errno;
use std::collections::BTreeMap;

/// A socket's filter program.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Prog {
    /// None attached (an entry kept for its lock).
    #[default]
    None,
    /// A classic one: `struct sock_filter`s, as the guest gave them.
    Classic(Vec<u8>),
    /// An eBPF one: its instructions and the maps they load (the loading
    /// instruction's index and the map's identity).
    Extended { insns: Vec<u8>, maps: crate::bpf::MapUses },
}

/// What fwe keeps of a socket's filter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub prog: Prog,
    /// `SO_LOCK_FILTER`: the filter can be neither replaced nor taken off.
    pub locked: bool,
    /// The socket's owner (Linux's `sk_uid`: its maker's file-system user
    /// id, an initial-namespace one), for `bpf_get_socket_uid`.
    pub uid: u32,
    /// The host address the socket is bound to ([`addr_key`]), empty while
    /// it is bound to none.
    pub at: Vec<u8>,
    /// The processes that hold it: a host pid and start time.
    pub holders: Vec<(i32, u64)>,
}

impl Entry {
    fn encode(&self, e: &mut Enc) {
        match &self.prog {
            Prog::None => e.u8(0),
            Prog::Classic(insns) => {
                e.u8(1);
                e.bytes(insns);
            }
            Prog::Extended { insns, maps } => {
                e.u8(2);
                e.bytes(insns);
                e.u64(maps.len() as u64);
                for &(at, id) in maps {
                    e.u32(at);
                    e.u32(id);
                }
            }
        }
        e.bool(self.locked);
        e.u32(self.uid);
        e.bytes(&self.at);
        e.u64(self.holders.len() as u64);
        for &(pid, start) in &self.holders {
            e.i32(pid);
            e.u64(start);
        }
    }

    fn decode(d: &mut Dec) -> Entry {
        let prog = match d.u8() {
            1 => Prog::Classic(d.bytes()),
            2 => {
                let insns = d.bytes();
                let n = d.count(8);
                Prog::Extended { insns, maps: (0..n).map(|_| (d.u32(), d.u32())).collect() }
            }
            _ => Prog::None,
        };
        let (locked, uid, at) = (d.bool(), d.u32(), d.bytes());
        let n = d.count(12);
        Entry { prog, locked, uid, at, holders: (0..n).map(|_| (d.i32(), d.u64())).collect() }
    }

    /// Whether a live process holds the socket.
    fn live(&self) -> bool {
        self.holders.iter().any(|&h| crate::procreg::alive_kept(h))
    }
}

/// Every socket's filter, by its host handle; and the host addresses of
/// fwe's connections whose SYN a listener's filter let in, oldest first,
/// which its `accept` does not filter again ([`syn_passed`]).
#[derive(Clone, Default, Debug)]
pub struct Filters {
    socks: BTreeMap<u64, Entry>,
    passed: std::collections::VecDeque<Vec<u8>>,
}

/// The most passed connections kept ([`Filters::passed`]): those past it,
/// never accepted, are forgotten.
const PASSED: usize = 1024;

impl crate::shared::Data for Filters {
    fn encode(&self, e: &mut Enc) {
        e.u64(self.socks.len() as u64);
        for (&h, entry) in &self.socks {
            e.u64(h);
            entry.encode(e);
        }
        e.u64(self.passed.len() as u64);
        for p in &self.passed {
            e.bytes(p);
        }
    }

    fn decode(d: &mut Dec) -> Self {
        let n = d.count(30);
        let socks = (0..n).map(|_| (d.u64(), Entry::decode(d))).collect();
        let n = d.count(8);
        Filters { socks, passed: (0..n).map(|_| d.bytes()).collect() }
    }
}

/// A connection of fwe's from host address `from` had its SYN let in by a
/// listener's filter: the listener's `accept` takes it as it is.
pub fn syn_passed(from: &[u8]) {
    let (Some(r), Some(key)) = (record(), addr_key(from, true)) else { return };
    let _ = r.update(|f| {
        f.passed.push_back(key);
        while f.passed.len() > PASSED {
            f.passed.pop_front();
        }
        Ok(())
    });
}

/// Whether a connection from host address `from` is one of fwe's whose SYN
/// a listener's filter let in ([`syn_passed`]): told once.
pub fn took_passed(from: &[u8]) -> bool {
    let (Some(r), Some(key)) = (record(), addr_key(from, true)) else { return false };
    r.update_maybe(|f| match f.passed.iter().position(|p| *p == key) {
        Some(i) => {
            f.passed.remove(i);
            Ok((true, true))
        }
        None => Ok((false, false)),
    })
    .unwrap_or(false)
}

fn record() -> Option<&'static crate::shared::Record<Filters>> {
    static R: std::sync::OnceLock<Option<crate::shared::Record<Filters>>> =
        std::sync::OnceLock::new();
    R.get_or_init(|| crate::shared::Record::named("sockfilters", 0, Filters::default).ok()).as_ref()
}

/// This process as a holder.
fn me() -> (i32, u64) {
    (crate::host::pid().get(), crate::procreg::own_start().unwrap_or(0))
}

/// Whether any socket has an entry: an answer kept until the record
/// changes, so that a send or receive that need not look further costs two
/// atomic loads.
pub fn any() -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    // The generation the answer is of, +1 (0: none yet), shifted left by
    // one, with the answer in the low bit.
    static KEPT: AtomicU64 = AtomicU64::new(0);
    let Some(r) = record() else { return false };
    let now = (r.generation() + 1) << 1;
    let kept = KEPT.load(Ordering::Relaxed);
    if kept & !1 == now {
        return kept & 1 != 0;
    }
    let any = !r.get().socks.is_empty();
    KEPT.store(now | any as u64, Ordering::Relaxed);
    any
}

/// The host handle of this process's socket `fd`.
fn handle(fd: i32) -> Option<u64> {
    crate::procpid::socket_id(crate::host::pid(), fd)
}

/// The entry of socket `h`, if a live process holds it.
pub fn entry_of(h: u64) -> Option<Entry> {
    let r = record()?;
    let f = r.get();
    let e = f.socks.get(&h)?;
    if e.live() {
        return Some(e.clone());
    }
    drop(f);
    // Those it names are gone: whoever has the socket now.
    renew(h);
    r.get().socks.get(&h).filter(|e| e.live()).cloned()
}

/// The live fwe processes that have a descriptor of socket `h` (but this
/// one, when `but_me`).
fn holders_now(h: u64, but_me: bool) -> Vec<(i32, u64)> {
    let me = crate::host::pid();
    crate::procreg::all()
        .into_iter()
        .filter(|(host, _)| !(but_me && *host == me))
        .filter(|(host, _)| {
            crate::procpid::fds(*host)
                .iter()
                .any(|(_, t)| *t == crate::procpid::FdTarget::Socket(h))
        })
        .map(|(host, rec)| (host.get(), rec.start))
        .collect()
}

/// Socket `h`'s entry held by the processes that have it now, or gone
/// with none.
fn renew(h: u64) {
    let Some(r) = record() else { return };
    let now = holders_now(h, false);
    let _ = r.update_maybe(|f| {
        let Some(e) = f.socks.get_mut(&h) else { return Ok(((), false)) };
        if e.live() {
            return Ok(((), false));
        }
        if now.is_empty() {
            f.socks.remove(&h);
        } else {
            e.holders = now.clone();
        }
        Ok(((), true))
    });
}

/// Change socket `fd`'s entry (made if it has none, held by this process
/// from then on), or refuse (`Err`).
fn change(fd: i32, f: impl FnOnce(&mut Entry) -> Result<(), i32>) -> Result<(), i32> {
    let h = handle(fd).ok_or(errno::ENOTSOCK)?;
    let r = record().ok_or(errno::ENOMEM)?;
    let me = me();
    let at = addr_key_of(fd);
    let uid = crate::creds::access().fsuid;
    r.update(|filters| {
        let e = filters.socks.entry(h).or_default();
        if !e.live() {
            // What a socket gone left, under a handle the host gave again.
            *e = Entry { uid, ..Entry::default() };
        }
        let before = e.clone();
        if let Err(err) = f(e) {
            *e = before;
            if !e.live() {
                filters.socks.remove(&h);
            }
            return Err(err);
        }
        if !e.holders.contains(&me) {
            e.holders.push(me);
        }
        e.at = at.clone();
        if e.prog == Prog::None && !e.locked {
            filters.socks.remove(&h);
        }
        Ok(())
    })?;
    let kept = entry_of(h).is_some();
    crate::sockstate::update(fd, |s| s.filter = kept.then_some(h));
    Ok(())
}

/// `SO_ATTACH_FILTER` with classic program `bytes` (`struct sock_filter`s):
/// `EPERM` once locked, `EINVAL` for a program Linux refuses.
pub fn attach_classic(fd: i32, bytes: &[u8]) -> Result<(), i32> {
    crate::cbpf::load(&classic_insns(bytes))?;
    change(fd, |e| {
        if e.locked {
            return Err(errno::EPERM);
        }
        e.prog = Prog::Classic(bytes.to_vec());
        Ok(())
    })
}

/// `SO_ATTACH_BPF` with the program `prog` is a descriptor of.
pub fn attach_bpf(fd: i32, prog: i32) -> Result<(), i32> {
    let (insns, maps) = crate::bpf::socket_filter(prog)?;
    change(fd, |e| {
        if e.locked {
            return Err(errno::EPERM);
        }
        e.prog = Prog::Extended { insns, maps };
        Ok(())
    })
}

/// `SO_DETACH_FILTER` (`SO_DETACH_BPF`): `EPERM` once locked, `ENOENT`
/// without one.
pub fn detach(fd: i32) -> Result<(), i32> {
    let had = own(fd).is_some_and(|e| e.prog != Prog::None || e.locked);
    if !had {
        handle(fd).ok_or(errno::ENOTSOCK)?;
        return Err(errno::ENOENT);
    }
    change(fd, |e| {
        if e.locked {
            return Err(errno::EPERM);
        }
        if e.prog == Prog::None {
            return Err(errno::ENOENT);
        }
        e.prog = Prog::None;
        Ok(())
    })
}

/// `SO_LOCK_FILTER` set to `on`: a lock is for good (`EPERM` to take it
/// off), with or without a filter.
pub fn lock(fd: i32, on: bool) -> Result<(), i32> {
    if !on && !locked(fd) {
        return handle(fd).map(|_| ()).ok_or(errno::ENOTSOCK);
    }
    change(fd, |e| {
        if e.locked && !on {
            return Err(errno::EPERM);
        }
        e.locked |= on;
        Ok(())
    })
}

/// `getsockopt(SO_LOCK_FILTER)`.
pub fn locked(fd: i32) -> bool {
    own(fd).is_some_and(|e| e.locked)
}

/// `getsockopt(SO_GET_FILTER)` with room for `room` instructions: how many
/// the attached classic filter has, and its instructions when `room` is
/// not 0 (`EINVAL` if they do not fit, `EACCES` for an eBPF one).
pub fn get(fd: i32, room: usize) -> Result<(usize, Option<Vec<u8>>), i32> {
    match own(fd).map(|e| e.prog) {
        None | Some(Prog::None) => Ok((0, None)),
        Some(Prog::Extended { .. }) => Err(errno::EACCES),
        Some(Prog::Classic(b)) => {
            let n = b.len() / 8;
            match room {
                0 => Ok((n, None)),
                r if r < n => Err(errno::EINVAL),
                _ => Ok((n, Some(b))),
            }
        }
    }
}

/// Socket `fd`'s own entry, if it has one, and its handle. That it has
/// none is kept with the socket until the record changes, so a receive on
/// a socket without one asks the host nothing.
pub fn own_entry(fd: i32) -> Option<(u64, Entry)> {
    if !any() {
        return None;
    }
    let generation = record()?.generation();
    if crate::sockstate::with(fd, |s| s.filter_seen) == Some(Some((generation, false))) {
        return None;
    }
    let h = handle(fd)?;
    let e = entry_of(h);
    crate::sockstate::update(fd, |s| s.filter_seen = Some((generation, e.is_some())));
    Some((h, e?))
}

/// Socket `fd`'s own entry, if it has one.
pub fn own(fd: i32) -> Option<Entry> {
    own_entry(fd).map(|(_, e)| e)
}

/// The socket Unix socket `fd` is connected to, and its entry.
fn of_peer(fd: i32) -> Option<(u64, Entry)> {
    let h = crate::procpid::socket_peer(crate::host::pid(), fd)?;
    Some((h, entry_of(h)?))
}

/// The socket bound to host address `hb` ([`addr_key`]) of `stream`'s
/// kind, and its entry: a Unix datagram socket's path, or a TCP
/// listener's address (one bound to the wildcard takes any address of its
/// port).
pub fn at(hb: &[u8], stream: bool) -> Option<(u64, Entry)> {
    if !any() {
        return None;
    }
    let key = addr_key(hb, stream)?;
    let r = record()?;
    let f = r.get();
    f.socks
        .iter()
        .find(|(_, e)| !e.at.is_empty() && addr_matches(&e.at, &key) && e.live())
        .map(|(&h, e)| (h, e.clone()))
}

/// What of datagram `data`, sent on Unix socket `fd` to host address `to`
/// (its peer when `None`), the receiving socket's filter lets in: `None`
/// with no filter there (or for a stream socket's bytes, which no filter
/// sees), `Some(0)` to drop it (the sender is told it went), or the
/// length of its first part to send.
pub fn sending(fd: i32, to: Option<&[u8]>, data: &[u8]) -> Option<u64> {
    if !any() {
        return None;
    }
    let (family, ty) = family_and_type(fd)?;
    // (fwe's `SOCK_SEQPACKET` socket is a host stream one.)
    let ty = if crate::seqpacket::is(fd) { 5 } else { ty };
    if family != libc::AF_UNIX || ty == libc::SOCK_STREAM {
        return None;
    }
    let (h, entry) = match to {
        Some(hb) => at(hb, false)?,
        None => of_peer(fd)?,
    };
    let mut p = Packet::plain(data);
    p.cookie = h;
    p.uid = entry.uid;
    set_sock(&mut p.sock, libc::AF_UNIX as u32, ty as u32, 0);
    Some(p.pass(&entry, 1))
}

/// Socket `fd`'s host family and type.
fn family_and_type(fd: i32) -> Option<(i32, i32)> {
    let mut ty = 0i32;
    let mut l = 4 as libc::socklen_t;
    // SAFETY: [ffi] valid out-parameters of their length.
    let ok = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE, (&raw mut ty).cast(), &mut l) == 0
    };
    let mut hb = [0u8; 128];
    let mut len = hb.len() as libc::socklen_t;
    // SAFETY: [ffi] a buffer of its length.
    if !ok || unsafe { libc::getsockname(fd, hb.as_mut_ptr().cast(), &mut len) } != 0 {
        return None;
    }
    Some((i32::from(hb[1]), ty))
}

/// Fill `struct bpf_sock` `sock` with a socket's family, type and
/// protocol (`rx_queue_mapping` none: -1).
fn set_sock(sock: &mut [u8; SOCK], family: u32, ty: u32, protocol: u32) {
    sock[4..8].copy_from_slice(&family.to_le_bytes());
    sock[8..12].copy_from_slice(&ty.to_le_bytes());
    sock[12..16].copy_from_slice(&protocol.to_le_bytes());
    sock[76..80].copy_from_slice(&u32::MAX.to_le_bytes());
}

/// Socket `fd` was bound or listens: senders find it at its address.
pub fn bound(fd: i32) {
    if !any() || crate::sockstate::with(fd, |s| s.filter).flatten().is_none() {
        return;
    }
    let (Some(h), Some(r)) = (handle(fd), record()) else { return };
    let at = addr_key_of(fd);
    let _ = r.update_maybe(|f| {
        let Some(e) = f.socks.get_mut(&h) else { return Ok(((), false)) };
        let changed = e.at != at;
        e.at = at;
        Ok(((), changed))
    });
}

/// Socket `fd` was just made (`socket`, `socketpair`, `accept`, a netlink
/// socket's stand-in): the host gave it its handle anew, so an entry under
/// that handle is of a socket gone (the host hands a closed socket's
/// handle to the next one made at once, and one whose holder was killed
/// is never let go of), and goes.
pub fn made(fd: i32) {
    if !any() {
        return;
    }
    let (Some(h), Some(r)) = (handle(fd), record()) else { return };
    if !r.get().socks.contains_key(&h) {
        return;
    }
    let _ = r.update_maybe(|f| Ok(((), f.socks.remove(&h).is_some())));
}

/// Socket `fd` was made anew in its own place (a TCP socket's `connect`
/// to `AF_UNSPEC`, `net::disconnect`): it has the filter and lock it had
/// (`old`: its handle then, and entry), as Linux's socket keeps them, and
/// this process lets go of the socket it was.
pub fn replaced(fd: i32, old: Option<(u64, Entry)>) {
    made(fd);
    let Some((h, e)) = old else { return };
    let _ = change(fd, |n| {
        n.prog = e.prog;
        n.locked = e.locked;
        n.uid = e.uid;
        Ok(())
    });
    released(h);
}

/// Socket `new` was accepted from listener `listener`: it has the
/// listener's filter and lock (Linux's `sk_clone_lock`).
pub fn accepted(listener: i32, new: i32) {
    let Some(e) = own(listener) else { return };
    let _ = change(new, |n| {
        n.prog = e.prog.clone();
        n.locked = e.locked;
        Ok(())
    });
}

/// This process holds socket `h` too (a `fork` child, a new image, or a
/// process it was passed to with `entry`, which it has again if every
/// process before let go of it).
fn hold(h: u64, entry: Option<&Entry>) {
    let Some(r) = record() else { return };
    let me = me();
    let _ = r.update_maybe(|f| {
        let e = match (f.socks.get_mut(&h), entry) {
            (Some(e), _) if e.live() => e,
            (_, Some(given)) => {
                f.socks.insert(h, Entry { holders: Vec::new(), ..given.clone() });
                f.socks.get_mut(&h).expect("just put")
            }
            _ => return Ok(((), false)),
        };
        let changed = !e.holders.contains(&me);
        if changed {
            e.holders.push(me);
        }
        Ok(((), changed))
    });
}

/// This process lets go of socket `h` (its last descriptor of it here was
/// closed): with its last holder, the socket has none of the processes
/// that have it now ([`holders_now`]), and no filter if none has.
pub fn released(h: u64) {
    let Some(r) = record() else { return };
    let me = me();
    let last = r.update_maybe(|f| {
        let Some(e) = f.socks.get_mut(&h) else { return Ok((false, false)) };
        let before = e.holders.len();
        e.holders.retain(|&x| x != me && crate::procreg::alive_kept(x));
        Ok((e.holders.is_empty(), e.holders.len() != before))
    });
    if last.unwrap_or(false) {
        let now = holders_now(h, true);
        let _ = r.update_maybe(|f| {
            let Some(e) = f.socks.get_mut(&h) else { return Ok(((), false)) };
            if !e.holders.is_empty() {
                return Ok(((), false));
            }
            if now.is_empty() {
                f.socks.remove(&h);
            } else {
                e.holders = now.clone();
            }
            Ok(((), true))
        });
    }
}

/// A `fork` child holds every socket its parent held an entry for.
pub fn forked() {
    if any() {
        hold_filtered();
    }
}

/// [`forked`], with filters attached.
#[inline(never)]
fn hold_filtered() {
    for h in crate::sockstate::filtered() {
        hold(h, None);
    }
}

/// Socket `h` is held across `execve` by the new image.
pub fn kept(h: u64) {
    hold(h, None);
}

/// What a socket with entry handle `h` takes to the process it is passed
/// to: its entry, which that process has again if every holder before let
/// go of it while it was on its way.
pub fn export(h: u64, e: &mut Enc) {
    let entry = entry_of(h);
    e.bool(entry.is_some());
    if let Some(entry) = entry {
        entry.encode(e);
    }
}

/// What [`export`] wrote, for socket `h` received.
pub fn import(h: u64, d: &mut Dec) {
    let entry = d.bool().then(|| Entry::decode(d));
    if let Some(entry) = entry {
        hold(h, Some(&entry));
    }
}

/// The handles of the maps live entries' programs run with, and drop the
/// entries no live process holds (for [`crate::shared::collect`]).
pub fn collect() -> std::collections::BTreeSet<u64> {
    let Some(r) = record() else { return Default::default() };
    let _ = r.update_maybe(|f| {
        let before = f.socks.len();
        f.socks.retain(|_, e| e.live());
        Ok(((), f.socks.len() != before))
    });
    let f = r.get();
    f.socks
        .values()
        .flat_map(|e| match &e.prog {
            Prog::Extended { maps, .. } => maps.iter().map(|m| u64::from(m.1)).collect(),
            _ => Vec::new(),
        })
        .collect()
}

// --- addresses ------------------------------------------------------------------

/// Host socket address `hb` as a registry key: `u` and a Unix path, or `s`
/// (a stream socket's) or `d` and the port (big-endian) and the IPv4 or
/// IPv6 address. `None` for anything else.
pub fn addr_key(hb: &[u8], stream: bool) -> Option<Vec<u8>> {
    let family = i32::from(*hb.get(1)?);
    let kind = if stream { b's' } else { b'd' };
    match family {
        libc::AF_UNIX => {
            let path = hb.get(2..)?;
            let end = path.iter().position(|&b| b == 0).unwrap_or(path.len());
            (end > 0).then(|| [b"u", &path[..end]].concat())
        }
        libc::AF_INET => Some([&[kind][..], hb.get(2..4)?, hb.get(4..8)?].concat()),
        libc::AF_INET6 => {
            let addr = hb.get(8..24)?;
            // An IPv4-mapped address is the IPv4 one.
            if addr[..10].iter().all(|&b| b == 0) && addr[10..12] == [0xff, 0xff] {
                return Some([&[kind][..], hb.get(2..4)?, &addr[12..]].concat());
            }
            Some([&[kind][..], hb.get(2..4)?, addr].concat())
        }
        _ => None,
    }
}

/// Socket `fd`'s own host address as a key ([`addr_key`]), empty if it has
/// none (a socket not bound, or bound to no port).
fn addr_key_of(fd: i32) -> Vec<u8> {
    let mut hb = [0u8; 128];
    let mut len = hb.len() as libc::socklen_t;
    // SAFETY: [ffi] a buffer of its length.
    if unsafe { libc::getsockname(fd, hb.as_mut_ptr().cast(), &mut len) } != 0 {
        return Vec::new();
    }
    let mut ty = 0i32;
    let mut tl = 4 as libc::socklen_t;
    // SAFETY: [ffi] a valid out-parameter of its length.
    unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE, (&raw mut ty).cast(), &mut tl) };
    let key = addr_key(&hb[..len as usize], ty == libc::SOCK_STREAM).unwrap_or_default();
    // A port of 0 is none.
    if key.first() != Some(&b'u') && key.get(1..3) == Some(&[0, 0]) {
        return Vec::new();
    }
    key
}

/// Whether an entry bound at `bound` takes what is sent to `to`.
fn addr_matches(bound: &[u8], to: &[u8]) -> bool {
    if bound == to {
        return true;
    }
    // The same kind and port, bound to the wildcard.
    bound.len() >= 3
        && to.len() >= 3
        && bound[0] != b'u'
        && bound[..3] == to[..3]
        && bound[3..].iter().all(|&b| b == 0)
}

// --- the packet -----------------------------------------------------------------

/// What a filter sees of a packet, as Linux's `sk_buff` has it when the
/// socket's filter runs: the link header (an Ethernet one on the loopback
/// and veth, with Linux's zeroed addresses on the loopback), the network
/// header (IPv4 or IPv6), and the data from the transport header on, which
/// offset 0 loads. A Unix or netlink packet has neither header: its
/// network header is where its data starts, as on Linux.
#[derive(Clone, Debug)]
pub struct Packet {
    /// The link header (if any), the network header (if any), the data.
    pub frame: Vec<u8>,
    /// Where the link header starts, if it has one.
    pub mac: Option<usize>,
    /// Where the network header starts.
    pub net: usize,
    /// Where the data starts.
    pub data: usize,
    /// `skb->protocol`, an `ETH_P_*` (0 for a Unix or netlink packet).
    pub protocol: u16,
    /// The device it came through: its index and `ARPHRD_*` type.
    pub dev: Option<(u32, u16)>,
    /// The sender's `SO_MARK`.
    pub mark: u32,
    /// The receiving socket: its handle (`bpf_get_socket_cookie`), its
    /// owner (`bpf_get_socket_uid`), and its `struct bpf_sock`.
    pub cookie: u64,
    pub uid: u32,
    pub sock: [u8; SOCK],
}

/// `sizeof(struct bpf_sock)`.
pub const SOCK: usize = 80;

impl Default for Packet {
    fn default() -> Packet {
        Packet {
            frame: Vec::new(),
            mac: None,
            net: 0,
            data: 0,
            protocol: 0,
            dev: None,
            mark: 0,
            cookie: 0,
            uid: 0,
            sock: [0; SOCK],
        }
    }
}

/// `ETH_P_IP`, `ETH_P_IPV6`.
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
/// `ARPHRD_ETHER`, `ARPHRD_LOOPBACK`.
pub const ARPHRD_ETHER: u16 = 1;
pub const ARPHRD_LOOPBACK: u16 = 772;

impl Packet {
    /// The data's length (`skb->len`).
    pub fn len(&self) -> usize {
        self.frame.len() - self.data
    }

    /// Whether it carries no data (a datagram of none).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// A Unix or netlink packet of `data`.
    pub fn plain(data: &[u8]) -> Packet {
        Packet { frame: data.to_vec(), ..Packet::default() }
    }

    /// An IP packet from `src` to `dst` (4 or 16 bytes each) of protocol
    /// `proto`, whose transport header and payload are `transport`,
    /// arriving through device `dev`.
    pub fn ip(src: &[u8], dst: &[u8], proto: u8, transport: &[u8], dev: (u32, u16)) -> Packet {
        let v6 = src.len() == 16;
        let mut frame = Vec::with_capacity(14 + 40 + transport.len());
        // Ethernet: the addresses zeroed (the loopback's; a veth's are its
        // ends', which fwe gives none), then the type.
        frame.extend_from_slice(&[0; 12]);
        frame.extend_from_slice(&(if v6 { ETH_P_IPV6 } else { ETH_P_IP }).to_be_bytes());
        if v6 {
            frame.extend_from_slice(&[0x60, 0, 0, 0]);
            frame.extend_from_slice(&(transport.len() as u16).to_be_bytes());
            frame.extend_from_slice(&[proto, 64]);
            frame.extend_from_slice(src);
            frame.extend_from_slice(dst);
        } else {
            let mut h = [0u8; 20];
            h[0] = 0x45;
            h[2..4].copy_from_slice(&(20 + transport.len() as u16).to_be_bytes());
            // Don't fragment, as Linux sends what fits its path.
            h[6] = 0x40;
            h[8] = 64;
            h[9] = proto;
            h[12..16].copy_from_slice(src);
            h[16..20].copy_from_slice(dst);
            let sum = checksum(&h, 0);
            h[10..12].copy_from_slice(&sum.to_be_bytes());
            frame.extend_from_slice(&h);
        }
        let data = frame.len();
        frame.extend_from_slice(transport);
        Packet {
            frame,
            mac: Some(0),
            net: 14,
            data,
            protocol: if v6 { ETH_P_IPV6 } else { ETH_P_IP },
            dev: Some(dev),
            ..Packet::default()
        }
    }

    /// A UDP datagram of `payload` from `src`:`sport` to `dst`:`dport`, its
    /// checksum computed as the sender's.
    pub fn udp(
        src: &[u8],
        sport: u16,
        dst: &[u8],
        dport: u16,
        payload: &[u8],
        dev: (u32, u16),
    ) -> Packet {
        let len = (8 + payload.len()) as u16;
        let mut t = Vec::with_capacity(len as usize);
        t.extend_from_slice(&sport.to_be_bytes());
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&len.to_be_bytes());
        t.extend_from_slice(&[0, 0]);
        t.extend_from_slice(payload);
        let sum = match checksum(&t, pseudo(src, dst, 17, t.len())) {
            // 0 is "none" in UDP: all ones stands for it.
            0 => 0xffff,
            s => s,
        };
        t[6..8].copy_from_slice(&sum.to_be_bytes());
        Packet::ip(src, dst, 17, &t, dev)
    }

    /// A TCP segment of `payload` from `src`:`sport` to `dst`:`dport` with
    /// `flags`, as Linux's sends one: a SYN with the options it offers
    /// (MSS, SACK, timestamps, window scaling), another with timestamps.
    pub fn tcp(
        src: &[u8],
        sport: u16,
        dst: &[u8],
        dport: u16,
        flags: u8,
        payload: &[u8],
        dev: (u32, u16),
    ) -> Packet {
        const SYN: u8 = 0x02;
        let options: &[u8] = if flags & SYN != 0 {
            // MSS 65495 (the loopback's), SACK permitted, timestamps,
            // a no-op, window scale 7.
            &[2, 4, 0xff, 0xd7, 4, 2, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 3, 3, 7]
        } else {
            &[1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0]
        };
        let hl = 20 + options.len();
        let mut t = Vec::with_capacity(hl + payload.len());
        t.extend_from_slice(&sport.to_be_bytes());
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&[0; 8]);
        t.push(((hl / 4) as u8) << 4);
        t.push(flags);
        t.extend_from_slice(&65535u16.to_be_bytes());
        t.extend_from_slice(&[0; 4]);
        t.extend_from_slice(options);
        t.extend_from_slice(payload);
        let sum = checksum(&t, pseudo(src, dst, 6, t.len()));
        t[16..18].copy_from_slice(&sum.to_be_bytes());
        Packet::ip(src, dst, 6, &t, dev)
    }

    /// Run `entry`'s program as Linux's `sk_filter_trim_cap` with `cap`
    /// (the transport header's length; 1 for a packet without one): how
    /// many of the data's bytes to keep, 0 to drop it, and at least `cap`
    /// of those kept.
    pub fn pass(&self, entry: &Entry, cap: u64) -> u64 {
        match self.filter(entry) {
            0 => 0,
            n => n.max(cap).min(self.len() as u64),
        }
    }

    /// Run `entry`'s program: what it returns, at most the data's length
    /// (0, or a program that cannot run, one of its maps gone: drop it).
    fn filter(&self, entry: &Entry) -> u64 {
        let len = self.len() as u64;
        let keep = match &entry.prog {
            Prog::None => return len,
            Prog::Classic(b) => match crate::cbpf::load(&classic_insns(b)) {
                Ok(f) => u64::from(crate::cbpf::run(&f, self)),
                Err(_) => 0,
            },
            Prog::Extended { insns, maps } => {
                #[cfg(target_os = "macos")]
                let ran = crate::bpf::Filter::new(insns, maps).map_or(0, |f| f.run(self));
                #[cfg(not(target_os = "macos"))]
                let ran = {
                    let _ = (insns, maps);
                    0
                };
                ran
            }
        };
        keep.min(len)
    }
}

/// The Internet checksum of `b`, starting from the partial sum `sum`.
fn checksum(b: &[u8], mut sum: u32) -> u16 {
    for c in b.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The partial sum of the pseudo header of a transport segment of `len`
/// bytes of protocol `proto` from `src` to `dst`.
fn pseudo(src: &[u8], dst: &[u8], proto: u8, len: usize) -> u32 {
    let mut sum = 0u32;
    for c in src.chunks(2).chain(dst.chunks(2)) {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    sum + u32::from(proto) + len as u32
}

/// Classic instructions from their bytes as the guest gave them.
pub fn classic_insns(bytes: &[u8]) -> Vec<crate::seccomp::Insn> {
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|b| crate::seccomp::Insn {
            code: u16::from_le_bytes([b[0], b[1]]),
            jt: b[2],
            jf: b[3],
            k: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::Data;

    #[test]
    fn an_entry_survives_its_encoding() {
        let mut f = Filters::default();
        f.socks.insert(
            7,
            Entry {
                prog: Prog::Extended { insns: vec![1; 16], maps: vec![(0, 9)] },
                locked: true,
                uid: 501,
                at: b"s\x00\x50\x7f\x00\x00\x01".to_vec(),
                holders: vec![(3, 30), (4, 40)],
            },
        );
        f.socks.insert(
            8,
            Entry { prog: Prog::Classic(vec![6, 0, 0, 0, 0, 0, 0, 0]), ..Entry::default() },
        );
        let mut e = Enc::new();
        f.encode(&mut e);
        let b = e.into_bytes();
        let mut d = Dec::new(&b);
        let g = Filters::decode(&mut d);
        assert!(d.whole());
        assert_eq!(g.socks, f.socks);
    }

    /// A listener on the wildcard takes connections to any address of its
    /// port; a Unix path only its own.
    #[test]
    fn addresses_match_as_bound() {
        let v4 = |a: [u8; 4], port: u16| {
            let mut hb = [0u8; 16];
            hb[1] = libc::AF_INET as u8;
            hb[2..4].copy_from_slice(&port.to_be_bytes());
            hb[4..8].copy_from_slice(&a);
            hb
        };
        let any = addr_key(&v4([0; 4], 80), true).unwrap();
        let lo = addr_key(&v4([127, 0, 0, 1], 80), true).unwrap();
        assert!(addr_matches(&any, &lo));
        assert!(!addr_matches(&lo, &any));
        assert!(!addr_matches(&any, &addr_key(&v4([127, 0, 0, 1], 81), true).unwrap()));
        assert!(!addr_matches(&any, &addr_key(&v4([127, 0, 0, 1], 80), false).unwrap()));
        let mut v6 = [0u8; 28];
        v6[1] = libc::AF_INET6 as u8;
        v6[2..4].copy_from_slice(&80u16.to_be_bytes());
        v6[18..20].copy_from_slice(&[0xff, 0xff]);
        v6[20..24].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(addr_key(&v6, true).unwrap(), lo, "a mapped address is the IPv4 one");
        let mut un = [0u8; 16];
        un[1] = libc::AF_UNIX as u8;
        un[2..7].copy_from_slice(b"/tmp/");
        assert_eq!(addr_key(&un, false).unwrap(), b"u/tmp/");
    }

    /// The headers a filter sees: the IPv4 header's checksum and the UDP
    /// one's as a receiver checks them (a sum over each, with the pseudo
    /// header, of all ones).
    #[test]
    fn headers_carry_their_checksums() {
        let p =
            Packet::udp(&[127, 0, 0, 1], 5000, &[127, 0, 0, 1], 53, b"query", (1, ARPHRD_LOOPBACK));
        assert_eq!(p.len(), 13);
        assert_eq!(&p.frame[12..14], &[8, 0]);
        assert_eq!(checksum(&p.frame[14..34], 0), 0);
        let udp = &p.frame[p.data..];
        assert_eq!(checksum(udp, pseudo(&[127, 0, 0, 1], &[127, 0, 0, 1], 17, udp.len())), 0);
        let t = Packet::tcp(&[10, 0, 0, 1], 4000, &[10, 0, 0, 2], 80, 0x02, &[], (2, ARPHRD_ETHER));
        let tcp = &t.frame[t.data..];
        assert_eq!(tcp[12] >> 4, 10, "a SYN's header has its options");
        assert_eq!(checksum(tcp, pseudo(&[10, 0, 0, 1], &[10, 0, 0, 2], 6, tcp.len())), 0);
    }
}
