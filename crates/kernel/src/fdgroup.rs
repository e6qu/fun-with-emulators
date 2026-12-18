//! One descriptor table several processes share: a process made by
//! `clone` with `CLONE_FILES` and without `CLONE_THREAD`, as gVisor's
//! Sentry makes its stub processes, which map host files the Sentry opens
//! after making them.
//!
//! On Linux such processes share one `files_struct`: a descriptor either
//! opens is the other's at the same number, a close by either is both's,
//! and a new descriptor takes the lowest number free in the one table.
//! fwe runs each in a host process of its own, whose host table is its
//! own; the table they share is a record ([`crate::shared`]) of what is
//! open at each number, and each process holds host copies of the
//! descriptors it has used:
//!
//! - **The record** ([`Table`]) holds, for each open number, a serial (what
//!   was opened there, told apart from what was before or after), whether
//!   it is close-on-exec, and the processes that hold a copy, the one that
//!   opened it first. Each process keeps the serial of each number it
//!   holds ([`HELD`]).
//! - **Before a call** ([`crate::Kernel::fds_before`], which the backend
//!   runs through [`crate::klock::KernelLock::before_call`] before every
//!   call, with or without the kernel lock): if the record changed, a copy
//!   whose number another process closed or reused is closed here; then
//!   each argument that names a descriptor ([`fwe_abi::fdargs`]) open in
//!   the table and not held here, and each descriptor in a `poll`,
//!   `ppoll`, `pselect6` set and a `sendmsg`'s `SCM_RIGHTS`, is fetched
//!   from a process that holds it: its [server](serve) sends it as a Unix socket
//!   passes one ([`crate::scm`], with what fwe keeps for it), and it is put
//!   at its number.
//! - **After a call** ([`crate::Kernel::fds_after`]): each descriptor it
//!   made ([`crate::fdtable::made`], a `recvmsg`'s too) is entered in the
//!   table, moved first to the lowest number free in it when another
//!   process holds its number, the result or the array or message that
//!   holds it changed to match. A close, a `dup3` over a number and
//!   `close_range` remove the numbers from the table, and each other
//!   process that holds a copy drops it at once (its server puts a
//!   descriptor that reads and writes nothing in its place, closed at its
//!   next call), as a close ends a pipe's or socket's last reference.
//!   `F_SETFD`'s close-on-exec is the table's.
//! - **Leaving:** `unshare(CLONE_FILES)` fetches every number not held
//!   here, and `execve` every one not close-on-exec, and leaves the table
//!   with copies of them, as Linux gives the process a copy of the table;
//!   a fork child that does not share it gets the same copy (its parent
//!   fetches them first). A process that leaves (it ends, execs or
//!   unshares) hands each descriptor no other process holds to one that
//!   stays, as the others keep every descriptor of the table: sent to
//!   that one's server, and waited for until the server says it holds it
//!   (while that process runs and stays in the table), before the table
//!   lists it as the holder; a call there that finds it listed and not
//!   yet taken in waits for its own server to take it in. Until the
//!   server holds it, only its sender's reference keeps what travels with
//!   a descriptor fwe stands in for ([`crate::scm`]'s bundle) from
//!   macOS's collection of sockets in flight, which the sender's own
//!   sockets going away as it ends sets off.
//!
//! A server never takes the kernel lock, so no process waits for another
//! that waits for it. Each request names its table, and a server takes
//! only those about the table its process is in now ([`table_key`]): one
//! about a table the process has left never reaches a descriptor of
//! another.

use crate::procreg::alive_kept;
use crate::shared::{Data, Record};
use crate::snapshot::{Dec, Enc};
use crate::sysvipc::Tracked;
use crate::{Kernel, Platform};
use fwe_abi::{errno, fcntl, nr};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(not(target_os = "linux"))]
use crate::scm;

/// On Linux, where only the kernel's unit tests run and no backend passes
/// descriptors, nothing is passed.
#[cfg(target_os = "linux")]
mod scm {
    pub struct Prepared {
        pub buf: Vec<u8>,
    }
    impl Prepared {
        pub fn unsent(self) {}
    }
    pub struct Incoming {
        pub fds: Vec<i32>,
    }
    pub enum Peer {
        Fwe,
    }
    pub fn prepare(_: &[i32], _: Option<()>, _: Peer) -> Result<Prepared, i32> {
        Err(fwe_abi::errno::ENOSYS)
    }
    pub fn receive(_: &[u8], _: usize, _: bool) -> Incoming {
        Incoming { fds: Vec::new() }
    }
    pub fn host_rights(_: &[i32]) -> Vec<u8> {
        Vec::new()
    }
    pub fn host_fds(_: &[u8]) -> Vec<i32> {
        Vec::new()
    }
}

/// A process, as the table names it: its host pid and start time.
type Member = (i32, u64);

/// What is open at a number.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    /// What was opened there, told apart from anything before or after.
    serial: u64,
    cloexec: bool,
    /// The processes that hold a copy, the one that opened it first.
    holders: Vec<Member>,
}

/// The table: what is open at each number, and the processes that share
/// it.
#[derive(Clone, Debug, Default)]
pub struct Table {
    next: u64,
    members: Vec<Member>,
    open: Tracked<i32, Entry>,
}

fn put_entry(e: &mut Enc, x: &Entry) {
    e.u64(x.serial);
    e.bool(x.cloexec);
    e.u64(x.holders.len() as u64);
    for &(pid, start) in &x.holders {
        e.i32(pid);
        e.u64(start);
    }
}

fn get_entry(d: &mut Dec) -> Entry {
    let serial = d.u64();
    let cloexec = d.bool();
    let n = d.count(12);
    let holders = (0..n).map(|_| (d.i32(), d.u64())).collect();
    Entry { serial, cloexec, holders }
}

impl Table {
    fn put_rest(&self, e: &mut Enc) {
        e.u64(self.next);
        e.u64(self.members.len() as u64);
        for &(pid, start) in &self.members {
            e.i32(pid);
            e.u64(start);
        }
    }

    fn get_rest(&mut self, d: &mut Dec) {
        self.next = d.u64();
        let n = d.count(12);
        self.members = (0..n).map(|_| (d.i32(), d.u64())).collect();
    }
}

impl Data for Table {
    fn encode(&self, e: &mut Enc) {
        self.put_rest(e);
        e.u64(self.open.len() as u64);
        for (&n, x) in self.open.iter() {
            e.i32(n);
            put_entry(e, x);
        }
    }

    fn decode(d: &mut Dec) -> Self {
        let mut t = Table::default();
        t.get_rest(d);
        let n = d.count(4 + 8 + 1 + 8);
        for _ in 0..n {
            let k = d.i32();
            let x = get_entry(d);
            t.open.set(k, Some(x));
        }
        t
    }

    fn valid(&self) -> bool {
        !self.members.is_empty()
    }

    fn changes(&mut self, e: &mut Enc) -> bool {
        self.put_rest(e);
        self.open.take_changed(|keys, map| {
            e.u64(keys.len() as u64);
            for k in keys {
                e.i32(*k);
                match map.get(k) {
                    Some(x) => {
                        e.bool(true);
                        put_entry(e, x);
                    }
                    None => e.bool(false),
                }
            }
        });
        true
    }

    fn forget_changes(&mut self) {
        self.open.forget_changed();
    }

    fn apply(&mut self, d: &mut Dec) {
        self.get_rest(d);
        let n = d.count(5);
        for _ in 0..n {
            let k = d.i32();
            let x = d.bool().then(|| get_entry(d));
            self.open.set(k, x);
        }
    }
}

/// The record of the table this process shares, if it shares one.
static RECORD: Mutex<Option<Arc<Record<Table>>>> = Mutex::new(None);
/// Whether [`RECORD`] holds one: the check each call makes.
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// The record's generation this process last brought its copies to.
static SEEN: AtomicU64 = AtomicU64::new(0);
/// The numbers whose descriptors this process holds, with their serials.
// fork: taken outside the kernel lock only under `fdtable::NUMBERS`, which a fork holds.
static HELD: Mutex<BTreeMap<i32, u64>> = Mutex::new(BTreeMap::new());
/// Descriptors another process handed this one as it ended, to take in
/// and put at their numbers at the next call: `(number, serial, the host
/// descriptors that carry it)`, the latter out of the guest's range and
/// not yet taken as what they stand for ([`crate::scm::receive`] does that
/// under the kernel lock). Locked before [`HELD`].
static ADOPTED: crate::firstlock::Mutex<Vec<(i32, u64, Vec<i32>)>> =
    crate::firstlock::Mutex::new(Vec::new());

/// Signalled as the server takes in what was handed over ([`ADOPTED`]).
static ADOPTED_CAME: std::sync::Condvar = std::sync::Condvar::new();

fn adopted() -> std::sync::MutexGuard<'static, Vec<(i32, u64, Vec<i32>)>> {
    ADOPTED.lock().unwrap_or_else(|e| e.into_inner())
}

/// Close host descriptors `fds`, fwe's own.
fn close_all(fds: &[i32]) {
    for &fd in fds {
        // SAFETY: descriptors this process received and holds alone.
        unsafe { libc::close(fd) };
    }
}
/// This process's server's socket (-1: none).
static SERVER: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

fn record() -> Option<Arc<Record<Table>>> {
    RECORD.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn held() -> std::sync::MutexGuard<'static, BTreeMap<i32, u64>> {
    HELD.lock().unwrap_or_else(|e| e.into_inner())
}

/// A guest call closes or replaces number `fd`, holding the numbers
/// ([`crate::fdtable::numbers_held`]): this process holds what was there
/// no more, before the number can be taken again (the server, holding
/// them, never answers or drops a copy that is not there).
pub(crate) fn closing(fd: i32) {
    if active() {
        held().remove(&fd);
    }
}

/// The close-on-exec flag this process's copy of each number it holds was
/// last given from the table, with the serial it was for: only a flag the
/// table changed since costs a host call ([`Kernel::fds_sync`]).
// fork: taken only under the kernel lock.
static CLOEXEC_SET: Mutex<BTreeMap<i32, (u64, bool)>> = Mutex::new(BTreeMap::new());

fn set(r: Option<Arc<Record<Table>>>) {
    let mut g = RECORD.lock().unwrap_or_else(|e| e.into_inner());
    ACTIVE.store(r.is_some(), Ordering::Release);
    SEEN.store(r.as_ref().map_or(0, |r| r.generation()), Ordering::Release);
    *g = r;
    drop(g);
    crate::threadfs::publish_held();
}

fn me() -> Member {
    let pid = crate::host::pid();
    (pid.get(), crate::procreg::start_time(pid).unwrap_or(0))
}

/// Whether this process shares its descriptor table with others.
pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// The record's name, while this process holds it: the shared state
/// [`crate::shared::collect`] keeps for it.
pub fn dir() -> Option<Vec<u8>> {
    active().then(record).flatten().map(|r| r.dir().to_vec())
}

/// Whether descriptor `n` is open here, on the host.
fn host_open(n: i32) -> bool {
    // SAFETY: plain host call.
    unsafe { libc::fcntl(n, libc::F_GETFD) >= 0 }
}

/// Whether descriptor `n` is close-on-exec here.
fn host_cloexec(n: i32) -> bool {
    // SAFETY: plain host call.
    unsafe { libc::fcntl(n, libc::F_GETFD) & libc::FD_CLOEXEC != 0 }
}

/// Before the host `fork` of a `clone` with `CLONE_FILES`: the record the
/// child shares the table through, made from this process's descriptors
/// if it shares it with none yet.
pub(crate) fn for_fork() -> Result<(), i32> {
    if active() {
        return Ok(());
    }
    let mut t = Table { members: vec![me()], ..Table::default() };
    let mut mine = BTreeMap::new();
    for n in crate::fdtable::open_fds() {
        t.next += 1;
        t.open
            .set(n, Some(Entry { serial: t.next, cloexec: host_cloexec(n), holders: vec![me()] }));
        mine.insert(n, t.next);
    }
    let r = Record::fresh("files", t)?;
    *held() = mine;
    set(Some(Arc::new(r)));
    start_server();
    Ok(())
}

/// In a fork child, as it starts: a member of its parent's table if it
/// was made with `CLONE_FILES` (`shares`), else the owner of a table of
/// its own (the copies its parent fetched for it).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub(crate) fn forked_child(shares: bool) {
    // The parent's server socket is the parent's, and so is what was
    // handed to it and not yet taken in.
    let s = SERVER.swap(-1, Ordering::SeqCst);
    if s >= 0 {
        // SAFETY: fwe's own descriptor, this process's copy.
        unsafe { libc::close(s) };
    }
    // (A list never taken is empty.)
    if ADOPTED.taken() {
        for (_, _, fds) in std::mem::take(&mut *adopted()) {
            close_all(&fds);
        }
    }
    if active() {
        forked_active(shares);
    }
}

/// [`forked_child`], of a parent whose table is shared.
#[inline(never)]
fn forked_active(shares: bool) {
    if !shares {
        held().clear();
        set(None);
        return;
    }
    let Some(r) = record() else { return };
    let me = me();
    let mine = held().clone();
    let mut stale = Vec::new();
    let _ = r.update(|t| {
        t.members.retain(|m| *m != me && alive_kept(*m));
        t.members.push(me);
        for (&n, &serial) in &mine {
            match t.open.get_mut(&n) {
                Some(x) if x.serial == serial => x.holders.push(me),
                _ => stale.push(n),
            }
        }
        Ok(())
    });
    {
        // Closed by another process since the fork, or made by a call of
        // another of the parent's threads not yet in the table (which the
        // table names as the parent's once it is, and this process fetches
        // as it needs it): this process's copy goes at the next call.
        let mut h = held();
        for n in stale {
            h.insert(n, 0);
        }
        for n in crate::fdtable::open_fds() {
            h.entry(n).or_insert(0);
        }
    }
    SEEN.store(0, Ordering::Release);
    crate::threadfs::publish_held();
    start_server();
}

/// Whether the fork under way shares the table with its child.
static FORK_SHARES: AtomicBool = AtomicBool::new(false);

/// The fork under way shares the table with its child (`CLONE_FILES`), or
/// no longer does (it is over).
pub(crate) fn fork_shares(on: bool) {
    // (Written only if it changes: after a fork, a written page is copied.)
    if FORK_SHARES.load(Ordering::SeqCst) != on {
        FORK_SHARES.store(on, Ordering::SeqCst);
    }
}

/// Write the record the child of the fork under way shares the table
/// through, if it does, and the serials of the numbers this process holds
/// (the child's copies, handed to it), into the state a VM child is given.
pub(crate) fn save_for_fork(e: &mut Enc) {
    let r = FORK_SHARES.load(Ordering::SeqCst).then(record).flatten();
    crate::shared::save_opt(e, &r);
    if r.is_some() {
        let h = held();
        e.u64(h.len() as u64);
        for (&n, &serial) in h.iter() {
            e.i32(n);
            e.u64(serial);
        }
    }
}

/// What [`save_for_fork`] wrote, in the VM child as it starts, its
/// descriptors in place: a member of its parent's table, as a fork child
/// made with `CLONE_FILES` is ([`forked_child`]), or the owner of a table
/// of its own.
pub(crate) fn load_for_fork(d: &mut Dec) {
    let r = crate::shared::load_opt::<Table>(d).ok().flatten();
    let Some(r) = r else { return };
    let n = d.count(12);
    let mine: BTreeMap<i32, u64> = (0..n).map(|_| (d.i32(), d.u64())).collect();
    *held() = mine;
    set(Some(r));
    forked_child(true);
}

/// fwe's own descriptors of the table's, which a fork child does not keep
/// ([`forked_child`] closes them): the server's socket, and descriptors
/// handed over and not yet taken in.
pub(crate) fn own_fds(out: &mut Vec<i32>) {
    let s = SERVER.load(Ordering::SeqCst);
    if s >= 0 {
        out.push(s);
    }
    for (_, _, fds) in adopted().iter() {
        out.extend_from_slice(fds);
    }
}

// --- The server --------------------------------------------------------------

/// A request's kinds.
const FETCH: u8 = 1;
const DROP: u8 = 2;
const ADOPT: u8 = 3;
/// A request: its kind, the number, the serial, the asker's pid and reply
/// token, and the table it is about ([`table_key`]).
const REQUEST: usize = 1 + 4 + 8 + 4 + 8 + 8;

fn request(kind: u8, n: i32, serial: u64, token: u64, table: u64) -> [u8; REQUEST] {
    let mut b = [0u8; REQUEST];
    b[0] = kind;
    b[1..5].copy_from_slice(&n.to_ne_bytes());
    b[5..13].copy_from_slice(&serial.to_ne_bytes());
    b[13..17].copy_from_slice(&crate::host::pid().get().to_ne_bytes());
    b[17..25].copy_from_slice(&token.to_ne_bytes());
    b[25..33].copy_from_slice(&table.to_ne_bytes());
    b
}

/// What names the table of record `r` in a request: a hash of the record's
/// name, which each table has of its own ([`Record::fresh`]). A server
/// takes only requests about the table its process is in now: serials are
/// a count of each table's own, from 1, and a server is found by its
/// process's pid alone, so a request about another table (one the process
/// left, by `execve` or `unshare`, after the asker read the table, or one
/// an ended process of the same pid was in) can name a descriptor the
/// process holds in this one by the same number and serial.
fn table_key(r: &Record<Table>) -> u64 {
    // FNV-1a.
    r.dir().iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Tell process `caller`'s reply socket `token` that this process holds
/// no such descriptor (`EBADF`): its request was about a table this
/// process is not in.
fn refuse(caller: i32, token: u64) {
    reply(caller, token, errno::EBADF);
}

/// Tell process `caller`'s reply socket `token` the request's `status`
/// (0: done), with nothing more.
fn reply(caller: i32, token: u64, status: i32) {
    // (Token 0 is no reply socket: [`crate::signote::service_path`].)
    if token == 0 {
        return;
    }
    let Some(path) = crate::signote::reply_socket_path(caller, token) else { return };
    let _ = send_to(&path, &status.to_ne_bytes(), &[]);
}

/// Send datagram `data`, with host control data `ctl`, to the socket at
/// `path`.
fn send_to(path: &[u8], data: &[u8], ctl: &[u8]) -> Result<(), i32> {
    let s = sending_socket()?;
    let r = send_on(s, path, data, ctl);
    // SAFETY: the socket made above.
    unsafe { libc::close(s) };
    r
}

/// A datagram socket to send with, out of the guest's range: made aside
/// ([`crate::fdtable::made_aside`]), as the server, which makes it, holds
/// no kernel lock.
fn sending_socket() -> Result<i32, i32> {
    // SAFETY: plain host call.
    crate::fdtable::made_aside(|| unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) })
        .map_err(|_| errno::EMFILE)
}

/// Send datagram `data`, with host control data `ctl`, on socket `s` to
/// the socket at `path`.
fn send_on(s: i32, path: &[u8], data: &[u8], ctl: &[u8]) -> Result<(), i32> {
    // A receiver whose queue is full (`ENOBUFS` on the host) is behind,
    // not gone: sent again once it has taken some (its server thread reads
    // on). Any other failure is a member gone (`ESRCH`).
    loop {
        match send_once(s, path, data, ctl) {
            Ok(()) => return Ok(()),
            Err(e) if e.is(libc::ENOBUFS) || e.is(libc::EAGAIN) || e.is(libc::EINTR) => {
                // SAFETY: a plain host call.
                unsafe { libc::sched_yield() };
            }
            Err(_) => return Err(errno::ESRCH),
        }
    }
}

/// [`send_on`]'s one try: the host's errno if it failed.
fn send_once(s: i32, path: &[u8], data: &[u8], ctl: &[u8]) -> Result<(), crate::host::HostErrno> {
    let r = crate::net::at_unix_path(path, |a, l| {
        let mut iov =
            libc::iovec { iov_base: data.as_ptr() as *mut libc::c_void, iov_len: data.len() };
        // SAFETY: zeroed bytes are a valid `msghdr`.
        let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
        m.msg_name = a as *mut libc::c_void;
        m.msg_namelen = l;
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        if !ctl.is_empty() {
            m.msg_control = ctl.as_ptr() as *mut libc::c_void;
            m.msg_controllen = ctl.len() as _;
        }
        // A full receiver's queue fails a datagram at once (`ENOBUFS`,
        // or `EAGAIN`), as injected failures do.
        if crate::inject::failed(false) {
            return -1;
        }
        // SAFETY: a message whose buffers live across the call.
        unsafe { libc::sendmsg(s, &m, 0) as i32 }
    });
    match r {
        Ok(n) if n >= 0 => Ok(()),
        Ok(_) => Err(crate::host::last_errno()),
        Err(_) => Err(crate::host::HostErrno::new(libc::ENAMETOOLONG)),
    }
}

/// Receive a datagram on `s` into `data` (with host `flags`), with its
/// host control data: the bytes' count and the control bytes.
fn receive(s: i32, data: &mut [u8], flags: libc::c_int) -> Option<(usize, Vec<u8>)> {
    let mut ctl = vec![0u8; 4096];
    let mut iov = libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() };
    // SAFETY: zeroed bytes are a valid `msghdr`.
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    m.msg_control = ctl.as_mut_ptr().cast();
    m.msg_controllen = ctl.len() as _;
    // One taken without waiting finds nothing now and then, as another
    // reader might have taken it first.
    if flags & libc::MSG_DONTWAIT != 0 && crate::inject::failed(false) {
        return None;
    }
    // SAFETY: a message whose buffers live across the call.
    let n = unsafe { libc::recvmsg(s, &mut m, flags) };
    if n < 0 {
        return None;
    }
    ctl.truncate(m.msg_controllen as usize);
    Some((n as usize, ctl))
}

/// Start this process's server, which answers the other processes' requests.
fn start_server() {
    let Some(sock) = crate::signote::service_socket() else { return };
    SERVER.store(sock, Ordering::SeqCst);
    let spawned = crate::host::with_signals_blocked(|| {
        std::thread::Builder::new().name("fwe-files".into()).spawn(move || serve(sock)).is_ok()
    });
    if !spawned {
        SERVER.store(-1, Ordering::SeqCst);
        // SAFETY: the socket made above.
        unsafe { libc::close(sock) };
    }
}

/// Serve the other processes' requests on `sock` while it is this
/// process's server's.
fn serve(sock: i32) {
    while SERVER.load(Ordering::SeqCst) == sock {
        // Waited for without the numbers held, then taken with them held:
        // descriptors handed over arrive at the lowest free numbers, the
        // guest's, and leave its range before a guest call can close or
        // replace a number ([`crate::fdtable::NUMBERS`]).
        let mut p = libc::pollfd { fd: sock, events: libc::POLLIN, revents: 0 };
        let r = if crate::inject::interrupted() {
            crate::host::set_errno(crate::host::HostErrno::new(libc::EINTR));
            -1
        } else {
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut p, 1, -1) }
        };
        if r < 0 {
            if crate::host::last_errno().is(libc::EINTR) {
                continue;
            }
            break;
        }
        let mut b = [0u8; REQUEST];
        let (got, fds) = {
            let _numbers = crate::fdtable::numbers_taken();
            let got = receive(sock, &mut b, libc::MSG_DONTWAIT);
            let fds: Vec<i32> = got
                .as_ref()
                .map(|(_, ctl)| scm::host_fds(ctl))
                .unwrap_or_default()
                .into_iter()
                .filter_map(|fd| crate::fdtable::reserve(fd).ok())
                .collect();
            (got, fds)
        };
        let Some((len, _)) = got else {
            if crate::host::last_errno().is(libc::EINTR)
                || crate::host::last_errno().is(libc::EAGAIN)
            {
                continue;
            }
            break;
        };
        if len != REQUEST || b[0] != ADOPT {
            // Only a descriptor handed over comes with descriptors.
            close_all(&fds);
        }
        if len != REQUEST {
            continue;
        }
        let n = i32::from_ne_bytes(b[1..5].try_into().expect("4 bytes"));
        let serial = u64::from_ne_bytes(b[5..13].try_into().expect("8 bytes"));
        let caller = i32::from_ne_bytes(b[13..17].try_into().expect("4 bytes"));
        let token = u64::from_ne_bytes(b[17..25].try_into().expect("8 bytes"));
        let table = u64::from_ne_bytes(b[25..33].try_into().expect("8 bytes"));
        // About a table this process is not in now ([`table_key`]): no copy
        // here is what it names, whatever this process holds at the number.
        if !record().is_some_and(|r| table_key(&r) == table) {
            match b[0] {
                FETCH => refuse(caller, token),
                ADOPT => {
                    close_all(&fds);
                    refuse(caller, token);
                }
                _ => {}
            }
            continue;
        }
        match b[0] {
            FETCH => answer(n, serial, caller, token),
            DROP => drop_copy(n, serial),
            ADOPT => {
                // (Out of the guest's range at once, as they came.) Taken in
                // only while this is the server, under the lock its process
                // stops it under as it leaves ([`leave_active`]): one that
                // came after is refused, and its sender tries another.
                let mut a = adopted();
                let came = !fds.is_empty() && SERVER.load(Ordering::SeqCst) == sock;
                if came {
                    a.push((n, serial, fds));
                } else {
                    close_all(&fds);
                }
                drop(a);
                // A call waiting for what it is listed as holding
                // ([`Kernel::fds_fetch`]) looks again.
                ADOPTED_CAME.notify_all();
                // Held here now: its sender ([`hand_over`]) can end.
                reply(caller, token, if came { 0 } else { errno::EBADF });
            }
            _ => {}
        }
    }
    // SAFETY: this process's server's socket, no longer anyone's.
    unsafe { libc::close(sock) };
}

/// Send process `caller`'s reply socket `token` this process's copy of
/// number `n` (serial `serial`), or why it cannot.
fn answer(n: i32, serial: u64, caller: i32, token: u64) {
    let Some(path) = crate::signote::reply_socket_path(caller, token) else { return };
    // Handed to this process and not yet taken in: handed on as it came,
    // and this process holds it no more.
    let mut a = adopted();
    if let Some(i) = a.iter().position(|(an, s, _)| *an == n && *s == serial) {
        let (_, _, fds) = a.remove(i);
        drop(a);
        if send_to(&path, &0i32.to_ne_bytes(), &scm::host_rights(&fds)).is_err() {
            // The only copy, kept for the next asker or this process's own
            // next call.
            adopted().push((n, serial, fds));
            return;
        }
        if let Some(r) = record() {
            let me = me();
            let _ = r.update(|t| {
                if let Some(x) = t.open.get_mut(&n)
                    && x.serial == serial
                {
                    x.holders.retain(|h| *h != me);
                }
                Ok(())
            });
        }
        close_all(&fds);
        return;
    }
    drop(a);
    let Ok(s) = sending_socket() else { return };
    {
        // Number `n` is what the table says it is from the look to the
        // send: a guest call closing or replacing it, which lets go of it
        // here as it does ([`closing`]), waits; what it makes aside
        // ([`scm::prepare`]) leaves the guest's range before it can.
        let _numbers = crate::fdtable::numbers_taken();
        if held().get(&n) != Some(&serial) {
            let _ = send_on(s, &path, &errno::EBADF.to_ne_bytes(), &[]);
        } else {
            match scm::prepare(&[n], None, scm::Peer::Fwe) {
                Ok(p) => {
                    if send_on(s, &path, &0i32.to_ne_bytes(), &p.buf).is_err() {
                        p.unsent();
                    }
                }
                Err(e) => {
                    let _ = send_on(s, &path, &e.to_ne_bytes(), &[]);
                }
            }
        }
    }
    // SAFETY: the socket made above.
    unsafe { libc::close(s) };
}

/// A descriptor that reads and writes nothing, which a dropped copy's
/// number holds until the next call closes it (so no other descriptor
/// takes the number meanwhile).
fn placeholder() -> i32 {
    static FD: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *FD.get_or_init(|| {
        #[cfg(target_os = "macos")]
        let flags = libc::O_EVTONLY | libc::O_CLOEXEC;
        #[cfg(not(target_os = "macos"))]
        let flags = libc::O_PATH | libc::O_CLOEXEC;
        // SAFETY: a NUL-terminated path.
        crate::fdtable::made_aside(|| unsafe { libc::open(c"/dev/null".as_ptr(), flags) })
            .unwrap_or(-1)
    })
}

/// Another process closed number `n` (serial `serial`): this process's
/// copy goes at once.
fn drop_copy(n: i32, serial: u64) {
    // Made before the numbers are held (it holds them as it is made).
    let p = placeholder();
    // Number `n` is the copy the table names until it is replaced: a guest
    // call closing or replacing it lets go of it here as it does
    // ([`closing`]).
    let numbers = crate::fdtable::numbers_taken();
    let h = held();
    if h.get(&n) == Some(&serial) {
        crate::trace::note_to_file(&format!(
            "fdgroup: number {n} (serial {serial}) closed by another process: this copy replaced"
        ));
        if p >= 0 {
            // SAFETY: replaces this process's copy of a descriptor closed
            // in the table; the number stays taken until the next call
            // closes it.
            unsafe { libc::dup2(p, n) };
        }
        return;
    }
    drop(h);
    drop(numbers);
    let mut a = adopted();
    if let Some(i) = a.iter().position(|(an, s, _)| *an == n && *s == serial) {
        let (_, _, fds) = a.remove(i);
        close_all(&fds);
    }
}

/// Ask process `from` for its copy of number `n` (serial `serial`) of the
/// table `table` names ([`table_key`]): the descriptor received, at a
/// number of the host's choosing that [`Kernel::fds_fetch`] then moves to
/// `n`, or an errno (`EAGAIN`: `from` stopped on the host before it
/// answered).
fn fetch_from(
    r: &Record<Table>,
    from: Member,
    n: i32,
    serial: u64,
    table: u64,
) -> Result<i32, i32> {
    let reply = crate::signote::fd_reply_socket().ok_or(errno::EMFILE)?;
    let path = crate::signote::service_path(from.0).ok_or(errno::ESRCH)?;
    send_to(&path, &request(FETCH, n, serial, reply.token, table), &[])?;
    let mut b = [0u8; 4];
    // Waited for while `from` holds it: one that left the table meanwhile
    // (its server gone, this request with it) answers no more.
    let (len, ctl) = await_reply_while(reply.sock, from, &mut b, || holds(r, from, n, serial))?;
    let status = if len == 4 { i32::from_ne_bytes(b) } else { errno::EIO };
    let got = scm::receive(&ctl, 1, false);
    if status != 0 {
        close_all(&got.fds);
        return Err(status);
    }
    got.fds.first().copied().ok_or(errno::EIO)
}

/// Whether table `r` lists process `who` as a holder of number `n`
/// (serial `serial`).
fn holds(r: &Record<Table>, who: Member, n: i32, serial: u64) -> bool {
    r.get().open.get(&n).is_some_and(|e| e.serial == serial && e.holders.contains(&who))
}

/// Whether process `from` is stopped on the host (by a stop signal its
/// parent, not fwe's, sees), with every thread, its server's too.
fn host_stopped(from: Member) -> bool {
    crate::ids::HostPid::new(from.0).is_some_and(crate::procreg::host_stopped)
}

/// Hand this process's copy of number `n` (serial `serial`) of table `r`,
/// host descriptor `fd`, to process `to`, as this one leaves the table:
/// queued at its server, and waited for until the server has taken it in. A descriptor fwe
/// stands in for travels with a bundle ([`crate::scm`]) that only its
/// sender's reference keeps from macOS's collection of sockets in flight,
/// and one runs whenever a Unix socket goes away, as this process's own do
/// as it ends. Not waited for once `to` is stopped on the host (its server
/// answers only once it is continued: a descriptor with a bundle can come
/// empty), has ended, or has left the table (its server reads no more).
fn hand_over(r: &Record<Table>, to: Member, n: i32, serial: u64, fd: i32) -> Result<(), i32> {
    let path = crate::signote::service_path(to.0).ok_or(errno::ESRCH)?;
    let reply = crate::signote::fd_reply_socket().ok_or(errno::EMFILE)?;
    let p = scm::prepare(&[fd], None, scm::Peer::Fwe)?;
    if let Err(e) = send_to(&path, &request(ADOPT, n, serial, reply.token, table_key(r)), &p.buf) {
        p.unsent();
        return Err(e);
    }
    let mut b = [0u8; 4];
    let listed = || r.get().members.contains(&to);
    match await_reply_while(reply.sock, to, &mut b, listed) {
        Ok((4, _)) if i32::from_ne_bytes(b) == 0 => Ok(()),
        Ok(_) => Err(errno::EBADF),
        // Queued, taken in once `to` is continued.
        Err(errno::EAGAIN) => Ok(()),
        Err(e) => Err(e),
    }
}

/// The answer to a request on reply socket `sock`, into `data`, with its
/// control bytes: waited for while process `from`, which answers it,
/// lives and runs (`EAGAIN` once it is stopped on the host, where its
/// server answers nothing until it is continued) and `listed` holds
/// (`ESRCH` once it does not).
fn await_reply_while(
    sock: i32,
    from: Member,
    data: &mut [u8],
    listed: impl Fn() -> bool,
) -> Result<(usize, Vec<u8>), i32> {
    loop {
        let mut p = libc::pollfd { fd: sock, events: libc::POLLIN, revents: 0 };
        let r = if crate::inject::interrupted() {
            crate::host::set_errno(crate::host::HostErrno::new(libc::EINTR));
            -1
        } else {
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut p, 1, 200) }
        };
        if r == 0 {
            if !alive_kept(from) || !listed() {
                return Err(errno::ESRCH);
            }
            if host_stopped(from) {
                return Err(errno::EAGAIN);
            }
            continue;
        }
        if r < 0 {
            if crate::host::last_errno().is(libc::EINTR) {
                continue;
            }
            return Err(errno::EIO);
        }
        return receive(sock, data, 0).ok_or(errno::EIO);
    }
}

// --- The calls ---------------------------------------------------------------

/// Read guest `T`s at `at`, `n` of them.
fn read_array<T: Copy + Default>(at: u64, n: usize) -> Vec<T> {
    (0..n)
        .filter_map(|i| crate::uaccess::read::<T>(at + (i * size_of::<T>()) as u64).ok())
        .collect()
}

/// The descriptors a call names in guest memory: a `poll` or `ppoll`
/// set's, a `pselect6` set's and a `sendmsg`'s `SCM_RIGHTS`.
fn named_in_memory(n: u64, a: &[u64; 6]) -> Vec<i32> {
    match n {
        nr::PPOLL => {
            let count = (a[1] as usize).min(crate::fdtable::GUEST_CAP as usize);
            read_array::<[i32; 2]>(a[0], count).into_iter().map(|p| p[0]).collect()
        }
        nr::PSELECT6 => {
            let nfds = (a[0] as usize).min(crate::fdtable::GUEST_CAP as usize);
            let words = nfds.div_ceil(64);
            let mut out = Vec::new();
            for &set in &a[1..4] {
                if set == 0 {
                    continue;
                }
                for (w, bits) in read_array::<u64>(set, words).into_iter().enumerate() {
                    out.extend((0..64).filter(|b| bits >> b & 1 != 0).map(|b| (w * 64 + b) as i32));
                }
            }
            out.retain(|&fd| (fd as usize) < nfds);
            out
        }
        nr::SENDMSG => rights_in(a[1]).into_iter().map(|(_, fd)| fd).collect(),
        _ => Vec::new(),
    }
}

/// The `SCM_RIGHTS` descriptors in the guest `msghdr` at `msg`, with the
/// address of each.
fn rights_in(msg: u64) -> Vec<(u64, i32)> {
    let (Ok(control), Ok(len)) =
        (crate::uaccess::read::<u64>(msg + 32), crate::uaccess::read::<u64>(msg + 40))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut at = 0u64;
    let len = len.min(64 * 1024);
    while at + 16 <= len {
        let Ok(clen) = crate::uaccess::read::<u64>(control + at) else { break };
        let level = crate::uaccess::read::<i32>(control + at + 8).unwrap_or(0);
        let kind = crate::uaccess::read::<i32>(control + at + 12).unwrap_or(0);
        if clen < 16 || at + clen > len {
            break;
        }
        if level as u64 == fwe_abi::socket::SOL_SOCKET && kind == fwe_abi::socket::SCM_RIGHTS {
            for i in 0..(clen - 16) / 4 {
                let addr = control + at + 16 + i * 4;
                if let Ok(fd) = crate::uaccess::read::<i32>(addr) {
                    out.push((addr, fd));
                }
            }
        }
        at += clen.div_ceil(8) * 8;
    }
    out
}

/// Where each descriptor a call made is, besides its result: a
/// `pipe2`'s or `socketpair`'s array, a `recvmsg`'s message.
fn made_in_memory(n: u64, a: &[u64; 6], r: i64) -> Vec<(u64, i32)> {
    if r < 0 {
        return Vec::new();
    }
    match n {
        nr::PIPE2 | nr::SOCKETPAIR => {
            let at = if n == nr::PIPE2 { a[0] } else { a[3] };
            read_array::<i32>(at, 2)
                .into_iter()
                .enumerate()
                .map(|(i, fd)| (at + 4 * i as u64, fd))
                .collect()
        }
        nr::RECVMSG => rights_in(a[1]),
        nr::RECVMMSG => (0..r as u64).flat_map(|i| rights_in(a[1] + i * 64)).collect(),
        // A process descriptor `CLONE_PIDFD` made, in the parent: where the
        // call's parent tid goes (`clone`), or where `clone_args.pidfd`
        // points (`clone3`).
        nr::CLONE | nr::CLONE3 if r > 0 => {
            let at = if n == nr::CLONE {
                (a[0] & fwe_abi::clone::CLONE_PIDFD != 0).then_some(a[2])
            } else {
                crate::uaccess::read::<u64>(a[0])
                    .ok()
                    .filter(|f| f & fwe_abi::clone::CLONE_PIDFD != 0)
                    .and_then(|_| crate::uaccess::read::<u64>(a[0] + 8).ok())
            };
            at.and_then(|at| Some((at, crate::uaccess::read::<i32>(at).ok()?)))
                .into_iter()
                .collect()
        }
        _ => Vec::new(),
    }
}

impl<P: Platform> Kernel<P> {
    /// As a call starts, in a process that shares its descriptor table:
    /// the copies of what another process closed go, and the descriptors
    /// the call names that another process holds are fetched.
    #[inline(never)]
    pub fn fds_before(&mut self, n: u64, a: &[u64; 6]) {
        if !active() {
            return;
        }
        // A table of its own first, then its descriptors closed.
        if n == nr::CLOSE_RANGE && a[2] & fcntl::CLOSE_RANGE_UNSHARE != 0 {
            self.fds_unshare(true);
            return;
        }
        let Some(r) = record() else { return };
        self.fds_sync(&r);
        let t = r.get();
        let mut want: Vec<i32> = fwe_abi::fdargs::of(n, a)
            .into_iter()
            .flatten()
            .filter(|&v| v < crate::fdtable::GUEST_CAP as u64)
            .map(|v| v as i32)
            .chain(named_in_memory(n, a))
            .filter(|v| t.open.contains_key(v))
            .collect();
        want.sort_unstable();
        want.dedup();
        want.retain(|v| !held().contains_key(v));
        for v in want {
            self.fds_fetch(&r, v);
        }
    }

    /// The table another process changed, here: copies of what it closed
    /// or reused go, and descriptors handed over are put at their numbers.
    fn fds_sync(&mut self, r: &Record<Table>) {
        let now = r.generation();
        // Held until what was handed over is taken in, so a request for one
        // finds it either here or held.
        let mut a = adopted();
        if SEEN.swap(now, Ordering::AcqRel) == now && a.is_empty() {
            return;
        }
        let t = r.get();
        for (n, serial, fds) in std::mem::take(&mut *a) {
            let entry = t.open.get(&n).filter(|x| x.serial == serial);
            // (Taken by the receive: each moved into the guest's range,
            // its reserved number closed, or closed.)
            let got = scm::receive(&scm::host_rights(&fds), 1, false);
            // A copy held here at the number, of what was there before
            // (closed or reused by another process, closed here below): the
            // one handed over takes its place.
            let stale = held().get(&n).is_some_and(|s| *s != serial);
            match (entry, got.fds.first()) {
                // (Any other number this process holds open meanwhile is one
                // a call of another thread made, not yet in the table.)
                (Some(x), Some(&fd)) if !host_open(n) || fd == n || stale => {
                    self.put_at(fd, n, x.cloexec);
                    held().insert(n, serial);
                }
                // Fetched meanwhile from the process that handed it over:
                // the copy here stays, the one handed over goes.
                (Some(_), _) if held().get(&n) == Some(&serial) => close_all(&got.fds),
                _ => {
                    close_all(&got.fds);
                    let_go(r, n, serial);
                }
            }
        }
        // A call waiting for one of them ([`Self::fds_await_adopted`])
        // finds it held now.
        ADOPTED_CAME.notify_all();
        drop(a);
        let stale: Vec<i32> = held()
            .iter()
            .filter(|&(n, s)| t.open.get(n).map(|x| x.serial) != Some(*s))
            .map(|(&n, _)| n)
            .collect();
        for n in stale {
            crate::trace::note_to_file(&format!(
                "fdgroup: number {n} closed or reused by another process: this copy closed"
            ));
            held().remove(&n);
            self.dispatch_call(nr::CLOSE, [n as u64, 0, 0, 0, 0, 0]);
        }
        // Close-on-exec is the table's, as it is the shared `files_struct`'s
        // on Linux: each copy held here takes what another process set.
        let mine = held().clone();
        let mut set = CLOEXEC_SET.lock().unwrap_or_else(|e| e.into_inner());
        set.retain(|n, (s, _)| mine.get(n) == Some(s));
        for (&n, &serial) in &mine {
            let Some(x) = t.open.get(&n).filter(|x| x.serial == serial) else { continue };
            if set.get(&n) == Some(&(serial, x.cloexec)) {
                continue;
            }
            if host_cloexec(n) != x.cloexec {
                let flags = if x.cloexec { fcntl::FD_CLOEXEC } else { 0 };
                self.dispatch_call(nr::FCNTL, [n as u64, fcntl::F_SETFD, flags, 0, 0, 0]);
            }
            set.insert(n, (serial, x.cloexec));
        }
    }

    /// Move descriptor `fd`, made at a number another process holds, to the
    /// lowest number above it free both in the table and here: by
    /// `F_DUPFD`, which takes the lowest free here at once (a call of
    /// another thread's that makes a descriptor meanwhile takes another,
    /// never this one's), again past each number the table has. The
    /// number, or `None` with `fd` left as it is.
    fn move_free(&mut self, t: &Table, fd: i32) -> Option<i32> {
        let limit = crate::fdtable::limit().0.min(crate::fdtable::GUEST_CAP as u64) as i32;
        let cmd = if host_cloexec(fd) { fcntl::F_DUPFD_CLOEXEC } else { fcntl::F_DUPFD };
        let mut taken = Vec::new();
        let mut from = fd;
        let found = loop {
            let Some(m) = (from..limit).find(|n| !t.open.contains_key(n)) else { break None };
            let got = self.dispatch_call(nr::FCNTL, [fd as u64, cmd, m as u64, 0, 0, 0]);
            if got < 0 {
                break None;
            }
            let got = got as i32;
            if !t.open.contains_key(&got) {
                break Some(got);
            }
            // A number another process holds, free here: kept taken while
            // the next is looked for.
            taken.push(got);
            from = got + 1;
        };
        for n in taken {
            self.dispatch_call(nr::CLOSE, [n as u64, 0, 0, 0, 0, 0]);
        }
        if found.is_some() {
            self.dispatch_call(nr::CLOSE, [fd as u64, 0, 0, 0, 0, 0]);
        }
        found
    }

    /// Move descriptor `fd` (out of the table's numbers) to number `n`, with
    /// what fwe keeps for it.
    fn put_at(&mut self, fd: i32, n: i32, cloexec: bool) {
        // Received at the lowest free number, which can be its own.
        if fd == n {
            let flags = if cloexec { fcntl::FD_CLOEXEC } else { 0 };
            self.dispatch_call(nr::FCNTL, [n as u64, fcntl::F_SETFD, flags, 0, 0, 0]);
            return;
        }
        let flags = if cloexec { fcntl::O_CLOEXEC } else { 0 };
        self.dispatch_call(nr::DUP3, [fd as u64, n as u64, flags, 0, 0, 0]);
        self.dispatch_call(nr::CLOSE, [fd as u64, 0, 0, 0, 0, 0]);
    }

    /// Wait for this process's server to take in number `n` (serial
    /// `serial`), handed over by a process that left the table, and put it
    /// at its number: whether it is held now. Bounded: the server reads
    /// what is queued at once, unless what was sent never came.
    fn fds_await_adopted(&mut self, r: &Record<Table>, n: i32, serial: u64) -> bool {
        // However long a busy host keeps this process's server from it: the
        // record names this process its holder only once the hand-over was
        // sent, so it is in the server's queue, and the server, which lives
        // as long as the process, takes it in; another thread's call can
        // have put it at its number meanwhile.
        // Until then the table lists this process as its holder: another
        // thread's sync that took the hand-over and could not keep it (the
        // number closed meanwhile, the bundle come empty) lets it go, and
        // what this waits for comes no more.
        let me = me();
        let listed =
            || r.get().open.get(&n).is_some_and(|e| e.serial == serial && e.holders.contains(&me));
        let mut a = adopted();
        while !a.iter().any(|(an, s, _)| *an == n && *s == serial)
            && held().get(&n) != Some(&serial)
            && listed()
        {
            a = ADOPTED_CAME.wait(a).unwrap_or_else(|e| e.into_inner());
        }
        drop(a);
        self.fds_sync(r);
        held().get(&n) == Some(&serial)
    }

    /// Fetch number `n` from a process that holds it, and put it there.
    fn fds_fetch(&mut self, r: &Record<Table>, n: i32) {
        let t = r.get();
        let Some(x) = t.open.get(&n).cloned() else { return };
        // A descriptor of this process's not yet in the table (made by a
        // call another thread has not finished) keeps its number.
        if host_open(n) {
            return;
        }
        let me = me();
        // Listed as its holder, handed it by a process that ended: queued
        // at this process's server, taken in once it has read it.
        if x.holders.contains(&me) && self.fds_await_adopted(r, n, x.serial) {
            return;
        }
        let mut gone = Vec::new();
        // Holders stopped on the host answer only once continued: asked
        // after every other, and waited for only while all are stopped.
        loop {
            let mut stopped = false;
            for &from in &x.holders {
                if from == me || gone.contains(&from) {
                    continue;
                }
                if host_stopped(from) {
                    stopped = true;
                    continue;
                }
                match self.fds_fetch_from(r, n, &x, from) {
                    Ok(()) => return,
                    Err(errno::EAGAIN) => stopped = true,
                    Err(_) if !alive_kept(from) => gone.push(from),
                    Err(_) => {}
                }
            }
            if !stopped {
                break;
            }
            crate::procstore::Busy::new().sleep(std::time::Duration::from_millis(20));
        }
        // Handed to this process by a holder that left the table as it was
        // asked (listed now, not when looked at): taken in as it comes.
        let handed = !x.holders.contains(&me)
            && r.get()
                .open
                .get(&n)
                .is_some_and(|e| e.serial == x.serial && e.holders.contains(&me));
        if handed && self.fds_await_adopted(r, n, x.serial) {
            return;
        }
        // Handed by a holder that left the table to another process: asked
        // in turn, as a holder of the entry now.
        let newer = r.get().open.get(&n).is_some_and(|e| {
            e.serial == x.serial
                && e.holders.iter().any(|h| *h != me && !x.holders.contains(h) && !gone.contains(h))
        });
        if newer {
            return self.fds_fetch(r, n);
        }
        if !gone.is_empty() {
            crate::trace::note(&format!(
                "descriptor table: {n}'s holders {gone:?} gone, the descriptor forgotten"
            ));
        }
        self.fds_forget(r, n, x.serial, &gone);
    }

    /// [`Self::fds_fetch`] from holder `from` of entry `x` at number `n`.
    fn fds_fetch_from(
        &mut self,
        r: &Record<Table>,
        n: i32,
        x: &Entry,
        from: Member,
    ) -> Result<(), i32> {
        let got = fetch_from(r, from, n, x.serial, table_key(r));
        crate::trace::note_to_file(&format!(
            "fdgroup: number {n} (serial {}) fetched from {}: {got:?}",
            x.serial, from.0
        ));
        let fd = got?;
        self.put_at(fd, n, x.cloexec);
        let me = me();
        let mut current = false;
        let _ = r.update(|t| {
            if let Some(e) = t.open.get_mut(&n)
                && e.serial == x.serial
            {
                e.holders.push(me);
                current = true;
            }
            Ok(())
        });
        if current {
            held().insert(n, x.serial);
        } else {
            self.dispatch_call(nr::CLOSE, [n as u64, 0, 0, 0, 0, 0]);
        }
        Ok(())
    }

    /// Number `n` (serial `serial`), which no holder handed over: the
    /// holders in `gone` hold it no more.
    fn fds_forget(&mut self, r: &Record<Table>, n: i32, serial: u64, gone: &[Member]) {
        let me = me();
        // The processes that held it and are gone (ended by `SIGKILL`) hold
        // it no more; held by none (none left, or this one listed though it
        // does not hold it), the number leaves the table.
        let _ = r.update(|t| {
            if let Some(e) = t.open.get_mut(&n)
                && e.serial == serial
            {
                e.holders.retain(|h| *h != me && !gone.contains(h));
                if e.holders.is_empty() {
                    t.open.remove(&n);
                }
            }
            Ok(())
        });
    }

    /// As a call ends, in a process that shares its descriptor table: what
    /// it made is entered in the table (moved to a number free in it if its
    /// own is taken), what it closed is removed, and the result as the
    /// table numbers it.
    pub fn fds_after(&mut self, n: u64, a: &[u64; 6], r: i64) -> i64 {
        let Some(rec) = active().then(record).flatten() else { return r };
        let ok = r >= 0;
        // Numbers closed, and close-on-exec changes.
        let mut closed: Vec<i32> = Vec::new();
        let mut cloexec: Vec<(i32, bool)> = Vec::new();
        // Descriptors made: at their numbers (`dup3`'s), or anywhere free.
        let mut placed: Vec<i32> = Vec::new();
        let mut made: Vec<i32> = Vec::new();
        match n {
            nr::CLOSE if r != fwe_abi::err(errno::EBADF) => closed.push(a[0] as i32),
            nr::DUP3 if ok => {
                closed.push(a[1] as i32);
                placed.push(a[1] as i32);
            }
            nr::CLOSE_RANGE if ok => {
                let (lo, hi) = (a[0] as i64, (a[1] as i64).min(i32::MAX as i64));
                let t = rec.get();
                let in_range: Vec<i32> =
                    t.open.keys().copied().filter(|&k| (lo..=hi).contains(&(k as i64))).collect();
                if a[2] & fwe_abi::fcntl::CLOSE_RANGE_CLOEXEC != 0 {
                    cloexec.extend(in_range.into_iter().map(|k| (k, true)));
                } else {
                    closed.extend(in_range);
                }
            }
            nr::FCNTL if ok && a[1] == fcntl::F_SETFD => {
                cloexec.push((a[0] as i32, a[2] & fcntl::FD_CLOEXEC != 0));
            }
            _ => {}
        }
        if n != nr::DUP3 {
            made.extend(crate::fdtable::made(n, a, r));
        }
        let in_memory = made_in_memory(n, a, r);
        for &(_, fd) in &in_memory {
            if !made.contains(&fd) {
                made.push(fd);
            }
        }
        if closed.is_empty() && cloexec.is_empty() && placed.is_empty() && made.is_empty() {
            return r;
        }
        let me = me();
        let mut drops: Vec<(i32, u64, Vec<Member>)> = Vec::new();
        let mut moved: Vec<(i32, i32)> = Vec::new();
        let _ = rec.update(|t| {
            for c in &closed {
                if let Some(x) = t.open.remove(c) {
                    let others: Vec<Member> = x.holders.into_iter().filter(|h| *h != me).collect();
                    drops.push((*c, x.serial, others));
                }
                held().remove(c);
            }
            for (k, on) in &cloexec {
                if let Some(x) = t.open.get_mut(k) {
                    x.cloexec = *on;
                }
            }
            for &k in &placed {
                t.next += 1;
                t.open.insert(
                    k,
                    Entry { serial: t.next, cloexec: host_cloexec(k), holders: vec![me] },
                );
                held().insert(k, t.next);
            }
            for &k in &made {
                let mut at = k;
                if t.open.contains_key(&k) {
                    // Another process holds the number: the lowest free in
                    // the table.
                    let Some(free) = self.move_free(t, k) else { continue };
                    moved.push((k, free));
                    at = free;
                }
                t.next += 1;
                t.open.insert(
                    at,
                    Entry { serial: t.next, cloexec: host_cloexec(at), holders: vec![me] },
                );
                held().insert(at, t.next);
            }
            Ok(())
        });
        let table = table_key(&rec);
        for (k, serial, others) in drops {
            for h in others {
                if let Some(path) = crate::signote::service_path(h.0) {
                    let _ = send_to(&path, &request(DROP, k, serial, 0, table), &[]);
                }
            }
        }
        let mut r = r;
        for &(from, to) in &moved {
            // (A `clone`'s result is a pid, not the descriptor.)
            if r == from as i64
                && !matches!(
                    n,
                    nr::PIPE2
                        | nr::SOCKETPAIR
                        | nr::RECVMSG
                        | nr::RECVMMSG
                        | nr::CLONE
                        | nr::CLONE3
                )
            {
                r = to as i64;
            }
            for &(addr, fd) in &in_memory {
                if fd == from {
                    let _ = crate::uaccess::write(addr, to);
                }
            }
        }
        r
    }

    /// Fetch every number open in the table that this process does not
    /// hold (but those close-on-exec, unless `all`): before it leaves the
    /// table with a copy of it, or forks a child that gets one.
    pub fn fds_fetch_all(&mut self, all: bool) {
        let Some(r) = active().then(record).flatten() else { return };
        self.fds_sync(&r);
        let t = r.get();
        let mine = held().clone();
        let want: Vec<i32> = t
            .open
            .iter()
            .filter(|(k, x)| !mine.contains_key(k) && (all || !x.cloexec))
            .map(|(&k, _)| k)
            .collect();
        for k in want {
            self.fds_fetch(&r, k);
        }
    }

    /// `execve` or `unshare(CLONE_FILES)`: this process leaves the table
    /// with a copy of it (`all`: the close-on-exec ones too).
    pub fn fds_unshare(&mut self, all: bool) {
        if !active() {
            return;
        }
        self.fds_fetch_all(all);
        leave();
    }
}

/// This process holds number `n` (serial `serial`) no more: the number
/// leaves the table if no other process holds it.
fn let_go(r: &Record<Table>, n: i32, serial: u64) {
    let me = me();
    let _ = r.update(|t| {
        if let Some(x) = t.open.get_mut(&n)
            && x.serial == serial
        {
            x.holders.retain(|h| *h != me);
            if x.holders.is_empty() {
                t.open.remove(&n);
            }
        }
        Ok(())
    });
}

/// This process leaves the table it shares (it ends, execs, or unshares
/// it): each descriptor no other process holds goes to one that stays, as
/// Linux's others keep every descriptor of the table. Each is taken in by
/// that process's server ([`hand_over`]) before the table lists it as the
/// holder: a call of its that finds itself listed and the descriptor not
/// yet put at its number waits for its own server
/// ([`Kernel::fds_fetch`]), never for this process.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn leave() {
    if active() {
        leave_active();
    }
}

/// [`leave`], for a process whose table is shared: each descriptor only
/// this process holds is handed to another member, the first of them that
/// takes it in (running ones first), and the table then lists who holds
/// what.
#[inline(never)]
fn leave_active() {
    let Some(r) = record() else { return };
    // A guest's `SIGKILL` waits until the table lists who holds what (as
    // Linux acts on one only on a task's way back to user mode): one that
    // ended this process between a hand-over and the update below would
    // leave what the heir took in listed as this process's alone, and the
    // next member to want it would forget it.
    let _holding = crate::procstore::Holding::enter();
    let me = me();
    // The server stopped first, under the lock it takes hand-overs in
    // under: what came and was not taken in yet is this process's to hand
    // on, and nothing comes after.
    let (server, late) = {
        let mut a = adopted();
        (SERVER.swap(-1, Ordering::SeqCst), std::mem::take(&mut *a))
    };
    let mut mine = held().clone();
    // A late one's copy, at a host number of its own, by number.
    let mut copies: BTreeMap<i32, i32> = BTreeMap::new();
    for (n, serial, fds) in late {
        let got = scm::receive(&scm::host_rights(&fds), 1, false);
        match got.fds.split_first() {
            Some((&fd, rest)) if mine.get(&n) != Some(&serial) => {
                close_all(rest);
                mine.insert(n, serial);
                if let Some(old) = copies.insert(n, fd) {
                    close_all(&[old]);
                }
            }
            _ => close_all(&got.fds),
        }
    }
    let (heirs, alone) = {
        let t = r.get();
        // Running ones first: one stopped on the host takes nothing in
        // until it is continued ([`hand_over`]).
        let others: Vec<Member> =
            t.members.iter().copied().filter(|&m| m != me && alive_kept(m)).collect();
        let (running, stopped): (Vec<Member>, Vec<Member>) =
            others.into_iter().partition(|&m| !host_stopped(m));
        let heirs: Vec<Member> = running.into_iter().chain(stopped).collect();
        let alone: Vec<(i32, u64)> = mine
            .iter()
            .filter(|&(n, s)| {
                t.open.get(n).is_some_and(|x| x.serial == *s && x.holders.iter().all(|h| *h == me))
            })
            .map(|(&n, &s)| (n, s))
            .collect();
        (heirs, alone)
    };
    if heirs.is_empty() && !alone.is_empty() {
        crate::trace::note(&format!(
            "descriptor table: no member to hand {} descriptors to",
            alone.len()
        ));
    }
    let mut handed: BTreeMap<(i32, u64), Member> = BTreeMap::new();
    for (n, s) in alone {
        let fd = copies.get(&n).copied().unwrap_or(n);
        for &h in &heirs {
            match hand_over(&r, h, n, s, fd) {
                Ok(()) => {
                    handed.insert((n, s), h);
                    break;
                }
                Err(e) => crate::trace::note(&format!(
                    "descriptor table: handing {n} to {} failed ({e})",
                    h.0
                )),
            }
        }
    }
    let _ = r.update(|t| {
        t.members.retain(|m| *m != me && alive_kept(*m));
        for (&n, &serial) in &mine {
            let Some(x) = t.open.get_mut(&n) else { continue };
            if x.serial != serial {
                continue;
            }
            x.holders.retain(|h| *h != me);
            if let Some(&h) = handed.get(&(n, serial))
                && !x.holders.contains(&h)
            {
                x.holders.push(h);
            }
            if x.holders.is_empty() {
                t.open.remove(&n);
            }
        }
        Ok(())
    });
    close_all(&copies.into_values().collect::<Vec<_>>());
    // The server's thread, woken by a request of no kind, sees its socket
    // is no longer the server's, closes it and ends.
    if server >= 0 {
        if let Some(path) = crate::signote::service_path(me.0) {
            let _ = send_to(&path, &[0; REQUEST], &[]);
        }
        crate::signote::remove_service_path();
    }
    held().clear();
    set(None);
}

/// This module's locks a fork holds ([`crate::forklock`]): threads take
/// them outside the kernel lock, and a fork child takes them.
pub(crate) fn fork_locks() -> Vec<&'static dyn crate::forklock::ForkLock> {
    vec![&RECORD, &ADOPTED]
}
#[cfg(test)]
mod tests {
    use super::*;

    /// The table reads back as written, whole and as changes.
    #[test]
    fn the_table_reads_back_as_written() {
        let mut t = Table { next: 9, members: vec![(10, 11), (12, 13)], ..Table::default() };
        t.open.insert(3, Entry { serial: 4, cloexec: true, holders: vec![(10, 11)] });
        t.open.insert(7, Entry { serial: 9, cloexec: false, holders: vec![(12, 13), (10, 11)] });
        let mut e = Enc::new();
        t.encode(&mut e);
        let bytes = e.into_bytes();
        let back = Table::decode(&mut Dec::new(&bytes));
        assert_eq!(back.members, t.members);
        assert_eq!(back.open.get(&7), t.open.get(&7));
        assert!(back.valid());
        // A change: one removed, one added.
        let mut copy = back.clone();
        t.forget_changes();
        t.open.remove(&3);
        t.open.insert(5, Entry { serial: 10, cloexec: false, holders: vec![(10, 11)] });
        t.next = 10;
        let mut e = Enc::new();
        assert!(t.changes(&mut e));
        let bytes = e.into_bytes();
        copy.apply(&mut Dec::new(&bytes));
        assert_eq!(copy.open.get(&3), None);
        assert_eq!(copy.open.get(&5), t.open.get(&5));
        assert_eq!(copy.next, 10);
    }

    /// A request carries its kind, number, serial, token and table.
    #[test]
    fn a_request_is_read_as_written() {
        let b = request(FETCH, 42, 7, 99, 0x1234_5678_9abc_def0);
        assert_eq!(b[0], FETCH);
        assert_eq!(i32::from_ne_bytes(b[1..5].try_into().unwrap()), 42);
        assert_eq!(u64::from_ne_bytes(b[5..13].try_into().unwrap()), 7);
        assert_eq!(u64::from_ne_bytes(b[17..25].try_into().unwrap()), 99);
        assert_eq!(u64::from_ne_bytes(b[25..33].try_into().unwrap()), 0x1234_5678_9abc_def0);
    }
}
