//! What fwe knows about an open descriptor beyond the host's own view of
//! it: where a file was opened ([`Origin`]), and whether a socket stands
//! in for a kind the host lacks ([`Mark`]).
//!
//! On Linux an open file keeps the mount it was reached by: `fstatfs`
//! reports that mount's flags and `/proc/self/fd` its path, even once the
//! mount is detached. A host descriptor knows nothing of fwe's mounts.
//! macOS has no `SOCK_SEQPACKET` Unix sockets either, and fwe makes one of
//! a stream socket ([`crate::seqpacket`]); and a socket belongs to the
//! network namespace it was made in ([`Net`]), which the host knows
//! nothing of. So fwe records these against the descriptor, follows it
//! through `dup` and `close`, `fork` and `exec`, sends a file's to a
//! process it is passed to ([`export`]), and drops a record whose
//! descriptor no longer names the same file.

use crate::mounts::FsType;
use crate::snapshot::{Dec, Enc};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Where an open file was opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    /// The mount (its id in the namespace's table), its flags and its
    /// filesystem's type.
    pub mount: u32,
    pub flags: u64,
    pub fstype: FsType,
    /// The file's path in the mount namespace's view, as it was opened
    /// (empty when fwe could not place it).
    pub ns_path: Vec<u8>,
    /// The layers of the overlay it was opened in, if it was: the
    /// overlay's file it is wherever the mount has gone since.
    pub ovl: Option<std::sync::Arc<crate::overlay::Layers>>,
    /// For an `O_PATH` descriptor fwe could not open the file for (a FIFO,
    /// which any open of would count as a reader; a device or a socket):
    /// the host path of the file the stand-in descriptor names.
    pub stand_in: Option<Vec<u8>>,
}

/// A socket standing in for another kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// A `SOCK_SEQPACKET` Unix socket, made of a stream socket whose
    /// messages are framed ([`crate::seqpacket`]).
    SeqPacket,
    /// A sysctl of the network namespace opened for writing (its index in
    /// [`crate::sysctl`]'s table).
    Sysctl(u8),
    /// `/dev/full`, whose writes fail with `ENOSPC`.
    DevFull,
    /// An open of one of the GPU's DRM nodes ([`crate::vulkan::drm`]).
    Drm(crate::vulkan::drm::Open),
    /// A socket bound in a network namespace of fwe's, to its port `port`
    /// (of the wildcard address if `any`), or to a low loopback port of the
    /// host's namespace that fwe mapped; `key` is the protocol its table
    /// keeps the port under. See [`crate::netns`].
    NetBound { port: u16, any: bool, key: u8 },
    /// `/proc/<pid>/uid_map` (`which` 0), `gid_map` (1) or `setgroups` (2)
    /// of host process `host`, opened for writing by a process that was
    /// `privileged` there, and whose own id in the map's parent namespace
    /// is `own` (Linux checks the opener's credentials).
    ProcMap { host: crate::ids::HostPid, which: u8, privileged: bool, own: u32 },
    /// `/proc/<pid>/oom_score_adj` (or the older `oom_adj`, `legacy`) of
    /// host process `host`, opened for writing by a process that can lower
    /// it (`privileged`: `CAP_SYS_RESOURCE`).
    OomScore { host: crate::ids::HostPid, legacy: bool, privileged: bool },
    /// `/proc/<pid>/timerslack_ns` of host process `host`, opened for
    /// writing.
    TimerSlack { host: crate::ids::HostPid },
    /// `/proc/<pid>/comm` (or a thread's), opened for writing: of thread
    /// `tid` of this process (0: its main thread), or of another process
    /// (-1), whose name a write cannot change.
    Comm { tid: i32 },
    /// `/proc/sys/kernel/hostname` (or `domainname`, `domain`), opened for
    /// writing.
    UtsName { domain: bool },
    /// An `AF_NETLINK` socket ([`crate::netlink`]).
    Netlink,
    /// Loop device `N`'s node, open as the device ([`crate::loopdev`]).
    Loop(u32),
    /// `/dev/loop-control`'s node, open as the device.
    LoopControl,
    /// An `O_PATH` descriptor: it names a file, which is not open to
    /// read, write or act on ([`refuses_path`]).
    Path,
    /// A POSIX message queue's descriptor, by its number
    /// ([`crate::mqueue`]).
    Mq(u32),
    /// A filesystem context of the new mount API (`fsopen`, `fspick`),
    /// by its number ([`crate::mountapi`]).
    FsContext(u32),
    /// A detached mount tree (`fsmount`, `open_tree`), by its number: an
    /// `O_PATH` descriptor ([`crate::mountapi`]).
    Detached(u32),
    /// A namespace (`/proc/<pid>/ns/<kind>` opened), by its number
    /// ([`crate::nsfd`]).
    Ns(u32),
    /// An inotify instance, by its number ([`crate::inotify`]).
    Inotify(u32),
    /// A Landlock ruleset, by its number ([`crate::landlock`]).
    Landlock(u32),
    /// fwe's GPU device, open, by its number ([`crate::vulkan::device`]).
    Gpu(u32),
    /// A sync file ([`crate::syncfile`]).
    SyncFile,
    /// An interface's setting of the network namespace
    /// (`/proc/sys/net/ipv4/conf/<interface>/<key>`, or IPv6's), opened
    /// for writing: the interface's index (`all` and `default` the
    /// highest two), and the key's in [`crate::sysctl`]'s table of them.
    NetConf { index: u32, key: u8 },
    /// An `O_PATH | O_NOFOLLOW` descriptor of a link of fwe's `/proc` (a
    /// stand-in, its origin's path the link's), which names the link.
    ProcLink,
    /// A process descriptor of host process `host` (for one of its threads,
    /// thread `tid`; 0 for the process), `PIDFD_NONBLOCK` if `nonblock`
    /// ([`crate::pidfd`]).
    Pid { host: i32, tid: i32, nonblock: bool },
    /// `/proc/self/mem`: the process's memory, by address
    /// ([`crate::procmem`]).
    Mem,
    /// `/proc/<pid>/mem` of another process: tracee `id`'s memory (a
    /// thread's tid, or a process's host pid, as ptrace names tracees).
    RemoteMem { id: i32 },
    /// `/proc/self/pagemap`: an entry per page of the process's memory
    /// ([`crate::procmem`]).
    Pagemap,
    /// An ICMP datagram ("ping") socket whose host receives come with the
    /// IP header, which Linux's do not ([`crate::net`]).
    Ping,
    /// A file of fwe's file store, by its description's number
    /// ([`crate::filestore::desc`]).
    Store(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    /// The file, to tell a record from a reused descriptor number.
    dev: u64,
    ino: u64,
    origin: Option<Origin>,
    mark: Option<Mark>,
    /// For a socket made in a network namespace of fwe's, that namespace.
    net: Option<Net>,
    /// The flags the guest opened it with (Linux's), less `O_DIRECT` and
    /// `O_NOATIME` as `F_SETFL` changed them since: what Linux keeps of
    /// them, `F_GETFL` reports ([`status_flags`]).
    open: Option<u64>,
    /// The open file description, by a number no other description of any
    /// fwe process of the user's has ([`fresh_open`]): what a mapping
    /// records of it ([`open_file`]).
    file: u64,
}

/// A number for a new open file description, which no other has: one
/// count of the process store's, shared by every fwe process of the user.
pub fn fresh_open() -> u64 {
    crate::procstore::count(crate::procstore::Count::OpenFiles)
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1
}

/// The open file description `fd` is, by its number ([`Record::file`]):
/// the one its record has, or, for a descriptor fwe has none of (one the
/// process started with, one a process of the host's sent), a record
/// made for it now ([`adopt`]).
pub fn open_file(fd: i32) -> u64 {
    if let Some(rec) = record(fd) {
        return rec.file;
    }
    adopt(fd)
}

/// Give `fd`, which has no record, one: the description of another
/// descriptor this process has of the same regular file, if it is the
/// same open file ([`crate::host::same_open_file`]), else a new one. Its
/// number is the description's ([`open_file`]); 0 for a descriptor that
/// is not open.
fn adopt(fd: i32) -> u64 {
    match host_stat(fd) {
        Some(st) => adopt_as(fd, &st),
        None => 0,
    }
}

/// The host's `stat` of `fd`, if it is open.
fn host_stat(fd: i32) -> Option<libc::stat> {
    // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-parameter.
    (unsafe { libc::fstat(fd, &mut st) } == 0).then_some(st)
}

/// Whether a host file of `st` is one whose descriptions fwe tells apart
/// ([`open_file`]): one that can be mapped (a regular file, a device) or
/// a directory, as `kcmp` compares them.
fn mappable(st: &libc::stat) -> bool {
    let kind = st.st_mode & libc::S_IFMT;
    matches!(kind, libc::S_IFREG | libc::S_IFDIR | libc::S_IFCHR | libc::S_IFBLK)
}

/// The description of a descriptor other than `fd` of `r` that `fd`, of
/// the file `dev`, `ino`, is the same open file as, if it is a regular
/// file or a directory and there is one.
fn same_as_held(r: &BTreeMap<i32, Record>, fd: i32, (dev, ino): (u64, u64)) -> Option<u64> {
    let kind = host_stat(fd).map(|st| st.st_mode & libc::S_IFMT);
    if !matches!(kind, Some(libc::S_IFREG | libc::S_IFDIR)) {
        return None;
    }
    r.iter()
        .filter(|(o, rec)| **o != fd && (rec.dev, rec.ino) == (dev, ino))
        .filter(|(o, _)| identity(**o) == Some((dev, ino)))
        .find(|(o, _)| crate::host::same_open_file(fd, **o))
        .map(|(_, rec)| rec.file)
}

/// [`adopt`] of `fd`, whose host `stat` is `st`.
fn adopt_as(fd: i32, st: &libc::stat) -> u64 {
    let (dev, ino) = (crate::host::dev_of(st), st.st_ino as u64);
    let mut r = records();
    let file = same_as_held(&r, fd, (dev, ino)).unwrap_or_else(fresh_open);
    let rec = Record { dev, ino, origin: None, mark: None, net: None, open: None, file };
    insert(&mut r, fd, rec);
    drop(r);
    remember_identity(fd, (dev, ino));
    file
}

/// Give each descriptor of `fds` that can be mapped and has no record one
/// ([`adopt`]): of those the process started with, before the guest runs,
/// so that two that are the same open file are told as one; or of those
/// a process of the host's sent, as they arrive.
pub fn adopt_all(fds: &[i32]) {
    for &fd in fds {
        if record(fd).is_none()
            && let Some(st) = host_stat(fd).filter(mappable)
        {
            adopt_as(fd, &st);
        }
    }
    published();
}

/// The network namespace a socket was made in, which it stays in
/// ([`crate::netns`]).
#[derive(Clone)]
pub struct Net(pub std::sync::Arc<crate::shared::Record<crate::ns::Net>>);

impl PartialEq for Net {
    fn eq(&self, other: &Net) -> bool {
        self.0.dir() == other.0.dir()
    }
}

impl Eq for Net {}

impl std::fmt::Debug for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Net({})", String::from_utf8_lossy(self.0.dir()))
    }
}

pub(crate) static RECORDS: Mutex<BTreeMap<i32, Record>> = Mutex::new(BTreeMap::new());

/// How many records are of files in a cgroup filesystem, so that a write
/// checks for one only while there are any ([`cgroup_file`]).
static CGROUP_FILES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many records are of files of a mount whose access times fwe keeps
/// itself (`noatime`, `nodiratime` or `strictatime`), so that a read looks
/// for one only while there are any ([`atime_files`]).
static ATIME_FILES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many records are of files in a tmpfs, so that `fstat` looks for
/// one only while there are any ([`tmpfs_mount`]).
static TMPFS_FILES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn count(rec: Option<&Record>, up: bool) {
    use crate::mounts::ms;
    use std::sync::atomic::Ordering::SeqCst;
    let Some(o) = rec.and_then(|r| r.origin.as_ref()) else { return };
    let bump = |c: &std::sync::atomic::AtomicUsize| {
        if up {
            c.fetch_add(1, SeqCst);
        } else {
            c.fetch_sub(1, SeqCst);
        }
    };
    if o.fstype == FsType::Cgroup2 {
        bump(&CGROUP_FILES);
    }
    if o.fstype == FsType::Tmpfs {
        bump(&TMPFS_FILES);
    }
    if o.flags & (ms::NOATIME | ms::NODIRATIME | ms::STRICTATIME) != 0 {
        bump(&ATIME_FILES);
    }
}

/// Whether a file opened through mount `id` is open here.
pub fn open_in(id: u32) -> bool {
    records().values().any(|r| r.origin.as_ref().is_some_and(|o| o.mount == id))
}

/// Whether any recorded file is of a mount whose access times fwe keeps
/// ([`crate::atime`]).
pub fn atime_files() -> bool {
    ATIME_FILES.load(std::sync::atomic::Ordering::SeqCst) > 0
}

/// The network namespaces this process's sockets are in (records'
/// directories), with how many records name each: a namespace a socket is
/// in lasts while it does, as Linux's sockets hold theirs.
static NET_HELD: crate::firstlock::Mutex<BTreeMap<Vec<u8>, usize>> =
    crate::firstlock::Mutex::new(BTreeMap::new());

/// A namespace came to be held by a socket, or stopped being: the
/// process's record shows it at the call's end ([`published`]).
static NET_HELD_CHANGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Count record `rec` in [`NET_HELD`], or out of it (`up` false).
fn hold_net(rec: Option<&Record>, up: bool) {
    let Some(net) = rec.and_then(|r| r.net.as_ref()) else { return };
    let mut h = NET_HELD.lock().unwrap_or_else(|e| e.into_inner());
    let dir = net.0.dir();
    let n = h.get(dir).copied().unwrap_or(0);
    let now = if up { n + 1 } else { n.saturating_sub(1) };
    if now == 0 {
        h.remove(dir);
    } else {
        h.insert(dir.to_vec(), now);
    }
    if (n == 0) != (now == 0) {
        NET_HELD_CHANGED.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Show in the process's record the namespaces its sockets hold, if they
/// changed ([`crate::threadfs::publish_held`]); called with no record
/// locked.
fn published() {
    if NET_HELD_CHANGED.load(std::sync::atomic::Ordering::SeqCst) {
        crate::threadfs::publish_held();
    }
}

/// The namespaces this process's sockets hold, as the process's record is
/// about to show them: no change is left to show.
pub(crate) fn take_held_nets() -> Vec<Vec<u8>> {
    // (A table never taken holds none, and has not changed.)
    if !NET_HELD.taken() {
        return Vec::new();
    }
    take_nets()
}

/// [`take_held_nets`], of a table taken.
#[inline(never)]
fn take_nets() -> Vec<Vec<u8>> {
    let h = NET_HELD.lock().unwrap_or_else(|e| e.into_inner());
    NET_HELD_CHANGED.store(false, std::sync::atomic::Ordering::SeqCst);
    h.keys().cloned().collect()
}

fn insert(r: &mut BTreeMap<i32, Record>, fd: i32, rec: Record) {
    // A mark however it came: made here, duplicated, or inherited through
    // a VM fork or a re-execution ([`load`]).
    if rec.mark.is_some() {
        MARKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    if rec.mark == Some(Mark::Ping) {
        PINGS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    if rec.net.is_some() {
        NETS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    forget_identity(fd);
    count(Some(&rec), true);
    hold_net(Some(&rec), true);
    let old = r.insert(fd, rec);
    count(old.as_ref(), false);
    hold_net(old.as_ref(), false);
}

fn take(r: &mut BTreeMap<i32, Record>, fd: i32) {
    forget_identity(fd);
    let old = r.remove(&fd);
    count(old.as_ref(), false);
    hold_net(old.as_ref(), false);
}

/// The tmpfs mount `fd` was opened in, if it is the file of host identity
/// `dev`, `ino` opened in one.
pub fn tmpfs_mount(fd: i32, dev: u64, ino: u64) -> Option<u32> {
    if TMPFS_FILES.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        return None;
    }
    let r = records();
    let rec = r.get(&fd).filter(|rec| (rec.dev, rec.ino) == (dev, ino))?;
    rec.origin.as_ref().filter(|o| o.fstype == FsType::Tmpfs).map(|o| o.mount)
}

/// Whether `fd` is a file in a cgroup filesystem (which a write acts on,
/// see [`crate::cgroupfs`]): its cgroup and name, if so.
pub fn cgroup_file(fd: i32) -> Option<(Vec<u8>, Vec<u8>)> {
    if CGROUP_FILES.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        return None;
    }
    let o = origin(fd)?;
    if o.fstype != FsType::Cgroup2 {
        return None;
    }
    crate::cgroupfs::file_of(fd)
}

fn records() -> std::sync::MutexGuard<'static, BTreeMap<i32, Record>> {
    RECORDS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The host identity (device, inode) of the file `fd` names. Within one
/// system call ([`Call`]) a descriptor names the file it named when the
/// call first asked, as Linux holds a call's files for its length: the
/// host is asked once, and again only once fwe changes what it knows of
/// `fd` ([`insert`], [`take`]).
fn identity(fd: i32) -> Option<(u64, u64)> {
    let (depth, seq) = CALL.get();
    let slot = fd as usize % SEEN_SLOTS;
    if depth > 0
        && let (s, f, dev, ino) = SEEN.with(|m| m.get()[slot])
        && (s, f) == (seq, fd)
    {
        return Some((dev, ino));
    }
    // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-parameter.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return None;
    }
    let id = (crate::host::dev_of(&st), st.st_ino as u64);
    if depth > 0 {
        SEEN.with(|m| {
            let mut all = m.get();
            all[slot] = (seq, fd, id.0, id.1);
            m.set(all);
        });
    }
    Some(id)
}

/// The host identity of the file `fd` names now, asked of the host: what
/// a record of it is made with (fwe might have put another file there in
/// this call).
fn identity_now(fd: i32) -> Option<(u64, u64)> {
    forget_identity(fd);
    identity(fd)
}

/// How many descriptors' identities one call keeps ([`identity`]).
const SEEN_SLOTS: usize = 4;

thread_local! {
    /// This thread's system call: how deeply it is in one, and a number
    /// that changes as each begins and ends.
    static CALL: std::cell::Cell<(u32, u64)> = const { std::cell::Cell::new((0, 0)) };
    /// Identities asked of the host in this thread's call: (call number,
    /// descriptor, device, inode), by descriptor.
    static SEEN: std::cell::Cell<[(u64, i32, u64, u64); SEEN_SLOTS]> =
        const { std::cell::Cell::new([(0, -1, 0, 0); SEEN_SLOTS]) };
}

/// A system call of the guest's, for its length ([`identity`]).
pub struct Call(());

impl Call {
    pub fn begin() -> Call {
        let (depth, seq) = CALL.get();
        CALL.set((depth + 1, seq + 1));
        Call(())
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        let (depth, seq) = CALL.get();
        CALL.set((depth - 1, seq + 1));
    }
}

/// This thread's call found `fd` to name the file `id` (as it opened it).
fn remember_identity(fd: i32, id: (u64, u64)) {
    let (depth, seq) = CALL.get();
    if depth > 0 {
        let slot = fd as usize % SEEN_SLOTS;
        SEEN.with(|m| {
            let mut all = m.get();
            all[slot] = (seq, fd, id.0, id.1);
            m.set(all);
        });
    }
}

/// What this thread's call knows of `fd`'s identity is forgotten.
fn forget_identity(fd: i32) {
    let slot = fd as usize % SEEN_SLOTS;
    SEEN.with(|m| {
        let mut all = m.get();
        if all[slot].1 == fd {
            all[slot] = (0, -1, 0, 0);
            m.set(all);
        }
    });
}

/// The record of `fd`, if fwe made one and `fd` still names that file.
fn record(fd: i32) -> Option<Record> {
    let r = records().get(&fd).cloned()?;
    if identity(fd) == Some((r.dev, r.ino)) { Some(r) } else { None }
}

/// Record that `fd` was opened at `ns_path` in a mount with `flags` and
/// `fstype`.
pub fn opened(
    fd: i32,
    ns_path: Vec<u8>,
    mount: u32,
    flags: u64,
    fstype: FsType,
    ovl: Option<std::sync::Arc<crate::overlay::Layers>>,
) {
    let Some(id) = identity_now(fd) else { return };
    opened_as(fd, id, ns_path, mount, flags, fstype, ovl);
}

/// [`opened`], for a descriptor whose file (`dev`, `ino`) the caller has
/// looked at already.
pub fn opened_as(
    fd: i32,
    (dev, ino): (u64, u64),
    ns_path: Vec<u8>,
    mount: u32,
    flags: u64,
    fstype: FsType,
    ovl: Option<std::sync::Arc<crate::overlay::Layers>>,
) {
    let origin = Some(Origin { mount, flags, fstype, ns_path, ovl, stand_in: None });
    let mut r = records();
    let had = kept(&r, fd, dev, ino);
    let (mark, net, open, file) =
        had.map_or((None, None, None, None), |rec| (rec.mark, rec.net, rec.open, Some(rec.file)));
    let file = file.unwrap_or_else(fresh_open);
    insert(&mut r, fd, Record { dev, ino, origin, mark, net, open, file });
    // What the call knows of it now (a mark the open adds asks no more).
    remember_identity(fd, (dev, ino));
}

/// The record of `fd` that is of the file `dev`, `ino`, which a new
/// origin or mark of the same descriptor adds to (a device's node is
/// marked as the device and records where it was opened).
fn kept(r: &BTreeMap<i32, Record>, fd: i32, dev: u64, ino: u64) -> Option<Record> {
    r.get(&fd).filter(|rec| (rec.dev, rec.ino) == (dev, ino)).cloned()
}

/// How many stand-in descriptors were made ([`set_stand_in`]), so that a
/// path lookup looks for one only once there are any.
static STAND_INS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// `fd` is a stand-in for the file at host path `host` (see
/// [`Origin::stand_in`]), its origin recorded already.
pub fn set_stand_in(fd: i32, host: Vec<u8>) {
    let mut r = records();
    if let Some(o) = r.get_mut(&fd).and_then(|rec| rec.origin.as_mut()) {
        STAND_INS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        o.stand_in = Some(host);
    }
}

/// The host path of the file stand-in descriptor `fd` names, if it is one.
pub fn stand_in(fd: i32) -> Option<Vec<u8>> {
    if STAND_INS.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        return None;
    }
    origin(fd)?.stand_in
}

/// How many marks were ever recorded, so that a call looks for one only
/// once there have been any.
static MARKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many ping sockets were ever marked ([`Mark::Ping`]), so that a
/// receive looks for one only once there have been any.
static PINGS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether descriptor `fd` is a ping socket whose receives fwe strips of
/// the IP header ([`Mark::Ping`]).
pub fn is_ping(fd: i32) -> bool {
    PINGS.load(std::sync::atomic::Ordering::SeqCst) > 0
        && marked_if(fd, |m| *m == Mark::Ping).is_some()
}

/// Whether any descriptor was ever marked (so a write need not look).
pub fn any_marks() -> bool {
    MARKS.load(std::sync::atomic::Ordering::SeqCst) > 0
}

/// Whether system call `nr` (arguments `a`) names an `O_PATH` descriptor
/// where Linux needs one open for I/O (it then fails with `EBADF`): reads
/// and writes, requests, mappings, changes through the descriptor, syncs,
/// locks, seeks, listings, extended attributes, socket calls, and every
/// `fcntl` but those that duplicate it or read or set its descriptor flags.
pub fn refuses_path(nr: u64, a: &[u64; 6]) -> bool {
    use fwe_abi::{fcntl, mman, nr as n};
    if !any_marks() {
        return false;
    }
    let path = |fd: u64| is_path(fd as i32);
    match nr {
        n::READ
        | n::READV
        | n::PREAD64
        | n::PREADV
        | n::PREADV2
        | n::WRITE
        | n::WRITEV
        | n::PWRITE64
        | n::PWRITEV
        | n::PWRITEV2
        | n::IOCTL
        | n::FCHMOD
        | n::FCHOWN
        | n::FSYNC
        | n::FDATASYNC
        | n::FTRUNCATE
        | n::FALLOCATE
        | n::FLOCK
        | n::LSEEK
        | n::GETDENTS64
        | n::FADVISE64
        | n::FSETXATTR
        | n::FGETXATTR
        | n::FLISTXATTR
        | n::FREMOVEXATTR
        | n::SYNC_FILE_RANGE
        | n::SYNCFS
        | n::READAHEAD
        | n::VMSPLICE
        | n::ACCEPT
        | n::ACCEPT4
        | n::BIND
        | n::CONNECT
        | n::LISTEN
        | n::GETSOCKNAME
        | n::GETPEERNAME
        | n::SETSOCKOPT
        | n::GETSOCKOPT
        | n::SHUTDOWN
        | n::SENDTO
        | n::RECVFROM
        | n::SENDMSG
        | n::RECVMSG
        | n::SENDMMSG
        | n::RECVMMSG => path(a[0]),
        n::SPLICE | n::COPY_FILE_RANGE => path(a[0]) || path(a[2]),
        n::EPOLL_CTL => path(a[0]) || path(a[2]),
        n::TEE | n::SENDFILE => path(a[0]) || path(a[1]),
        n::MMAP => a[3] & mman::MAP_ANONYMOUS == 0 && path(a[4]),
        n::FCNTL => {
            !matches!(
                a[1],
                fcntl::F_DUPFD
                    | fcntl::F_DUPFD_CLOEXEC
                    | fcntl::F_GETFD
                    | fcntl::F_SETFD
                    | fcntl::F_GETFL
            ) && path(a[0])
        }
        _ => false,
    }
}

/// Record `fd` as a file opened in mount `mount` of a detached tree, with
/// `flags` and `fstype` (a file reopened through the tree's descriptor, as
/// `/proc/self/exe` of a program run through one): an ordinary open file
/// there, not the tree's own descriptor.
pub fn opened_in_tree(fd: i32, mount: u32, flags: u64, fstype: FsType) {
    let Some((dev, ino)) = identity_now(fd) else { return };
    let origin =
        Some(Origin { mount, flags, fstype, ns_path: Vec::new(), ovl: None, stand_in: None });
    let file = fresh_open();
    let rec = Record { dev, ino, origin, mark: None, net: None, open: None, file };
    insert(&mut records(), fd, rec);
}

/// The guest opened `fd` with `flags` (Linux's open flags): noted on the
/// record its open made, or on a new one.
pub fn open_flags(fd: i32, flags: u64) {
    let mut r = records();
    if let Some(rec) = r.get_mut(&fd) {
        rec.open = Some(flags);
        return;
    }
    let Some((dev, ino)) = identity_now(fd) else { return };
    let (open, file) = (Some(flags), fresh_open());
    insert(&mut r, fd, Record { dev, ino, origin: None, mark: None, net: None, open, file });
}

/// `F_SETFL` gave `fd` status flags `flags` (Linux's): of those its record
/// keeps, `O_DIRECT` and `O_NOATIME` change (the host keeps neither).
pub fn status_set(fd: i32, flags: u64) {
    use fwe_abi::fcntl::{O_DIRECT, O_NOATIME};
    let mut r = records();
    if let Some(rec) = r.get_mut(&fd)
        && let Some(open) = rec.open.as_mut()
    {
        *open = *open & !(O_DIRECT | O_NOATIME) | flags & (O_DIRECT | O_NOATIME);
    }
}

/// Descriptor `fd`'s file status flags as Linux reports them (`F_GETFL`,
/// `/proc/<pid>/fdinfo`), `host` being the host's `F_GETFL`: for a
/// descriptor the guest opened, the flags it opened it with that Linux
/// keeps (not `O_CREAT`, `O_EXCL`, `O_NOCTTY`, `O_TRUNC` or `O_CLOEXEC`;
/// of an `O_PATH` descriptor, only `O_DIRECTORY` and `O_NOFOLLOW` beside
/// it), with `O_LARGEFILE` and the append, non-blocking and asynchronous
/// modes as they are now; for the others, what Linux gives each kind:
/// `O_LARGEFILE` only where an `open` (or `memfd_create`) made it, not on
/// a pipe or a socket, and the anonymous files' access modes (epoll,
/// eventfd, signalfd, timerfd and process descriptors read-write,
/// inotify read-only).
pub fn status_flags(fd: i32, host: libc::c_int) -> u64 {
    use fwe_abi::fcntl::*;
    let status = crate::host::status_flags_to_linux(host);
    let nonblock = status & O_NONBLOCK;
    if let Some(nb) = crate::specialfd::timer_nonblock(fd) {
        return O_RDWR | if nb { O_NONBLOCK } else { 0 };
    }
    if let Some(t) = crate::pidfd::of(fd) {
        return O_RDWR | if t.nonblock { O_NONBLOCK } else { 0 };
    }
    if crate::specialfd::eventfd_writes(fd).is_some()
        || crate::signalfd::is_signalfd(fd)
        || epoll_set(fd)
    {
        return O_RDWR | nonblock;
    }
    if crate::inotify::instance_of(fd).is_some() {
        return O_RDONLY | nonblock;
    }
    let rec = record(fd);
    if let Some(open) = rec.as_ref().and_then(|r| r.open) {
        if open & O_PATH != 0 {
            return open & (O_PATH | O_DIRECTORY | O_NOFOLLOW);
        }
        // Non-blocking for fwe's sake, not the guest's ([`crate::nonblock`]).
        let status = if open & O_NONBLOCK == 0 && crate::nonblock::held(fd) {
            status & !O_NONBLOCK
        } else {
            status
        };
        let now = O_APPEND | O_NONBLOCK | O_ASYNC;
        let gone = O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_CLOEXEC;
        return open & !(gone | now) | status & now | O_LARGEFILE;
    }
    if rec.is_some_and(|r| r.mark == Some(Mark::Path)) {
        return O_PATH;
    }
    // SAFETY: an all-zero stat is a valid out-parameter.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let kind = if unsafe { libc::fstat(fd, &mut st) } == 0 { st.st_mode & libc::S_IFMT } else { 0 };
    let made_otherwise = kind == libc::S_IFSOCK || kind == libc::S_IFIFO && origin(fd).is_none();
    if made_otherwise { status } else { status | O_LARGEFILE }
}

/// Whether `fd` is an epoll set (a kqueue, on macOS).
fn epoll_set(fd: i32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let _ = fd;
        false
    }
    #[cfg(not(target_os = "linux"))]
    crate::epoll::is_epoll(fd)
}

/// The namespace paths descriptors were opened at, each made `moved(path)`
/// (the namespace's mounts moved by `pivot_root`).
pub fn rebase(moved: impl Fn(&[u8]) -> Vec<u8>) {
    for rec in records().values_mut() {
        if let Some(o) = rec.origin.as_mut()
            && !o.ns_path.is_empty()
        {
            o.ns_path = moved(&o.ns_path);
        }
    }
}

/// Mark `fd` as standing in for another kind of file.
pub fn mark(fd: i32, mark: Mark) {
    let Some((dev, ino)) = identity_now(fd) else { return };
    mark_as(fd, (dev, ino), mark);
}

/// [`mark`] of a descriptor this call has just opened, whose file its
/// open looked at ([`opened_as`]).
pub fn mark_opened(fd: i32, mark: Mark) {
    let Some(id) = identity(fd) else { return };
    mark_as(fd, id, mark);
}

fn mark_as(fd: i32, (dev, ino): (u64, u64), mark: Mark) {
    let mut r = records();
    let had = kept(&r, fd, dev, ino);
    let (origin, net, open, file) =
        had.map_or((None, None, None, None), |rec| (rec.origin, rec.net, rec.open, Some(rec.file)));
    let file = file.unwrap_or_else(fresh_open);
    insert(&mut r, fd, Record { dev, ino, origin, mark: Some(mark), net, open, file });
}

/// How many sockets were ever pinned to a network namespace of fwe's, so
/// that a socket call looks for one only once there have been any.
static NETS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Socket `fd` belongs to network namespace `net` (`None`: the initial
/// one).
pub fn pin_net(fd: i32, net: Option<std::sync::Arc<crate::shared::Record<crate::ns::Net>>>) {
    if net.is_none() && NETS.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        return;
    }
    let Some((dev, ino)) = identity_now(fd) else { return };
    let mut r = records();
    let had = kept(&r, fd, dev, ino);
    let (origin, mark, open, file) = had
        .map_or((None, None, None, None), |rec| (rec.origin, rec.mark, rec.open, Some(rec.file)));
    let file = file.unwrap_or_else(fresh_open);
    insert(&mut r, fd, Record { dev, ino, origin, mark, net: net.map(Net), open, file });
    drop(r);
    published();
}

/// The network namespace of fwe's socket `fd` belongs to (`None`: the
/// initial one).
pub fn net_of(fd: i32) -> Option<std::sync::Arc<crate::shared::Record<crate::ns::Net>>> {
    if NETS.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        return None;
    }
    record(fd)?.net.map(|n| n.0)
}

/// Where `fd` was opened, if fwe recorded it.
pub fn origin(fd: i32) -> Option<Origin> {
    record(fd)?.origin
}

/// Whether `fd` is an `O_PATH` descriptor (a detached mount's is one).
pub fn is_path(fd: i32) -> bool {
    any_marks()
        && match marked_if(fd, |m| {
            matches!(m, Mark::Path | Mark::Detached(_) | Mark::ProcLink | Mark::Store(_))
        }) {
            Some(Mark::Path | Mark::Detached(_) | Mark::ProcLink) => true,
            // A file of fwe's store opened `O_PATH`.
            Some(Mark::Store(_)) => crate::filestore::desc::is_path(fd),
            _ => false,
        }
}

/// The namespace path of the `/proc` link `fd` names, if it is an
/// `O_PATH | O_NOFOLLOW` descriptor of one ([`Mark::ProcLink`]).
pub fn proc_link(fd: i32) -> Option<Vec<u8>> {
    if !any_marks() || marked_if(fd, |m| *m == Mark::ProcLink).is_none() {
        return None;
    }
    origin(fd).map(|o| o.ns_path)
}

/// What `fd` stands in for, if anything.
pub fn marked(fd: i32) -> Option<Mark> {
    marked_if(fd, |_| true)
}

/// What `fd` stands in for, if it is a mark `wanted` takes: one of
/// another kind asks the host nothing.
pub fn marked_if(fd: i32, wanted: impl Fn(&Mark) -> bool) -> Option<Mark> {
    if !any_marks() {
        return None;
    }
    // The mark first: most records have none, and the check that `fd`
    // still names the file asks the host.
    let (mark, dev, ino) = {
        let r = records();
        let rec = r.get(&fd)?;
        (rec.mark.filter(|m| wanted(m))?, rec.dev, rec.ino)
    };
    (identity(fd) == Some((dev, ino))).then_some(mark)
}

/// Every marked descriptor, with its mark (whether or not it is still
/// open).
pub fn marks() -> Vec<(i32, Mark)> {
    if !any_marks() {
        return Vec::new();
    }
    records().iter().filter_map(|(&fd, r)| Some((fd, r.mark?))).collect()
}

/// `fd` was closed.
pub fn closed(fd: i32) {
    crate::nonblock::forget(fd);
    take(&mut records(), fd);
    published();
    crate::overlay::closed(fd);
    crate::fdstate::closed(fd);
    crate::procfile::closed(fd);
}

/// Whether a descriptor of this process other than `fd` is open on the
/// file `fd` is (as a `dup` of it would be).
pub fn shared_elsewhere(fd: i32) -> bool {
    // An inet socket has no identity the host reports (every one is 0:0),
    // and a descriptor of fwe's store stands on the host's `/dev/null`, as
    // all its others do: a bound socket's and a store descriptor's
    // duplicates carry its mark.
    if let Some(m @ (Mark::NetBound { .. } | Mark::Store(_))) =
        marked_if(fd, |m| matches!(m, Mark::NetBound { .. } | Mark::Store(_)))
    {
        let others: Vec<i32> = records()
            .iter()
            .filter(|(o, r)| **o != fd && r.mark == Some(m))
            .map(|(o, _)| *o)
            .collect();
        // SAFETY: F_GETFD only queries the descriptor.
        return others.into_iter().any(|o| unsafe { libc::fcntl(o, libc::F_GETFD) } >= 0);
    }
    let Some(id) = identity(fd) else { return false };
    crate::fdtable::open_fds().into_iter().any(|o| o != fd && identity(o) == Some(id))
}

/// Forget the records of descriptors that are not open, in a new process
/// that took over another's (those closed on exec), so that one never
/// lends its record to a later descriptor at its number.
pub fn forget_closed() {
    let mut r = records();
    // SAFETY: F_GETFD only queries the descriptor.
    let gone: Vec<i32> =
        r.keys().copied().filter(|&fd| unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0).collect();
    for fd in gone {
        take(&mut r, fd);
    }
    drop(r);
    published();
}

/// `new` is a duplicate of `old`.
pub fn duplicated(old: i32, new: i32) {
    // Two descriptors name `old`'s description now: none is held
    // non-blocking for one's sake ([`crate::nonblock`]).
    crate::nonblock::settle(old);
    crate::nonblock::forget(new);
    crate::specialfd::duplicated(old, new);
    crate::epoll::duplicated(old, new);
    crate::fdstate::duplicated(old, new);
    crate::sockstate::duplicated(old, new);
    crate::procfile::duplicated(old, new);
    crate::synthdir::duplicated(old, new);
    // A file that can be mapped is one open file in both: one fwe has no
    // record of is given one to share ([`open_file`]).
    if !records().contains_key(&old)
        && let Some(st) = host_stat(old).filter(mappable)
    {
        adopt_as(old, &st);
    }
    let mut r = records();
    let mark = match r.get(&old).cloned() {
        Some(rec) => {
            let mark = rec.mark;
            insert(&mut r, new, rec);
            mark
        }
        None => {
            take(&mut r, new);
            None
        }
    };
    drop(r);
    published();
    // One more descriptor of a message queue or a file of fwe's store: its
    // holders count it.
    match mark {
        Some(Mark::Mq(_)) => crate::mqueue::sync_holdings(&[]),
        Some(Mark::Store(_)) => crate::filestore::desc::sync(&[]),
        _ => {}
    }
}

/// `new` is a new open file description of the file `old` is open on (a
/// reopen through `/proc/self/fd/N`): what describes the file (where it
/// was opened, the device its node is, a synthesized directory or file of
/// fwe's) is `new`'s too; what describes `old`'s description (`O_PATH`,
/// its open flags, its owner, an epoll set's or eventfd's state) is not.
pub fn reopened(old: i32, new: i32) {
    crate::nonblock::forget(new);
    crate::procfile::duplicated(old, new);
    crate::synthdir::duplicated(old, new);
    let mut r = records();
    let mark = match r.get(&old).cloned() {
        Some(rec) => {
            let mark = rec.mark.filter(|m| !matches!(m, Mark::Path));
            let file = fresh_open();
            insert(&mut r, new, Record { mark, net: None, open: None, file, ..rec });
            mark
        }
        None => {
            take(&mut r, new);
            None
        }
    };
    drop(r);
    published();
    // One more descriptor of a message queue: its holders count it.
    if let Some(Mark::Mq(_)) = mark {
        crate::mqueue::sync_holdings(&[]);
    }
}

/// Write `origin` (or its absence).
fn encode_origin(e: &mut Enc, origin: Option<&Origin>) {
    let Some(o) = origin else {
        e.bool(false);
        return;
    };
    e.bool(true);
    e.u32(o.mount);
    e.u64(o.flags);
    e.u32(o.fstype as u32);
    e.bytes(&o.ns_path);
    e.bool(o.ovl.is_some());
    if let Some(l) = &o.ovl {
        l.encode(e);
    }
    e.bool(o.stand_in.is_some());
    e.bytes(o.stand_in.as_deref().unwrap_or_default());
}

/// What [`encode_origin`] wrote.
fn decode_origin(d: &mut Dec) -> Option<Origin> {
    if !d.bool() {
        return None;
    }
    let mount = d.u32();
    let (flags, fstype, ns_path) = (d.u64(), FsType::from_code(d.u32()), d.bytes());
    let ovl = d.bool().then(|| std::sync::Arc::new(crate::overlay::Layers::decode(d)));
    let (some, path) = (d.bool(), d.bytes());
    let stand_in = some.then_some(path);
    if stand_in.is_some() {
        STAND_INS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    Some(Origin { mount, flags, fstype, ns_path, ovl, stand_in })
}

/// What a file's record takes to a process it is sent to (`SCM_RIGHTS`,
/// [`crate::scm`]): where it was opened (the overlay whose file it is,
/// the mount's flags and type, its path), whether it is an `O_PATH`
/// descriptor, its open flags, and what it is where its mark says so of
/// the file itself ([`carried`]: a DRM node's open, a sync file,
/// `/dev/full`). A Linux file keeps these wherever it goes; the host
/// descriptor alone is only the file of one layer (a node file, a pipe).
#[cfg(not(target_os = "linux"))]
pub(crate) fn export(fd: i32) -> Option<crate::scm::Export> {
    let rec = match record(fd) {
        Some(rec) => rec,
        None => {
            adopt_as(fd, &host_stat(fd).filter(mappable)?);
            record(fd)?
        }
    };
    let path = rec.mark == Some(Mark::Path);
    let carried = rec.mark.and_then(carried);
    // A file that can be mapped takes its description's number along, so
    // that the process it goes to maps it as the same open file.
    if rec.origin.is_none()
        && !path
        && carried.is_none()
        && !host_stat(fd).is_some_and(|st| mappable(&st))
    {
        return None;
    }
    let mut e = Enc::new();
    encode_origin(&mut e, rec.origin.as_ref());
    e.bool(path);
    e.bool(rec.open.is_some());
    e.u64(rec.open.unwrap_or(0));
    e.u64(rec.file);
    encode_carried(carried, &mut e);
    Some(crate::scm::Export {
        kind: crate::scm::kind::FILE,
        state: e.into_bytes(),
        companions: Vec::new(),
        placeholder: false,
    })
}

/// The marks that say what a file is, which a process it is sent to has
/// it be as well: a DRM node's open (its kind, authentication and magic
/// number: the same open; its buffer handles are its process's, so the
/// process it is sent to has none of them, [`crate::vulkan::drm`]), a
/// sync file and `/dev/full`: `mark`, if it is one of them.
#[cfg(not(target_os = "linux"))]
fn carried(mark: Mark) -> Option<Mark> {
    matches!(mark, Mark::Drm(_) | Mark::SyncFile | Mark::DevFull).then_some(mark)
}

/// A [`carried`] mark, or none, into `e`.
#[cfg(not(target_os = "linux"))]
fn encode_carried(mark: Option<Mark>, e: &mut Enc) {
    match mark {
        Some(Mark::Drm(o)) => {
            e.u8(1);
            e.bool(o.kind == crate::vulkan::drm::Kind::Render);
            e.bool(o.authenticated);
            e.u32(o.magic);
        }
        Some(Mark::SyncFile) => e.u8(2),
        Some(Mark::DevFull) => e.u8(3),
        _ => e.u8(0),
    }
}

/// What [`encode_carried`] wrote.
#[cfg(not(target_os = "linux"))]
fn decode_carried(d: &mut Dec) -> Option<Mark> {
    match d.u8() {
        1 => Some(Mark::Drm(crate::vulkan::drm::Open {
            kind: if d.bool() {
                crate::vulkan::drm::Kind::Render
            } else {
                crate::vulkan::drm::Kind::Primary
            },
            authenticated: d.bool(),
            magic: d.u32(),
        })),
        2 => Some(Mark::SyncFile),
        3 => Some(Mark::DevFull),
        _ => None,
    }
}

/// Take what [`export`] sent for received descriptor `fd`, adding to the
/// mark of what stands for it, if one was taken (a file of fwe's store).
/// The mount it names is one of the sender's namespace's table, so the
/// file is left unplaced in this process's (mount id 0, which no mount
/// has): what needs its mount finds one of its overlay, or none.
#[cfg(not(target_os = "linux"))]
pub(crate) fn import(fd: i32, d: &mut Dec) -> bool {
    let origin = decode_origin(d).map(|o| Origin { mount: 0, ..o });
    let path = d.bool();
    let (some, open, sent) = (d.bool(), d.u64(), d.u64());
    let carried = decode_carried(d);
    let Some((dev, ino)) = identity_now(fd) else { return false };
    let mut r = records();
    let had = kept(&r, fd, dev, ino);
    let mark = had.as_ref().and_then(|h| h.mark).or(path.then_some(Mark::Path));
    let mark = mark.or(carried);
    let open = some.then_some(open).or(had.and_then(|h| h.open));
    // The description as the sender numbered it, unless this process has
    // it already under its own number (one of its descriptors is the same
    // open file), which its mappings of it carry.
    let file = same_as_held(&r, fd, (dev, ino)).unwrap_or(sent);
    insert(&mut r, fd, Record { dev, ino, origin, mark, net: None, open, file });
    true
}

/// Every record, for a process fwe re-executes or a VM fork child (one
/// whose descriptor does not survive is never trusted there).
pub fn save(e: &mut Enc) {
    let r = records();
    e.u64(r.len() as u64);
    for (fd, rec) in r.iter() {
        e.i32(*fd);
        e.u64(rec.dev);
        e.u64(rec.ino);
        encode_origin(e, rec.origin.as_ref());
        e.u8(match rec.mark {
            None => 0,
            Some(Mark::SeqPacket) => 1,
            Some(Mark::DevFull) => 2,
            Some(Mark::NetBound { .. }) => 3,
            Some(Mark::ProcMap { .. }) => 4,
            Some(Mark::OomScore { .. }) => 7,
            Some(Mark::Netlink) => 8,
            Some(Mark::Sysctl(_)) => 6,
            Some(Mark::Loop(_)) => 9,
            Some(Mark::LoopControl) => 10,
            Some(Mark::Path) => 11,
            Some(Mark::Mq(_)) => 12,
            Some(Mark::FsContext(_)) => 13,
            Some(Mark::Detached(_)) => 14,
            Some(Mark::Ns(_)) => 15,
            Some(Mark::Inotify(_)) => 16,
            Some(Mark::ProcLink) => 17,
            Some(Mark::TimerSlack { .. }) => 18,
            Some(Mark::Pid { .. }) => 19,
            Some(Mark::Mem) => 20,
            Some(Mark::Pagemap) => 21,
            Some(Mark::RemoteMem { .. }) => 22,
            Some(Mark::Comm { .. }) => 23,
            Some(Mark::UtsName { .. }) => 24,
            Some(Mark::Ping) => 25,
            Some(Mark::Store(_)) => 26,
            Some(Mark::Landlock(_)) => 27,
            Some(Mark::Gpu(_)) => 28,
            Some(Mark::NetConf { .. }) => 29,
            Some(Mark::Drm(_)) => 30,
            Some(Mark::SyncFile) => 31,
        });
        if let Some(Mark::Drm(o)) = rec.mark {
            e.bool(o.kind == crate::vulkan::drm::Kind::Render);
            e.bool(o.authenticated);
            e.u32(o.magic);
        }
        if let Some(Mark::Comm { tid }) = rec.mark {
            e.i32(tid);
        }
        if let Some(Mark::UtsName { domain }) = rec.mark {
            e.bool(domain);
        }
        if let Some(Mark::Pid { host, tid, nonblock }) = rec.mark {
            e.i32(host);
            e.i32(tid);
            e.bool(nonblock);
        }
        if let Some(Mark::TimerSlack { host }) = rec.mark {
            e.i32(host.get());
        }
        if let Some(Mark::RemoteMem { id }) = rec.mark {
            e.i32(id);
        }
        if let Some(
            Mark::FsContext(n)
            | Mark::Detached(n)
            | Mark::Ns(n)
            | Mark::Inotify(n)
            | Mark::Landlock(n)
            | Mark::Gpu(n)
            | Mark::Store(n)
            | Mark::Mq(n),
        ) = rec.mark
        {
            e.u32(n);
        }
        if let Some(Mark::Loop(n)) = rec.mark {
            e.u32(n);
        }
        if let Some(Mark::Sysctl(i)) = rec.mark {
            e.u8(i);
        }
        if let Some(Mark::NetConf { index, key }) = rec.mark {
            e.u32(index);
            e.u8(key);
        }
        if let Some(Mark::OomScore { host, legacy, privileged }) = rec.mark {
            e.i32(host.get());
            e.bool(legacy);
            e.bool(privileged);
        }
        if let Some(Mark::ProcMap { host, which, privileged, own }) = rec.mark {
            e.i32(host.get());
            e.u8(which);
            e.bool(privileged);
            e.u32(own);
        }
        if let Some(Mark::NetBound { port, any, key }) = rec.mark {
            e.u32(u32::from(port));
            e.bool(any);
            e.u8(key);
        }
        crate::shared::save_opt(e, &rec.net.as_ref().map(|n| n.0.clone()));
        e.bool(rec.open.is_some());
        e.u64(rec.open.unwrap_or(0));
        e.u64(rec.file);
    }
}

/// What [`save`] wrote, in the new process.
pub fn load(d: &mut Dec) {
    let n = d.count(22);
    let mut r = records();
    for _ in 0..n {
        let fd = d.i32();
        let (dev, ino) = (d.u64(), d.u64());
        let origin = decode_origin(d);
        let mark = match d.u8() {
            1 => Some(Mark::SeqPacket),
            2 => Some(Mark::DevFull),
            3 => Some(Mark::NetBound { port: d.u32() as u16, any: d.bool(), key: d.u8() }),
            4 => {
                let (host, which, privileged, own) = (d.host_pid(), d.u8(), d.bool(), d.u32());
                host.map(|host| Mark::ProcMap { host, which, privileged, own })
            }
            6 => Some(Mark::Sysctl(d.u8())),
            7 => {
                // (A pid that is not one marks the state bad.)
                let (host, legacy, privileged) = (d.host_pid(), d.bool(), d.bool());
                host.map(|host| Mark::OomScore { host, legacy, privileged })
            }
            8 => Some(Mark::Netlink),
            9 => Some(Mark::Loop(d.u32())),
            10 => Some(Mark::LoopControl),
            11 => Some(Mark::Path),
            12 => Some(Mark::Mq(d.u32())),
            13 => Some(Mark::FsContext(d.u32())),
            14 => Some(Mark::Detached(d.u32())),
            15 => Some(Mark::Ns(d.u32())),
            16 => Some(Mark::Inotify(d.u32())),
            17 => Some(Mark::ProcLink),
            18 => d.host_pid().map(|host| Mark::TimerSlack { host }),
            19 => Some(Mark::Pid { host: d.i32(), tid: d.i32(), nonblock: d.bool() }),
            20 => Some(Mark::Mem),
            21 => Some(Mark::Pagemap),
            22 => Some(Mark::RemoteMem { id: d.i32() }),
            23 => Some(Mark::Comm { tid: d.i32() }),
            24 => Some(Mark::UtsName { domain: d.bool() }),
            25 => Some(Mark::Ping),
            26 => Some(Mark::Store(d.u32())),
            27 => Some(Mark::Landlock(d.u32())),
            28 => Some(Mark::Gpu(crate::vulkan::device::restored(d.u32()))),
            29 => Some(Mark::NetConf { index: d.u32(), key: d.u8() }),
            31 => Some(Mark::SyncFile),
            30 => Some(Mark::Drm(crate::vulkan::drm::Open {
                kind: if d.bool() {
                    crate::vulkan::drm::Kind::Render
                } else {
                    crate::vulkan::drm::Kind::Primary
                },
                authenticated: d.bool(),
                magic: d.u32(),
            })),
            _ => None,
        };
        let net = crate::shared::load_opt(d).ok().flatten().map(Net);
        let (some, flags, file) = (d.bool(), d.u64(), d.u64());
        let open = some.then_some(flags);
        insert(&mut r, fd, Record { dev, ino, origin, mark, net, open, file });
    }
}

/// The result of system call `nr` on descriptor `a[0]`, with what the
/// host reports differently for a file that stands in for another kind
/// made as Linux reports it: a write to `/dev/full` fails with `ENOSPC`.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn linux_result(nr: u64, a: &[u64; 6], r: i64) -> i64 {
    use fwe_abi::{err, errno, nr as n};
    let writes = matches!(nr, n::WRITE | n::WRITEV | n::PWRITE64 | n::PWRITEV | n::PWRITEV2);
    if r >= 0
        && writes
        && MARKS.load(std::sync::atomic::Ordering::SeqCst) > 0
        && marked_if(a[0] as i32, |m| *m == Mark::DevFull).is_some()
    {
        return err(errno::ENOSPC);
    }
    r
}

/// This module's locks a fork holds ([`crate::forklock`]): threads take
/// them outside the kernel lock, and a fork child takes them.
pub(crate) fn fork_locks() -> Vec<&'static dyn crate::forklock::ForkLock> {
    vec![&NET_HELD]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    /// A file the test opened twice and once duplicated (each `dup` told
    /// to the records as the kernel tells them), and one of a file it did
    /// not open itself: the duplicate and the original are one open file,
    /// the second open another, and a description is numbered as it was
    /// first, wherever it is asked.
    #[test]
    fn duplicates_share_a_description_and_opens_do_not() {
        let path = std::env::temp_dir().join(format!("fwe-open-files-{}", std::process::id()));
        let one = std::fs::File::create(&path).unwrap();
        let two = std::fs::File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let (one, two) = (one.as_raw_fd(), two.as_raw_fd());
        // SAFETY: a duplicate of a descriptor this test holds.
        let dup = unsafe { libc::dup(one) };
        assert!(dup >= 0);
        duplicated(one, dup);
        // One the records were not told of: the same open file as `one`
        // all the same, as one a process starts with can be.
        // SAFETY: as above.
        let untold = unsafe { libc::dup(one) };
        assert!(untold >= 0);
        adopt_all(&[two, untold]);
        let n = open_file(one);
        assert_ne!(n, 0);
        assert_eq!(open_file(dup), n);
        assert_eq!(open_file(untold), n);
        assert_ne!(open_file(two), n);
        assert_eq!(open_file(one), n);
        for fd in [dup, untold] {
            closed(fd);
            // SAFETY: descriptors this test made.
            unsafe { libc::close(fd) };
        }
        closed(one);
        closed(two);
    }
}
