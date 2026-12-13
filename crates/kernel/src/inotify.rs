//! inotify: `inotify_init1`, `inotify_add_watch`, `inotify_rm_watch`, and
//! the events fwe raises as its processes act on files.
//!
//! The host's file events (`kqueue`, which names nothing, and FSEvents,
//! which reports paths after the fact) never say that a file was opened,
//! read or closed, so fwe raises Linux's events itself, from the calls of
//! every fwe process that act on a watched file or on a file in a watched
//! directory: what is done by a program fwe does not run is not seen.
//!
//! The watches are a record every process sees ([`crate::shared::Record`]):
//! each names its instance, its watch descriptor, the file (host device
//! and inode), and its mask. An instance's descriptor is a host datagram
//! socket bound to a path in fwe's private directory, so a process that
//! raises an event sends it there, one datagram an event, and reading,
//! `poll` and `epoll` are the host's own. Beside it, three shared words (a
//! cell of the process store, [`crate::procstore::cell`]) count the events
//! queued (up to `fs.inotify.max_queued_events`, past which events are
//! dropped and the reader is given `IN_Q_OVERFLOW` once it has read the
//! rest), note an overflow, and keep the last event sent, so an event
//! identical to the one before it is merged with it, as Linux merges them.

use crate::fdmarks::{self, Mark};
use crate::shared::{Data, Record};
use crate::snapshot::{Dec, Enc};
use crate::sysvipc::Proc;
use crate::{Kernel, Platform, uaccess};
use fwe_abi::inotify::*;
use fwe_abi::{err, errno, fcntl, nr};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

/// A watch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watch {
    /// Its instance's socket path.
    pub inst: Vec<u8>,
    pub wd: i32,
    /// The file watched, as the host knows it.
    pub dev: u64,
    pub ino: u64,
    /// The events asked for, with `IN_ONESHOT` and `IN_EXCL_UNLINK`.
    pub mask: u32,
    /// Where the file was in the mount namespace's view, and that
    /// namespace's record (for `IN_UNMOUNT`).
    pub ns_path: Vec<u8>,
    pub mnt: Vec<u8>,
}

/// An instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    pub owner: Proc,
    /// Its socket's path.
    pub path: Vec<u8>,
    /// The user it is counted against (`max_user_instances`).
    pub uid: u32,
    pub next_wd: i32,
}

/// Every instance and watch.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    pub instances: Vec<Instance>,
    pub watches: Vec<Watch>,
}

impl Data for Registry {
    fn encode(&self, e: &mut Enc) {
        e.u64(self.instances.len() as u64);
        for i in &self.instances {
            e.i32(i.owner.0);
            e.u64(i.owner.1);
            e.bytes(&i.path);
            e.u32(i.uid);
            e.i32(i.next_wd);
        }
        e.u64(self.watches.len() as u64);
        for w in &self.watches {
            e.bytes(&w.inst);
            e.i32(w.wd);
            e.u64(w.dev);
            e.u64(w.ino);
            e.u32(w.mask);
            e.bytes(&w.ns_path);
            e.bytes(&w.mnt);
        }
    }

    fn decode(d: &mut Dec) -> Self {
        let n = d.count(28);
        let instances = (0..n)
            .map(|_| Instance {
                owner: (d.i32(), d.u64()),
                path: d.bytes(),
                uid: d.u32(),
                next_wd: d.i32(),
            })
            .collect();
        let n = d.count(48);
        let watches = (0..n)
            .map(|_| Watch {
                inst: d.bytes(),
                wd: d.i32(),
                dev: d.u64(),
                ino: d.u64(),
                mask: d.u32(),
                ns_path: d.bytes(),
                mnt: d.bytes(),
            })
            .collect();
        Registry { instances, watches }
    }
}

impl Registry {
    /// Drop the instances (and their watches) of processes that have gone.
    fn reap(&mut self) -> bool {
        let gone: Vec<Vec<u8>> =
            self.instances.iter().filter(|i| !alive(i.owner)).map(|i| i.path.clone()).collect();
        for p in &gone {
            remove_files(p);
        }
        self.instances.retain(|i| !gone.contains(&i.path));
        let before = self.watches.len();
        self.watches.retain(|w| !gone.contains(&w.inst));
        !gone.is_empty() || self.watches.len() != before
    }

    /// Sysctl `fs.inotify.<name>`'s value.
    pub fn tunable(&self, name: &str) -> i64 {
        let default = match name {
            "max_queued_events" => MAX_QUEUED_EVENTS,
            "max_user_instances" => MAX_USER_INSTANCES,
            _ => MAX_USER_WATCHES,
        };
        crate::sysctl::number(format!("fs/inotify/{name}").as_bytes()).unwrap_or(default)
    }
}

fn alive(p: Proc) -> bool {
    p == crate::sysvipc::me() || crate::procreg::alive_kept(p)
}

static REGISTRY: OnceLock<Shared> = OnceLock::new();

/// The count of registries made ([`make_registry`]) this process last
/// looked for one at and found none: it looks again only once the count
/// moves.
static MISSED_AT: AtomicU64 = AtomicU64::new(0);

fn registry_dir() -> Option<Vec<u8>> {
    let mut d = crate::fs::shm::user_dir().ok()?;
    d.extend_from_slice(format!("/v{}-inotify", crate::shared::FORMAT).as_bytes());
    Some(d)
}

/// The registry, every process's, if any process has made it (it lasts,
/// once made): a count in the process store says how many times one was
/// made, so a file call costs a word read while none is, and a registry
/// looked for and not there (the count can outlive it: a store another fwe
/// build shares) is looked for again only once another is made. It is
/// joined, not made, so a call made while the registry's lock is held
/// (a watch being added) never waits for that lock.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn registry() -> Option<&'static Shared> {
    use crate::procstore::{Count, count};
    if let Some(r) = REGISTRY.get() {
        return Some(r);
    }
    let made = count(Count::Watches).load(Ordering::SeqCst);
    if made == 0 || MISSED_AT.load(Ordering::Relaxed) == made {
        return None;
    }
    join_registry(made)
}

/// [`registry`], joined: some process made it, `made` times so far.
#[inline(never)]
fn join_registry(made: u64) -> Option<&'static Shared> {
    let Some(r) = registry_dir().and_then(|d| Record::join(&d, 0).ok()) else {
        MISSED_AT.store(made, Ordering::Relaxed);
        return None;
    };
    let _ = REGISTRY.set(Shared(r));
    REGISTRY.get()
}

/// The registry, made if no process has made it yet.
pub(crate) fn make_registry() -> Option<&'static Shared> {
    use crate::procstore::{Count, count};
    if let Some(r) = registry() {
        return Some(r);
    }
    let r = Record::named("inotify", 0, Registry::default).ok()?;
    let _ = REGISTRY.set(Shared(r));
    // Every process looks for it from now on, those that missed one too.
    count(Count::Watches).fetch_add(1, Ordering::SeqCst);
    REGISTRY.get()
}

/// The events any watch of any process asks for, together (none: nothing
/// is watched): one word of the store read ([`watched_word`]). An event no
/// watch asks for is raised to none, so the work of finding what a call
/// acts on is left undone for it.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn watched_events() -> u32 {
    watched_word() as u32
}

/// The store's word of what the registry holds: its instances in the high
/// 32 bits, the events its watches ask for, together, in the low ones. A
/// process reads it without joining the registry (a fork child that ends
/// looks at nothing more while nothing is watched); every change of the
/// registry writes it ([`Shared::update_maybe`]).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn watched_word() -> u64 {
    use crate::procstore::{Count, count};
    count(Count::Watched).load(Ordering::SeqCst)
}

/// The registry as every process shares it, reached only through this: a
/// change of it writes the store's word of what it holds
/// ([`watched_word`]), under its lock, so in the order of the changes, and
/// no change leaves the word behind.
pub struct Shared(Record<Registry>);

impl Shared {
    /// The registry as it is now ([`Record::get`]).
    pub fn get(&self) -> std::sync::Arc<Registry> {
        self.0.get()
    }

    /// Change the registry with `f` if `f` says it changed it
    /// ([`Record::update_maybe`]), with the store's word written.
    pub fn update_maybe<R>(
        &self,
        f: impl FnOnce(&mut Registry) -> Result<(R, bool), i32>,
    ) -> Result<R, i32> {
        use crate::procstore::{Count, count};
        self.0.update_maybe(|t| {
            let (out, changed) = f(t)?;
            if changed {
                let events = t.watches.iter().fold(0, |m, w| m | w.mask);
                let word = (t.instances.len() as u64) << 32 | u64::from(events);
                count(Count::Watched).store(word, Ordering::SeqCst);
            }
            Ok((out, changed))
        })
    }

    /// Change the registry with `f` ([`Record::update`]), with the store's
    /// word written.
    pub fn update<R>(&self, f: impl FnOnce(&mut Registry) -> Result<R, i32>) -> Result<R, i32> {
        self.update_maybe(|t| f(t).map(|out| (out, true)))
    }
}

/// Whether any file is watched, by any process ([`watched_events`]).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn watching() -> bool {
    watched_events() != 0
}

/// This process's instances, by mark number: the socket path.
pub(crate) static INSTANCES: Mutex<Option<HashMap<u32, Vec<u8>>>> = Mutex::new(None);
static NEXT: AtomicU32 = AtomicU32::new(1);

fn instances<R>(f: impl FnOnce(&mut HashMap<u32, Vec<u8>>) -> R) -> R {
    let mut g = INSTANCES.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(HashMap::new))
}

/// The instance `fd` is a descriptor of: its socket's path.
pub fn instance_of(fd: i32) -> Option<Vec<u8>> {
    match fdmarks::marked_if(fd, |m| matches!(m, Mark::Inotify(_))) {
        Some(Mark::Inotify(k)) => instances(|m| m.get(&k).cloned()),
        _ => None,
    }
}

/// The three shared words of instance `path`: events queued, an
/// overflow, the last event sent (a hash). They are a cell of the process
/// store's ([`crate::procstore::cell`]), tagged with a hash of the path:
/// memory, where a file's mapped words would be written back to its disk.
fn queue_words(path: &[u8]) -> Option<&'static [AtomicU64; 3]> {
    crate::procstore::cell(crate::shared::hash(path), false)
}

/// Remove instance `path`'s socket and words.
fn remove_files(path: &[u8]) {
    // A dnotify watch has none.
    if crate::dnotify::is_dnotify(path) {
        return;
    }
    if let Ok(c) = std::ffi::CString::new(path) {
        // SAFETY: a NUL-terminated path in fwe's private directory.
        unsafe { libc::unlink(c.as_ptr()) };
    }
    crate::procstore::free_cell(crate::shared::hash(path));
}

/// `struct inotify_event` for `wd`, `mask`, `cookie` and `name`, its name
/// padded with NULs to a multiple of the header's size, as Linux pads it.
fn event(wd: i32, mask: u32, cookie: u32, name: &[u8]) -> Vec<u8> {
    let len = if name.is_empty() { 0 } else { (name.len() + 1).div_ceil(EVENT_SIZE) * EVENT_SIZE };
    let mut e = Vec::with_capacity(EVENT_SIZE + len);
    e.extend_from_slice(&wd.to_ne_bytes());
    e.extend_from_slice(&mask.to_ne_bytes());
    e.extend_from_slice(&cookie.to_ne_bytes());
    e.extend_from_slice(&(len as u32).to_ne_bytes());
    e.extend_from_slice(name);
    e.resize(EVENT_SIZE + len, 0);
    e
}

/// Queue an event on instance `inst`: merged with the one before it if
/// identical; past the queue's limit, dropped, the queue's last event
/// then saying so (`IN_Q_OVERFLOW`, once until it is read). Whether the
/// instance is still there (its socket gone: its process ended).
fn send(inst: &[u8], ev: &[u8], max: i64) -> bool {
    // A dnotify watch's event is a signal to its owner.
    if crate::dnotify::is_dnotify(inst) {
        let mask = ev.get(4..8).map_or(0, |m| u32::from_ne_bytes(m.try_into().unwrap()));
        return crate::dnotify::deliver(inst, mask);
    }
    let Some(q) = queue_words(inst) else { return false };
    let h = crate::shared::hash(ev) | 1;
    if q[0].load(Ordering::SeqCst) > 0 && q[2].load(Ordering::SeqCst) == h {
        return true;
    }
    if q[0].fetch_add(1, Ordering::SeqCst) as i64 >= max {
        q[0].fetch_sub(1, Ordering::SeqCst);
        if q[1].swap(1, Ordering::SeqCst) == 0 {
            return datagram(inst, &event(-1, IN_Q_OVERFLOW, 0, b"")) != Gone;
        }
        return true;
    }
    q[2].store(h, Ordering::SeqCst);
    match datagram(inst, ev) {
        Sent::Yes => true,
        Sent::Gone => false,
        Sent::No => {
            q[0].fetch_sub(1, Ordering::SeqCst);
            if q[1].swap(1, Ordering::SeqCst) == 0 {
                let _ = datagram(inst, &event(-1, IN_Q_OVERFLOW, 0, b""));
            }
            true
        }
    }
}

/// What sending a datagram came to.
#[derive(PartialEq, Eq)]
enum Sent {
    Yes,
    /// Not sent: the queue is full.
    No,
    /// Nobody is there.
    Gone,
}
use Sent::Gone;

/// Send `ev` to instance `inst`'s socket.
fn datagram(inst: &[u8], ev: &[u8]) -> Sent {
    let r = sender(|s| {
        // SAFETY: a valid buffer and address of the lengths given.
        crate::net::at_unix_path(inst, |a, l| unsafe {
            libc::sendto(s, ev.as_ptr().cast(), ev.len(), libc::MSG_DONTWAIT, a, l) as i32
        })
    });
    match r {
        Ok(n) if n == ev.len() as i32 => Sent::Yes,
        _ => match crate::host::last_errno().raw() {
            libc::ENOENT | libc::ECONNREFUSED => Sent::Gone,
            _ => Sent::No,
        },
    }
}

/// Instance `inst` has gone without being closed (its process ended):
/// its watches and its files go too.
fn forget(inst: &[u8]) {
    let Some(r) = registry() else { return };
    let _ = r.update_maybe(|t| {
        let before = (t.instances.len(), t.watches.len());
        t.instances.retain(|i| i.path != inst);
        t.watches.retain(|w| w.inst != inst);
        Ok(((), before != (t.instances.len(), t.watches.len())))
    });
    remove_files(inst);
}

/// [`sender`]'s, held across a fork ([`fork_locks`]).
static S: Mutex<(i32, i32)> = Mutex::new((-1, 0));

/// Run `f` with this process's socket for sending events.
fn sender(f: impl FnOnce(i32) -> Result<i32, i32>) -> Result<i32, i32> {
    let mut g = S.lock().unwrap_or_else(|e| e.into_inner());
    let me = crate::host::pid().get();
    if g.0 < 0 || g.1 != me {
        // SAFETY: plain host call; the socket is fwe's own.
        let s = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
        let s = crate::fdtable::reserve(s).map_err(|_| errno::EMFILE)?;
        *g = (s, me);
    }
    f(g.0)
}

/// What an event is about: a file, as the host knows it, and its place.
#[derive(Clone, Debug, Default)]
pub struct Subject {
    pub dev: u64,
    pub ino: u64,
    pub dir: bool,
    pub nlink: u64,
    /// The directory it is in, and its name there.
    pub parent: Option<(u64, u64)>,
    pub name: Vec<u8>,
}

/// The events a watched directory hears of its children.
const CHILD_EVENTS: u32 = IN_ACCESS
    | IN_MODIFY
    | IN_ATTRIB
    | IN_CLOSE_WRITE
    | IN_CLOSE_NOWRITE
    | IN_OPEN
    | IN_MOVED_FROM
    | IN_MOVED_TO
    | IN_CREATE
    | IN_DELETE
    | crate::dnotify::IN_DN_RENAME;

#[allow(clippy::unnecessary_cast)] // `libc::stat` field types differ by host
fn identity(st: &libc::stat) -> (u64, u64, bool, u64) {
    (
        crate::host::dev_of(st),
        st.st_ino as u64,
        st.st_mode & libc::S_IFMT == libc::S_IFDIR,
        st.st_nlink as u64,
    )
}

/// The device an overlay's files are on to their watches: its own, so a
/// watch through the overlay is not of a layer's file seen another way.
fn overlay_dev(l: &crate::overlay::Layers) -> u64 {
    (1 << 63) | (crate::shared::hash(&l.key()) >> 1)
}

/// What a file of an overlay is to its watches: the lower file it was
/// copied up from, or itself, on the overlay's device; a copy-up does not
/// change it, as Linux's overlay keeps a file's inode.
fn overlay_ident(fd: i32, dev: u64) -> Option<(u64, u64)> {
    let ino = crate::overlay::origin_of(fd).map(|(_, i)| i).or_else(|| {
        // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a valid out-parameter.
        (unsafe { libc::fstat(fd, &mut st) } == 0).then(|| identity(&st).1)
    })?;
    Some((dev, ino))
}

/// What file `file` of fwe's store, in an overlay's layer, is to its
/// watches: as [`overlay_ident`] tells a host file.
fn store_overlay_ident(file: crate::filestore::desc::File, dev: u64) -> (u64, u64) {
    (dev, crate::overlay::origin_in_store(file).map_or(file.ino, |(_, i)| i))
}

/// `s`, a file of directory `d` of fwe's store, as seen through overlay
/// `l`.
fn store_through_overlay(
    mut s: Subject,
    d: &crate::fs::StoreDir,
    l: &crate::overlay::Layers,
) -> Subject {
    use crate::filestore::desc::File;
    let dev = overlay_dev(l);
    (s.dev, s.ino) = store_overlay_ident(File { fs: d.fs.id, ino: s.ino }, dev);
    if s.parent.is_some() {
        s.parent = Some(store_overlay_ident(File { fs: d.fs.id, ino: d.ino }, dev));
    }
    s
}

/// `s`, `name` in host directory `dir`, as seen through overlay `l`.
fn through_overlay(mut s: Subject, dir: i32, name: &[u8], l: &crate::overlay::Layers) -> Subject {
    let dev = overlay_dev(l);
    // By its path, never opened ([`crate::reclocks`]).
    let file = std::ffi::CString::new(name).ok().and_then(|c| {
        crate::host::at_path(dir, &c, |p| {
            let ino = crate::overlay::origin_at(p).map(|(_, i)| i).or_else(|| {
                // SAFETY: zeroed bytes are a valid `stat`; `lstat` fills it.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: a NUL-terminated path; a valid out-parameter.
                (unsafe { libc::lstat(p.as_ptr(), &mut st) } == 0).then(|| identity(&st).1)
            })?;
            Some((dev, ino))
        })
        .ok()
        .flatten()
    });
    match file {
        Some((d, i)) => (s.dev, s.ino) = (d, i),
        None => s.dev = dev,
    }
    if s.parent.is_some()
        && let Some(p) = overlay_ident(dir, dev)
    {
        s.parent = Some(p);
    }
    s
}

/// The subject `name` in directory `dir` (a host descriptor) is, not
/// following a final link.
pub fn subject_at(dir: i32, name: &[u8]) -> Option<Subject> {
    // SAFETY: zeroed bytes are a valid `stat`.
    let mut ds: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: valid out-parameters, a live descriptor and a NUL-terminated
    // name.
    let ok = unsafe {
        libc::fstat(dir, &mut ds) == 0
            && libc::fstatat(dir, c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) == 0
    };
    if !ok {
        return None;
    }
    let (dev, ino, isdir, nlink) = identity(&st);
    let (pdev, pino, _, _) = identity(&ds);
    let own = name == b".";
    Some(Subject {
        dev,
        ino,
        dir: isdir,
        nlink,
        parent: (!own).then_some((pdev, pino)),
        name: if own { Vec::new() } else { name.to_vec() },
    })
}

/// The subject `name` in directory `d` of fwe's store is.
pub fn store_subject(d: &crate::fs::StoreDir, name: &[u8]) -> Option<Subject> {
    let t = d.fs.lock().ok()?;
    let ino = t.lookup(d.ino, name).ok()?;
    let st = t.stat(ino).ok()?;
    let dev = t.dev();
    let own = name == b".";
    Some(Subject {
        dev,
        ino,
        dir: st.mode & crate::filestore::tree::S_IFMT == crate::filestore::tree::S_IFDIR,
        nlink: st.nlink as u64,
        parent: (!own).then_some((dev, d.ino)),
        name: if own { Vec::new() } else { name.to_vec() },
    })
}

/// The subject what `r` resolved is (as an overlay shows it, in one).
fn resolved_subject(r: &crate::fs::Resolved) -> Option<Subject> {
    if let Some(d) = &r.store {
        let s = store_subject(d, &r.name)?;
        return Some(match &r.ovl {
            Some(o) => store_through_overlay(s, d, &o.layers),
            None => s,
        });
    }
    let dir = std::os::fd::AsRawFd::as_raw_fd(&r.dir);
    let s = subject_at(dir, &r.name)?;
    Some(match &r.ovl {
        Some(o) => through_overlay(s, dir, &r.name, &o.layers),
        None => s,
    })
}

/// The subject a descriptor's file is, and where it is (its host path's
/// directory and name), as an overlay shows it if it was opened in one.
pub fn subject_of_fd(fd: i32) -> Option<Subject> {
    // A file of fwe's store: where it was opened, if it was by a name.
    if let Some(file) = crate::filestore::desc::of(fd) {
        let fs = file.fs().ok()?;
        let t = fs.lock().ok()?;
        let st = t.stat(file.ino).ok()?;
        let dev = t.dev();
        let place = crate::filestore::desc::place(fd);
        let mut s = Subject {
            dev,
            ino: file.ino,
            dir: st.mode & crate::filestore::tree::S_IFMT == crate::filestore::tree::S_IFDIR,
            nlink: st.nlink as u64,
            parent: place.as_ref().map(|p| (dev, p.0)),
            name: place.as_ref().map(|p| p.1.clone()).unwrap_or_default(),
        };
        drop(t);
        // Opened through an overlay: as the overlay shows it.
        if let Some(l) = fdmarks::origin(fd).and_then(|o| o.ovl) {
            use crate::filestore::desc::File;
            let dev = overlay_dev(&l);
            (s.dev, s.ino) = store_overlay_ident(file, dev);
            if let Some(p) = &place {
                s.parent = Some(store_overlay_ident(File { fs: file.fs, ino: p.0 }, dev));
            }
        }
        return Some(s);
    }
    let mut s = host_subject_of_fd(fd)?;
    if let Some(l) = fdmarks::origin(fd).and_then(|o| o.ovl) {
        let dev = overlay_dev(&l);
        if let Some(id) = overlay_ident(fd, dev) {
            (s.dev, s.ino) = id;
        }
        let parent = crate::fs::host_path_of(fd).and_then(|p| {
            let i = p.iter().rposition(|&b| b == b'/')?;
            let c = std::ffi::CString::new(&p[..i.max(1)]).ok()?;
            // SAFETY: a NUL-terminated path; the descriptor is closed below.
            let d = unsafe {
                libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
            };
            if d < 0 {
                return None;
            }
            let id = overlay_ident(d, dev);
            // SAFETY: the descriptor opened above.
            unsafe { libc::close(d) };
            id
        });
        if s.parent.is_some() {
            s.parent = parent;
        }
    }
    Some(s)
}

/// [`subject_of_fd`] as the host has it.
fn host_subject_of_fd(fd: i32) -> Option<Subject> {
    // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-parameter.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return None;
    }
    let (dev, ino, isdir, nlink) = identity(&st);
    let mut s = Subject { dev, ino, dir: isdir, nlink, parent: None, name: Vec::new() };
    if let Some(path) = crate::fs::host_path_of(fd) {
        let slash = path.iter().rposition(|&b| b == b'/');
        if let Some(i) = slash.filter(|&i| i + 1 < path.len()) {
            let parent = if i == 0 { b"/".to_vec() } else { path[..i].to_vec() };
            if let Ok(c) = std::ffi::CString::new(parent) {
                // SAFETY: zeroed bytes are a valid `stat`.
                let mut ds: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: a NUL-terminated path and a valid out-parameter.
                if unsafe { libc::stat(c.as_ptr(), &mut ds) } == 0 {
                    let (pdev, pino, _, _) = identity(&ds);
                    s.parent = Some((pdev, pino));
                    s.name = path[i + 1..].to_vec();
                }
            }
        }
    }
    Some(s)
}

/// Raise `mask` about `s` (with `cookie` for a move): to the watches of
/// its directory, with its name, and of the file itself. A one-shot watch
/// that fires goes, with `IN_IGNORED`.
pub fn raise(s: &Subject, mask: u32, cookie: u32) {
    let Some(r) = registry() else { return };
    let reg = r.get();
    if reg.watches.is_empty() {
        return;
    }
    let max = reg.tunable("max_queued_events");
    // A directory's events say so, but what it hears of itself moving.
    let isdir = if s.dir && mask & IN_MOVE_SELF == 0 { IN_ISDIR } else { 0 };
    let mut spent: Vec<(Vec<u8>, i32)> = Vec::new();
    let mut gone: Vec<Vec<u8>> = Vec::new();
    if let Some((pdev, pino)) = s.parent
        && mask & CHILD_EVENTS != 0
    {
        for w in reg.watches.iter().filter(|w| w.dev == pdev && w.ino == pino) {
            // `IN_EXCL_UNLINK` passes over what is done through an open
            // file that has been unlinked.
            const THROUGH_FILE: u32 =
                IN_ACCESS | IN_MODIFY | IN_OPEN | IN_CLOSE_WRITE | IN_CLOSE_NOWRITE;
            let unlinked = s.nlink == 0 && !s.dir && mask & THROUGH_FILE != 0;
            if w.mask & mask == 0 || (w.mask & IN_EXCL_UNLINK != 0 && unlinked) {
                continue;
            }
            if !send(&w.inst, &event(w.wd, mask | isdir, cookie, &s.name), max) {
                gone.push(w.inst.clone());
                continue;
            }
            if w.mask & IN_ONESHOT != 0 {
                spent.push((w.inst.clone(), w.wd));
            }
        }
    }
    // What only a directory hears of an entry, not the file itself.
    const ENTRY_ONLY: u32 =
        IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | crate::dnotify::IN_DN_RENAME;
    for w in reg.watches.iter().filter(|w| w.dev == s.dev && w.ino == s.ino) {
        if mask & ENTRY_ONLY != 0 || w.mask & mask == 0 || spent.contains(&(w.inst.clone(), w.wd)) {
            continue;
        }
        if !send(&w.inst, &event(w.wd, mask | isdir, cookie, b""), max) {
            gone.push(w.inst.clone());
            continue;
        }
        if w.mask & IN_ONESHOT != 0 {
            spent.push((w.inst.clone(), w.wd));
        }
    }
    for g in &gone {
        forget(g);
    }
    if !spent.is_empty() {
        drop_watches(|w| spent.contains(&(w.inst.clone(), w.wd)), 0);
    }
}

/// Remove the watches `which` picks, each instance hearing `IN_IGNORED`
/// (after `before`, if not 0: `IN_UNMOUNT`).
fn drop_watches(which: impl Fn(&Watch) -> bool, before: u32) {
    let Some(r) = registry() else { return };
    let gone = r.update_maybe(|t| {
        let gone: Vec<Watch> = t.watches.iter().filter(|w| which(w)).cloned().collect();
        t.watches.retain(|w| !which(w));
        let changed = !gone.is_empty();
        Ok((gone, changed))
    });
    let Ok(gone) = gone else { return };
    let max = r.get().tunable("max_queued_events");
    for w in gone {
        if before != 0 {
            send(&w.inst, &event(w.wd, before, 0, b""), max);
        }
        send(&w.inst, &event(w.wd, IN_IGNORED, 0, b""), max);
    }
}

/// File `s` is gone (its last link removed): its watches hear
/// `IN_DELETE_SELF` and go.
pub fn deleted(s: &Subject) {
    let Some(r) = registry() else { return };
    let max = r.get().tunable("max_queued_events");
    for w in r.get().watches.iter().filter(|w| w.dev == s.dev && w.ino == s.ino) {
        if w.mask & IN_DELETE_SELF != 0 {
            send(&w.inst, &event(w.wd, IN_DELETE_SELF, 0, b""), max);
        }
    }
    drop_watches(|w| w.dev == s.dev && w.ino == s.ino, 0);
}

/// The mount at path `point` of the mount namespace whose record is `mnt`
/// is gone: the watches of what was in it there hear `IN_UNMOUNT` and go
/// (another namespace's mounts there are its own).
pub fn unmounted(mnt: &[u8], point: &[u8]) {
    if !watching() {
        return;
    }
    drop_watches(|w| w.mnt == mnt && crate::mounts::under(&w.ns_path, point).is_some(), IN_UNMOUNT);
}

/// A cookie tying a move's two events together.
pub fn cookie() -> u32 {
    static N: AtomicU32 = AtomicU32::new(0);
    let pid = crate::host::pid().get() as u32;
    (pid << 12) ^ N.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

/// A read of instance descriptor `fd` into the guest's `buf` of `len`
/// bytes: whole events, as many as fit (`EINVAL` if the first does not),
/// waiting for one unless the descriptor is non-blocking. `None` for
/// another descriptor.
pub fn try_read(fd: i32, buf: u64, len: u64) -> Option<i64> {
    read_events(fd, buf, len, true)
}

/// [`try_read`], waiting for an event only if `wait` (and the
/// descriptor blocks).
fn read_events(fd: i32, buf: u64, len: u64, wait: bool) -> Option<i64> {
    let path = instance_of(fd)?;
    let q = queue_words(&path)?;
    // SAFETY: plain host call.
    let nonblock = !wait || unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_NONBLOCK != 0;
    let mut out: Vec<u8> = Vec::new();
    loop {
        match crate::netlink::next_len(fd) {
            Some(n) => {
                if out.len() + n > len as usize {
                    if out.is_empty() {
                        return Some(err(errno::EINVAL));
                    }
                    break;
                }
                let mut ev = vec![0u8; n];
                // SAFETY: a buffer of `n` bytes; the socket is the guest's.
                let got = unsafe { libc::recv(fd, ev.as_mut_ptr().cast(), n, libc::MSG_DONTWAIT) };
                if got <= 0 {
                    continue;
                }
                let mask = u32::from_ne_bytes(ev[4..8].try_into().unwrap());
                if mask == IN_Q_OVERFLOW {
                    // The overflow, counted apart: one can come again.
                    q[1].store(0, Ordering::SeqCst);
                } else if q[0].fetch_sub(1, Ordering::SeqCst) == 1 {
                    q[2].store(0, Ordering::SeqCst);
                }
                out.extend_from_slice(&ev[..got as usize]);
            }
            None if !out.is_empty() => break,
            None if nonblock => return Some(err(errno::EAGAIN)),
            None => {
                if crate::thread::wait_ends() {
                    return Some(err(errno::EINTR));
                }
                let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                // SAFETY: one valid pollfd.
                unsafe { libc::poll(&mut p, 1, 20) };
            }
        }
    }
    match uaccess::write_from(buf, &out) {
        Ok(()) => Some(out.len() as i64),
        Err(e) => Some(err(e)),
    }
}

/// A read or write of an instance's descriptor other than `read`: a
/// write refused (`EINVAL`), as Linux has none; a positioned one too
/// (`ESPIPE`); `readv` filling each buffer with whole events in turn.
/// `None` for another descriptor or call.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn io(nr: u64, a: &[u64; 6]) -> Option<i64> {
    use fwe_abi::nr as n;
    if !matches!(
        nr,
        n::WRITE
            | n::WRITEV
            | n::PWRITE64
            | n::PWRITEV
            | n::PWRITEV2
            | n::READV
            | n::PREAD64
            | n::PREADV
            | n::PREADV2
    ) {
        return None;
    }
    let fd = a[0] as i32;
    instance_of(fd)?;
    Some(match nr {
        n::WRITE | n::WRITEV => err(errno::EINVAL),
        n::READV => {
            let iov = match uaccess::read_bytes(a[1], (a[2] as usize).min(1024) * 16) {
                Ok(b) => b,
                Err(e) => return Some(err(e)),
            };
            let mut total = 0i64;
            for (i, c) in iov.as_chunks::<16>().0.iter().enumerate() {
                let base = u64::from_ne_bytes(c[0..8].try_into().unwrap());
                let len = u64::from_ne_bytes(c[8..16].try_into().unwrap());
                if len == 0 {
                    continue;
                }
                match read_events(fd, base, len, i == 0 || total == 0) {
                    Some(r) if r > 0 => total += r,
                    Some(r) if total == 0 => return Some(r),
                    _ => break,
                }
            }
            total
        }
        _ => err(errno::ESPIPE),
    })
}

/// A socket call on an instance's descriptor, which is no socket to the
/// guest: `ENOTSOCK`.
pub fn refused(nr: u64, a: &[u64; 6]) -> Option<i64> {
    use fwe_abi::nr as n;
    let socket = matches!(
        nr,
        n::RECVFROM
            | n::RECVMSG
            | n::RECVMMSG
            | n::SENDTO
            | n::SENDMSG
            | n::SENDMMSG
            | n::GETSOCKOPT
            | n::SETSOCKOPT
            | n::GETSOCKNAME
            | n::GETPEERNAME
            | n::SHUTDOWN
            | n::BIND
            | n::CONNECT
            | n::LISTEN
            | n::ACCEPT
            | n::ACCEPT4
    );
    (socket && fdmarks::any_marks() && instance_of(a[0] as i32).is_some())
        .then(|| err(errno::ENOTSOCK))
}

/// The process is ending: each open file not open elsewhere in it is
/// closed (its close raised), and its instances go.
pub fn exiting() {
    let word = watched_word();
    if word as u32 != 0 {
        close_all();
    }
    // No instance anywhere: none of them is this process's (the registry
    // is not looked at, as most processes end).
    if word >> 32 != 0 {
        drop_own(|_| true);
    }
}

/// [`exiting`]: each open file's close raised.
#[inline(never)]
fn close_all() {
    for fd in crate::fdtable::open_fds() {
        close_event(fd);
    }
}

/// The process is about to replace its program by a host `execve`, which
/// closes its close-on-exec descriptors: their closes raised, and the
/// instances among them gone.
pub fn exec_closing() {
    let mut cloexec = Vec::new();
    for fd in crate::fdtable::open_fds() {
        // SAFETY: plain host call on an open descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 && flags & libc::FD_CLOEXEC != 0 {
            if watching() {
                close_event(fd);
            }
            if let Some(p) = instance_of(fd) {
                cloexec.push(p);
            }
        }
    }
    if !cloexec.is_empty() {
        drop_own(|p| cloexec.iter().any(|c| c == p));
    }
}

/// Raise the close of descriptor `fd`, if it is a file's and the process
/// has no other descriptor of it.
fn close_event(fd: i32) {
    if instance_of(fd).is_some() || fdmarks::shared_elsewhere(fd) {
        return;
    }
    let Some(s) = subject_of_fd(fd) else { return };
    // SAFETY: plain host call.
    let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    raise(
        &s,
        if fl & libc::O_ACCMODE != libc::O_RDONLY { IN_CLOSE_WRITE } else { IN_CLOSE_NOWRITE },
        0,
    );
}

/// Remove this process's instances whose paths `which` picks, with their
/// watches and files.
fn drop_own(which: impl Fn(&[u8]) -> bool) {
    let Some(r) = registry() else { return };
    let me = crate::sysvipc::me();
    // Most processes have none: no need to take the lock.
    if r.get().instances.iter().any(|i| i.owner == me && which(&i.path)) {
        drop_found(r, me, which);
    }
}

/// [`drop_own`], with some of `me`'s instances in `r` that `which` picks.
#[inline(never)]
fn drop_found(r: &Shared, me: Proc, which: impl Fn(&[u8]) -> bool) {
    let gone = r.update_maybe(|t| {
        let gone: Vec<Vec<u8>> = t
            .instances
            .iter()
            .filter(|i| i.owner == me && which(&i.path))
            .map(|i| i.path.clone())
            .collect();
        t.instances.retain(|i| !gone.contains(&i.path));
        t.watches.retain(|w| !gone.contains(&w.inst));
        let changed = !gone.is_empty();
        Ok((gone, changed))
    });
    for p in gone.unwrap_or_default() {
        remove_files(&p);
    }
}

/// `fd` is closed: an instance it was the last descriptor of goes, with
/// its watches, in the process that made it.
pub fn closed(fd: i32) {
    let Some(Mark::Inotify(k)) = fdmarks::marked_if(fd, |m| matches!(m, Mark::Inotify(_))) else {
        return;
    };
    if fdmarks::shared_elsewhere(fd) {
        return;
    }
    let Some(path) = instances(|m| m.remove(&k)) else { return };
    let me = crate::sysvipc::me();
    if let Some(r) = registry() {
        let _ = r.update_maybe(|t| {
            let mine = t.instances.iter().any(|i| i.path == path && i.owner == me);
            if mine {
                t.instances.retain(|i| i.path != path);
                t.watches.retain(|w| w.inst != path);
                remove_files(&path);
            }
            Ok(((), mine))
        });
    }
}

/// `/proc/<pid>/fdinfo/<fd>`'s lines for an instance's descriptor: one a
/// watch.
pub fn fdinfo(fd: i32) -> Option<String> {
    let path = instance_of(fd)?;
    let reg = registry()?.get();
    let mut out = String::new();
    for w in reg.watches.iter().filter(|w| w.inst == path) {
        out.push_str(&format!(
            "inotify wd:{} ino:{:x} sdev:{:x} mask:{:x} ignored_mask:0 fhandle-bytes:8 fhandle-type:1 f_handle:{:016x}\n",
            w.wd, w.ino, w.dev, w.mask, w.ino
        ));
    }
    Some(out)
}

/// Write the process's instances into a fork snapshot or exec state.
pub(crate) fn save(e: &mut Enc) {
    e.u32(NEXT.load(Ordering::Relaxed));
    instances(|m| {
        e.u64(m.len() as u64);
        for (&k, p) in m.iter() {
            e.u32(k);
            e.bytes(p);
        }
    });
}

/// What [`save`] wrote, in the new process.
pub(crate) fn load(d: &mut Dec) {
    NEXT.store(d.u32(), Ordering::Relaxed);
    let n = d.count(12);
    for _ in 0..n {
        let (k, p) = (d.u32(), d.bytes());
        instances(|m| m.insert(k, p));
    }
}

/// What a file call is to raise once it has run, worked out before it
/// does (what it removes, renames or closes is gone after).
pub enum Plan {
    /// A close of a descriptor of `s`, open to write or not.
    Close(Subject, bool),
    /// An open that can create or truncate: whether the file was there.
    Open { existed: bool, truncates: bool },
    /// An unlink of `s`.
    Unlink(Subject),
    /// A rename of `s`, from directory `from` to directory `to` (and
    /// name), over `over` if something was there.
    Rename { s: Subject, to: Option<(u64, u64)>, to_name: Vec<u8>, over: Option<Subject> },
}

impl<P: Platform> Kernel<P> {
    /// The subject `path` from `dirfd` names (`follow`ing a final link).
    fn subject_path(&self, dirfd: i32, path: &[u8], follow: bool) -> Option<Subject> {
        let r = self.fs().resolve(dirfd, path, follow).ok()?;
        resolved_subject(&r)
    }

    /// Before file call `nr`: what [`after`](Self::inotify_after) needs.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub(crate) fn inotify_before(&self, n: u64, a: &[u64; 6]) -> Option<Plan> {
        if !watching() {
            return None;
        }
        self.inotify_plan(n, a)
    }

    /// [`Self::inotify_before`], with watches somewhere.
    #[inline(never)]
    fn inotify_plan(&self, n: u64, a: &[u64; 6]) -> Option<Plan> {
        let path = |at: u64| uaccess::read_cstr(at, uaccess::PATH_MAX).ok();
        match n {
            nr::CLOSE => {
                let fd = a[0] as i32;
                if watched_events() & (IN_CLOSE_WRITE | IN_CLOSE_NOWRITE) == 0
                    || instance_of(fd).is_some()
                    || fdmarks::shared_elsewhere(fd)
                {
                    return None;
                }
                let s = subject_of_fd(fd)?;
                // SAFETY: plain host call.
                let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                Some(Plan::Close(s, fl & libc::O_ACCMODE != libc::O_RDONLY))
            }
            nr::OPENAT | nr::OPENAT2 => {
                let flags = if n == nr::OPENAT { a[2] } else { uaccess::read::<u64>(a[2]).ok()? };
                if flags & (fcntl::O_CREAT | fcntl::O_TRUNC) == 0
                    || watched_events() & (IN_CREATE | IN_MODIFY) == 0
                {
                    return None;
                }
                let p = path(a[1])?;
                let existed = self.subject_path(a[0] as i32, &p, true).is_some();
                Some(Plan::Open { existed, truncates: flags & fcntl::O_TRUNC != 0 })
            }
            nr::UNLINKAT => {
                let p = path(a[1])?;
                Some(Plan::Unlink(self.subject_path(a[0] as i32, &p, false)?))
            }
            nr::RENAMEAT | nr::RENAMEAT2 => {
                let (from, to) = (path(a[1])?, path(a[3])?);
                let s = self.subject_path(a[0] as i32, &from, false)?;
                let r = self.fs().resolve(a[2] as i32, &to, false).ok()?;
                if let Some(d) = &r.store {
                    let dev = d.fs.lock().ok()?.dev();
                    return Some(Plan::Rename {
                        s,
                        to: Some((dev, d.ino)),
                        to_name: r.name.clone(),
                        over: store_subject(d, &r.name),
                    });
                }
                let dir = std::os::fd::AsRawFd::as_raw_fd(&r.dir);
                // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
                let mut ds: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: a live descriptor and a valid out-parameter.
                let to_dir = (unsafe { libc::fstat(dir, &mut ds) } == 0).then(|| {
                    let (d, i, _, _) = identity(&ds);
                    (d, i)
                });
                Some(Plan::Rename {
                    s,
                    to: to_dir,
                    to_name: r.name.clone(),
                    over: subject_at(dir, &r.name),
                })
            }
            _ => None,
        }
    }

    /// After file call `nr` (with `a`) returned `r`: raise its events.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub(crate) fn inotify_after(&self, n: u64, a: &[u64; 6], r: i64, plan: Option<Plan>) {
        if r < 0 || !watching() {
            // (Nothing planned is not dropped: its drop's code, laid out
            // apart, would be a page of its own to a fork child.)
            if let Some(p) = plan {
                drop(p);
            }
            return;
        }
        self.inotify_raise(n, a, r, plan);
    }

    /// [`Self::inotify_after`], of a call that succeeded with watches
    /// somewhere.
    #[inline(never)]
    fn inotify_raise(&self, n: u64, a: &[u64; 6], r: i64, plan: Option<Plan>) {
        let path = |at: u64| uaccess::read_cstr(at, uaccess::PATH_MAX).ok();
        match (n, plan) {
            (nr::CLOSE, Some(Plan::Close(s, wrote))) => {
                raise(&s, if wrote { IN_CLOSE_WRITE } else { IN_CLOSE_NOWRITE }, 0);
            }
            (nr::OPENAT | nr::OPENAT2, plan) => {
                if watched_events() & (IN_OPEN | IN_CREATE | IN_MODIFY) == 0 {
                    return;
                }
                let Some(s) = subject_of_fd(r as i32) else { return };
                if let Some(Plan::Open { existed: false, .. }) = plan {
                    raise(&s, IN_CREATE, 0);
                }
                raise(&s, IN_OPEN, 0);
                // A file that was there, truncated as it opens.
                if let Some(Plan::Open { existed: true, truncates: true }) = plan {
                    raise(&s, IN_MODIFY, 0);
                }
            }
            (nr::MKDIRAT | nr::MKNODAT, _) => {
                if let Some(s) = path(a[1]).and_then(|p| self.subject_path(a[0] as i32, &p, false))
                {
                    raise(&s, IN_CREATE, 0);
                }
            }
            (nr::SYMLINKAT, _) => {
                if let Some(s) = path(a[2]).and_then(|p| self.subject_path(a[1] as i32, &p, false))
                {
                    raise(&s, IN_CREATE, 0);
                }
            }
            (nr::LINKAT, _) => {
                if let Some(s) = path(a[3]).and_then(|p| self.subject_path(a[2] as i32, &p, false))
                {
                    raise(&Subject { parent: None, ..s.clone() }, IN_ATTRIB, 0);
                    raise(&s, IN_CREATE, 0);
                }
            }
            (nr::UNLINKAT, Some(Plan::Unlink(s))) => {
                let left = Subject { nlink: s.nlink.saturating_sub(1), ..s.clone() };
                if s.dir || s.nlink <= 1 {
                    // A file's link count changes (to 0); then it is gone.
                    if !s.dir {
                        raise(&Subject { parent: None, nlink: 0, ..s.clone() }, IN_ATTRIB, 0);
                    }
                    raise(&Subject { nlink: 0, ..s.clone() }, IN_DELETE, 0);
                    deleted(&s);
                } else {
                    raise(&Subject { parent: None, ..left.clone() }, IN_ATTRIB, 0);
                    raise(&left, IN_DELETE, 0);
                }
            }
            (nr::RENAMEAT | nr::RENAMEAT2, Some(Plan::Rename { s, to, to_name, over })) => {
                // Two names of one file: nothing moved.
                if over.as_ref().is_some_and(|o| (o.dev, o.ino) == (s.dev, s.ino)) {
                    return;
                }
                const RENAME_EXCHANGE: u64 = 2;
                let exchange = n == nr::RENAMEAT2 && a[4] & RENAME_EXCHANGE != 0;
                let moves = |s: &Subject, to: Option<(u64, u64)>, to_name: Vec<u8>| {
                    let c = cookie();
                    raise(s, IN_MOVED_FROM, c);
                    // Within one directory: a rename to dnotify.
                    if s.parent == to {
                        raise(s, crate::dnotify::IN_DN_RENAME, 0);
                    }
                    raise(&Subject { parent: to, name: to_name, ..s.clone() }, IN_MOVED_TO, c);
                    raise(&Subject { parent: None, ..s.clone() }, IN_MOVE_SELF, 0);
                };
                moves(&s, to, to_name);
                match over {
                    // Each where the other was.
                    Some(o) if exchange => moves(&o, s.parent, s.name.clone()),
                    // What was there is gone, its last link with it.
                    Some(o) if o.dir || o.nlink <= 1 => {
                        if !o.dir {
                            raise(&Subject { parent: None, nlink: 0, ..o.clone() }, IN_ATTRIB, 0);
                        }
                        deleted(&o);
                    }
                    Some(o) => {
                        raise(&Subject { parent: None, nlink: o.nlink - 1, ..o }, IN_ATTRIB, 0)
                    }
                    None => {}
                }
            }
            (nr::FCHOWNAT, _) if a[2] as u32 == u32::MAX && a[3] as u32 == u32::MAX => {}
            (nr::FCHMODAT | nr::FCHMODAT2 | nr::FCHOWNAT, _) => {
                let follow = n == nr::FCHMODAT
                    || a[if n == nr::FCHOWNAT { 4 } else { 3 }] & fcntl::AT_SYMLINK_NOFOLLOW == 0;
                let p = path(a[1]).unwrap_or_default();
                let s = if p.is_empty() {
                    subject_of_fd(a[0] as i32)
                } else {
                    self.subject_path(a[0] as i32, &p, follow)
                };
                if let Some(s) = s {
                    raise(&s, IN_ATTRIB, 0);
                }
            }
            (nr::UTIMENSAT, _) => {
                let p = if a[1] == 0 { None } else { path(a[1]) };
                let s = match p {
                    Some(p) if !p.is_empty() => {
                        self.subject_path(a[0] as i32, &p, a[3] & fcntl::AT_SYMLINK_NOFOLLOW == 0)
                    }
                    _ => subject_of_fd(a[0] as i32),
                };
                // Both times set is an attribute change; one alone, an
                // access or a modification, as Linux reports them.
                const UTIME_OMIT: i64 = (1 << 30) - 2;
                let (atime, mtime) = if a[2] == 0 {
                    (true, true)
                } else {
                    match uaccess::read::<[i64; 4]>(a[2]) {
                        Ok(t) => (t[1] != UTIME_OMIT, t[3] != UTIME_OMIT),
                        Err(_) => return,
                    }
                };
                let mask = match (atime, mtime) {
                    (true, true) => IN_ATTRIB,
                    (true, false) => IN_ACCESS,
                    (false, true) => IN_MODIFY,
                    (false, false) => return,
                };
                if let Some(s) = s {
                    raise(&s, mask, 0);
                }
            }
            (nr::SETXATTR | nr::REMOVEXATTR | nr::LSETXATTR | nr::LREMOVEXATTR, _) => {
                let follow = matches!(n, nr::SETXATTR | nr::REMOVEXATTR);
                if let Some(s) =
                    path(a[0]).and_then(|p| self.subject_path(fcntl::AT_FDCWD as i32, &p, follow))
                {
                    raise(&s, IN_ATTRIB, 0);
                }
            }
            (nr::FCHOWN, _) if a[1] as u32 == u32::MAX && a[2] as u32 == u32::MAX => {}
            (nr::FCHMOD | nr::FCHOWN | nr::FSETXATTR | nr::FREMOVEXATTR, _) => {
                if let Some(s) = subject_of_fd(a[0] as i32) {
                    raise(&s, IN_ATTRIB, 0);
                }
            }
            (nr::TRUNCATE, _) => {
                if let Some(s) =
                    path(a[0]).and_then(|p| self.subject_path(fcntl::AT_FDCWD as i32, &p, true))
                {
                    raise(&s, IN_MODIFY, 0);
                }
            }
            _ => {}
        }
    }

    /// `inotify_init1(flags)`.
    pub(crate) fn sys_inotify_init1(&mut self, flags: u64) -> i64 {
        if flags & !(IN_NONBLOCK | IN_CLOEXEC) != 0 {
            return err(errno::EINVAL);
        }
        let Some(r) = make_registry() else { return err(errno::ENOMEM) };
        let uid = self.creds.uid;
        let me = crate::sysvipc::me();
        static N: AtomicU32 = AtomicU32::new(0);
        let mut path = match crate::fs::shm::user_dir() {
            Ok(d) => d,
            Err(e) => return err(e),
        };
        path.extend_from_slice(
            format!(
                "/v{}-in-{}-{}",
                crate::shared::FORMAT,
                me.0,
                N.fetch_add(1, Ordering::Relaxed)
            )
            .as_bytes(),
        );
        let made = r.update_maybe(|t| {
            let reaped = t.reap();
            let max = t.tunable("max_user_instances");
            if t.instances.iter().filter(|i| i.uid == uid).count() as i64 >= max {
                return Err(errno::EMFILE);
            }
            t.instances.push(Instance { owner: me, path: path.clone(), uid, next_wd: 1 });
            let _ = reaped;
            Ok(((), true))
        });
        if let Err(e) = made {
            return err(e);
        }
        let fail = |e: i32| {
            let _ = r.update(|t| {
                t.instances.retain(|i| i.path != path);
                Ok(())
            });
            remove_files(&path);
            err(e)
        };
        // The queue's words, then the socket.
        if crate::procstore::cell(crate::shared::hash(&path), true).is_none() {
            return fail(errno::ENOMEM);
        }
        // SAFETY: plain host call; the socket is the guest's descriptor.
        let s = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
        if s < 0 {
            return fail(errno::EMFILE);
        }
        // SAFETY: a valid address of the length given.
        if crate::net::at_unix_path(&path, |a, l| unsafe { libc::bind(s, a, l) }) != Ok(0) {
            // SAFETY: the socket made above.
            unsafe { libc::close(s) };
            return fail(errno::ENOMEM);
        }
        // Room for the queue's events.
        let room: libc::c_int = 8 << 20;
        // SAFETY: a valid option value; plain host calls on the new socket.
        unsafe {
            libc::setsockopt(
                s,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&room as *const libc::c_int).cast(),
                4,
            );
            if flags & IN_NONBLOCK != 0 {
                libc::fcntl(s, libc::F_SETFL, libc::O_NONBLOCK);
            }
            if flags & IN_CLOEXEC != 0 {
                libc::fcntl(s, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
        let k = NEXT.fetch_add(1, Ordering::Relaxed);
        instances(|m| m.insert(k, path.clone()));
        fdmarks::mark(s, Mark::Inotify(k));
        s as i64
    }

    /// `inotify_add_watch(fd, path, mask)`: the watch descriptor.
    pub(crate) fn sys_inotify_add_watch(&mut self, fd: u64, path: u64, mask: u64) -> i64 {
        let mask = mask as u32;
        if mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0 {
            return err(errno::EINVAL);
        }
        if mask & IN_ALL_EVENTS == 0 {
            return err(errno::EINVAL);
        }
        let fd = fd as i32;
        // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a valid out-parameter.
        if fd < 0 || unsafe { libc::fstat(fd, &mut st) } != 0 {
            return err(errno::EBADF);
        }
        let Some(inst) = instance_of(fd) else { return err(errno::EINVAL) };
        let name = match uaccess::read_cstr(path, uaccess::PATH_MAX) {
            Ok(n) => n,
            Err(e) => return err(e),
        };
        let follow = mask & IN_DONT_FOLLOW == 0;
        let resolved = match self.fs().resolve(fcntl::AT_FDCWD as i32, &name, follow) {
            Ok(r) => r,
            Err(e) => return err(e),
        };
        let Some(s) = resolved_subject(&resolved) else {
            return err(errno::ENOENT);
        };
        if mask & IN_ONLYDIR != 0 && !s.dir {
            return err(errno::ENOTDIR);
        }
        // Read permission on it, by the effective ids.
        let nofollow = if follow { 0 } else { fcntl::AT_SYMLINK_NOFOLLOW };
        let r = self.sys_faccessat(fcntl::AT_FDCWD as u64, path, 4, fcntl::AT_EACCESS | nofollow);
        if r < 0 {
            return r;
        }
        let ns_path = resolved.ns_path.clone().unwrap_or_default();
        let mnt = self.fs().mount_ns().dir().to_vec();
        let kept = mask & (IN_ALL_EVENTS | IN_ONESHOT | IN_EXCL_UNLINK);
        let uid = self.creds.uid;
        let Some(r) = registry() else { return err(errno::ENOMEM) };
        let wd = r.update(|t| {
            if let Some(w) =
                t.watches.iter_mut().find(|w| w.inst == inst && w.dev == s.dev && w.ino == s.ino)
            {
                if mask & IN_MASK_CREATE != 0 {
                    return Err(errno::EEXIST);
                }
                w.mask = if mask & IN_MASK_ADD != 0 { w.mask | kept } else { kept };
                return Ok(w.wd);
            }
            let users: Vec<&Vec<u8>> =
                t.instances.iter().filter(|i| i.uid == uid).map(|i| &i.path).collect();
            let count = t.watches.iter().filter(|w| users.contains(&&w.inst)).count();
            if count as i64 >= t.tunable("max_user_watches") {
                return Err(errno::ENOSPC);
            }
            let i = t.instances.iter_mut().find(|i| i.path == inst).ok_or(errno::EINVAL)?;
            let wd = i.next_wd;
            i.next_wd += 1;
            t.watches.push(Watch {
                inst: inst.clone(),
                wd,
                dev: s.dev,
                ino: s.ino,
                mask: kept,
                ns_path,
                mnt,
            });
            Ok(wd)
        });
        match wd {
            Ok(wd) => wd as i64,
            Err(e) => err(e),
        }
    }

    /// `inotify_rm_watch(fd, wd)`.
    pub(crate) fn sys_inotify_rm_watch(&mut self, fd: u64, wd: u64) -> i64 {
        let fd = fd as i32;
        // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a valid out-parameter.
        if fd < 0 || unsafe { libc::fstat(fd, &mut st) } != 0 {
            return err(errno::EBADF);
        }
        let Some(inst) = instance_of(fd) else { return err(errno::EINVAL) };
        let wd = wd as i32;
        let known = registry()
            .is_some_and(|r| r.get().watches.iter().any(|w| w.inst == inst && w.wd == wd));
        if !known {
            return err(errno::EINVAL);
        }
        drop_watches(|w| w.inst == inst && w.wd == wd, 0);
        0
    }
}

/// An event's data that reads or writes descriptor `fd` (`IN_ACCESS`,
/// `IN_MODIFY`), after file call `nr` returned `r`.
pub fn after_io(nr: u64, a: &[u64; 6], r: i64) {
    use fwe_abi::nr as n;
    let io = matches!(
        nr,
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
            | n::FTRUNCATE
            | n::FALLOCATE
            | n::SENDFILE
            | n::SPLICE
            | n::COPY_FILE_RANGE
            | n::GETDENTS64
    );
    let any = matches!(nr, n::FTRUNCATE | n::FALLOCATE | n::GETDENTS64);
    if !io || r < 0 || (r == 0 && !any) || !watching() {
        return;
    }
    let (fd, mask) = match nr {
        n::GETDENTS64 => (a[0], IN_ACCESS),
        n::READ | n::READV | n::PREAD64 | n::PREADV | n::PREADV2 => (a[0], IN_ACCESS),
        n::WRITE
        | n::WRITEV
        | n::PWRITE64
        | n::PWRITEV
        | n::PWRITEV2
        | n::FTRUNCATE
        | n::FALLOCATE => (a[0], IN_MODIFY),
        n::SENDFILE => {
            raise_fd(a[1] as i32, IN_ACCESS);
            (a[0], IN_MODIFY)
        }
        n::SPLICE | n::COPY_FILE_RANGE => {
            raise_fd(a[0] as i32, IN_ACCESS);
            (a[2], IN_MODIFY)
        }
        _ => return,
    };
    raise_fd(fd as i32, mask);
}

fn raise_fd(fd: i32, mask: u32) {
    if watched_events() & mask == 0 || instance_of(fd).is_some() {
        return;
    }
    if let Some(s) = subject_of_fd(fd) {
        raise(&s, mask, 0);
    }
}

/// This module's locks a fork holds ([`crate::forklock`]): threads take
/// them outside the kernel lock, and a fork child takes them.
pub(crate) fn fork_locks() -> Vec<&'static dyn crate::forklock::ForkLock> {
    vec![&S]
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_laid_out_and_padded_as_linux_has_them() {
        let e = event(3, IN_CREATE, 7, b"abc");
        assert_eq!(e.len(), EVENT_SIZE + 16);
        assert_eq!(i32::from_ne_bytes(e[0..4].try_into().unwrap()), 3);
        assert_eq!(u32::from_ne_bytes(e[12..16].try_into().unwrap()), 16);
        assert_eq!(&e[16..20], b"abc\0");
        assert_eq!(event(1, IN_IGNORED, 0, b"").len(), EVENT_SIZE);
        // A name of 16 bytes takes 32, its NUL included.
        assert_eq!(event(1, IN_OPEN, 0, &[b'a'; 16]).len(), EVENT_SIZE + 32);
    }

    #[test]
    fn the_registry_round_trips() {
        let mut r = Registry::default();
        r.instances.push(Instance { owner: (1, 2), path: b"/p".to_vec(), uid: 0, next_wd: 3 });
        r.watches.push(Watch {
            inst: b"/p".to_vec(),
            wd: 2,
            dev: 4,
            ino: 5,
            mask: IN_OPEN,
            ns_path: b"/x".to_vec(),
            mnt: b"/ns".to_vec(),
        });
        let mut e = Enc::new();
        r.encode(&mut e);
        let b = e.into_bytes();
        let mut d = Dec::new(&b);
        let back = Registry::decode(&mut d);
        assert!(d.finish().is_ok());
        assert_eq!(back.instances, r.instances);
        assert_eq!(back.watches, r.watches);
        assert_eq!(back.tunable("max_queued_events"), MAX_QUEUED_EVENTS);
    }
}
