//! What fwe has looked at in overlays' lower layers, kept, for every fwe
//! process.
//!
//! An overlay's lower layers do not change while it is mounted (Linux's
//! overlay requires it of them too): what a name in one is, found once,
//! holds for the mount's life. Each mount of an overlay is an instance of
//! its own ([`crate::overlay::Layers::instance`], as Linux's superblock),
//! which its binds, the namespaces copied from its own and the descriptors
//! opened through it share; what is kept is kept under it, so a later
//! mount of the same directories, which might hold other files by then,
//! starts afresh.
//!
//! What each name looked up in a lower layer on the host is ([`Seen`]),
//! by its path in the layer (which is its path in the overlay: fwe makes
//! no redirects), is kept in a record every fwe process maps
//! ([`crate::shared::Record`]), one for each instance: a process that
//! starts in a container's root finds what the others found, with no host
//! call. [`NAMES`] are kept of an instance at most; past it, they are let
//! go together. A process holds the records it used ([`held_dirs`]), and
//! one no process holds and no mount table shows goes
//! ([`crate::shared::collect`]).
//!
//! Each process keeps its own descriptors: each layer's top directory and
//! the directories walked through, the most recently used, [`FDS`] at most
//! in all, in fwe's reserved range (a guest's next descriptor takes the
//! lowest free number, as on Linux); one let go closes once nothing uses
//! it. A layer of fwe's store is in memory already, and the upper layer
//! changes: neither is kept here.

use crate::shared::{Data, Record};
use crate::snapshot::{Dec, Enc};
use std::collections::{HashMap, VecDeque};
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::sync::Arc;

/// The descriptors a process keeps open, of every layer's: its top
/// directory and the directories walked through. Past it, all are let go.
const FDS: usize = 128;

/// The names kept of one instance's layers. Past it, all are let go.
const NAMES: usize = 4096;

/// What a name in a lower layer is.
#[derive(Clone, Copy)]
pub enum Seen {
    Missing,
    /// A whiteout: the name is hidden in the layers below.
    Whiteout,
    /// A directory, opaque or not.
    Dir {
        opaque: bool,
    },
    /// Any other file, its host status.
    Other(libc::stat),
}

/// The names kept of one instance's lower layers, as its record holds
/// them.
#[derive(Clone, Default)]
pub struct Names {
    /// By layer index, by path in the layer.
    layers: Vec<HashMap<Vec<u8>, Seen>>,
    count: usize,
    /// Made since the record was last written: the names let go first
    /// (`cleared`), then those kept.
    cleared: bool,
    added: Vec<(u32, Vec<u8>, Seen)>,
}

impl Names {
    fn get(&self, index: usize, path: &[u8]) -> Option<Seen> {
        self.layers.get(index)?.get(path).copied()
    }

    fn put(&mut self, index: usize, path: Vec<u8>, seen: Seen) {
        if self.layers.len() <= index {
            self.layers.resize_with(index + 1, HashMap::new);
        }
        if self.layers[index].insert(path, seen).is_none() {
            self.count += 1;
        }
    }

    fn clear(&mut self) {
        self.layers.clear();
        self.count = 0;
    }
}

impl Data for Names {
    fn encode(&self, e: &mut Enc) {
        e.u64(self.count as u64);
        for (i, names) in self.layers.iter().enumerate() {
            for (path, seen) in names {
                put_name(e, i as u32, path, seen);
            }
        }
    }

    fn decode(d: &mut Dec) -> Self {
        let mut n = Names::default();
        for _ in 0..d.count(6) {
            let (i, path, seen) = get_name(d);
            n.put(i as usize, path, seen);
        }
        n
    }

    fn changes(&mut self, e: &mut Enc) -> bool {
        e.bool(std::mem::take(&mut self.cleared));
        let added = std::mem::take(&mut self.added);
        e.u64(added.len() as u64);
        for (i, path, seen) in &added {
            put_name(e, *i, path, seen);
        }
        true
    }

    fn apply(&mut self, d: &mut Dec) {
        if d.bool() {
            self.clear();
        }
        for _ in 0..d.count(6) {
            let (i, path, seen) = get_name(d);
            self.put(i as usize, path, seen);
        }
    }
}

fn put_name(e: &mut Enc, index: u32, path: &[u8], seen: &Seen) {
    e.u32(index);
    e.bytes(path);
    match seen {
        Seen::Missing => e.u8(0),
        Seen::Whiteout => e.u8(1),
        Seen::Dir { opaque } => {
            e.u8(2);
            e.bool(*opaque);
        }
        Seen::Other(st) => {
            e.u8(3);
            put_stat(e, st);
        }
    }
}

fn get_name(d: &mut Dec) -> (u32, Vec<u8>, Seen) {
    let index = d.u32();
    let path = d.bytes();
    let seen = match d.u8() {
        0 => Seen::Missing,
        1 => Seen::Whiteout,
        2 => Seen::Dir { opaque: d.bool() },
        _ => Seen::Other(get_stat(d)),
    };
    (index, path, seen)
}

/// The host's `stat`, field by field (its padding is no one's).
#[cfg(target_os = "macos")]
fn put_stat(e: &mut Enc, s: &libc::stat) {
    e.i32(s.st_dev);
    e.u32(s.st_mode.into());
    e.u32(s.st_nlink.into());
    e.u64(s.st_ino);
    e.u32(s.st_uid);
    e.u32(s.st_gid);
    e.i32(s.st_rdev);
    for t in [
        s.st_atime,
        s.st_atime_nsec,
        s.st_mtime,
        s.st_mtime_nsec,
        s.st_ctime,
        s.st_ctime_nsec,
        s.st_birthtime,
        s.st_birthtime_nsec,
    ] {
        e.i64(t);
    }
    e.i64(s.st_size);
    e.i64(s.st_blocks);
    e.i32(s.st_blksize);
    e.u32(s.st_flags);
    e.u32(s.st_gen);
}

#[cfg(target_os = "macos")]
fn get_stat(d: &mut Dec) -> libc::stat {
    // SAFETY: zeroed bytes are a valid `stat`.
    let mut s: libc::stat = unsafe { std::mem::zeroed() };
    s.st_dev = d.i32();
    s.st_mode = d.u32() as libc::mode_t;
    s.st_nlink = d.u32() as libc::nlink_t;
    s.st_ino = d.u64();
    s.st_uid = d.u32();
    s.st_gid = d.u32();
    s.st_rdev = d.i32();
    for t in [
        &mut s.st_atime,
        &mut s.st_atime_nsec,
        &mut s.st_mtime,
        &mut s.st_mtime_nsec,
        &mut s.st_ctime,
        &mut s.st_ctime_nsec,
        &mut s.st_birthtime,
        &mut s.st_birthtime_nsec,
    ] {
        *t = d.i64();
    }
    s.st_size = d.i64();
    s.st_blocks = d.i64();
    s.st_blksize = d.i32();
    s.st_flags = d.u32();
    s.st_gen = d.u32();
    s
}

#[cfg(not(target_os = "macos"))]
#[allow(clippy::unnecessary_cast)] // `st_nlink` and `st_blksize` are narrower on arm64
fn put_stat(e: &mut Enc, s: &libc::stat) {
    e.u64(s.st_dev);
    e.u32(s.st_mode);
    e.u64(s.st_nlink as u64);
    e.u64(s.st_ino);
    e.u32(s.st_uid);
    e.u32(s.st_gid);
    e.u64(s.st_rdev);
    for t in [s.st_atime, s.st_atime_nsec, s.st_mtime, s.st_mtime_nsec, s.st_ctime, s.st_ctime_nsec]
    {
        e.i64(t);
    }
    e.i64(s.st_size);
    e.i64(s.st_blocks);
    e.i64(s.st_blksize as i64);
}

#[cfg(not(target_os = "macos"))]
fn get_stat(d: &mut Dec) -> libc::stat {
    // SAFETY: zeroed bytes are a valid `stat`.
    let mut s: libc::stat = unsafe { std::mem::zeroed() };
    s.st_dev = d.u64() as _;
    s.st_mode = d.u32();
    s.st_nlink = d.u64() as _;
    s.st_ino = d.u64();
    s.st_uid = d.u32();
    s.st_gid = d.u32();
    s.st_rdev = d.u64() as _;
    for t in [
        &mut s.st_atime,
        &mut s.st_atime_nsec,
        &mut s.st_mtime,
        &mut s.st_mtime_nsec,
        &mut s.st_ctime,
        &mut s.st_ctime_nsec,
    ] {
        *t = d.i64();
    }
    s.st_size = d.i64();
    s.st_blocks = d.i64();
    s.st_blksize = d.i64() as _;
    s
}

/// The name of instance `instance`'s record (past `v<FORMAT>-`).
fn record_name(instance: u64) -> String {
    format!("layers-{instance:016x}")
}

/// The instance a record's name (past `v<FORMAT>-layers-`) is of.
pub fn instance_of(rest: &[u8]) -> Option<u64> {
    u64::from_str_radix(std::str::from_utf8(rest).ok()?, 16).ok()
}

/// One lower layer, as this process uses it.
pub struct Layer {
    /// Its top directory.
    pub root: Arc<OwnedFd>,
    index: usize,
    names: Arc<Record<Names>>,
}

/// What this process keeps.
#[derive(Default)]
struct Kept {
    /// The layers, by overlay instance and layer index.
    layers: HashMap<(u64, usize), Arc<Layer>>,
    /// The instances' records.
    records: HashMap<u64, Arc<Record<Names>>>,
    /// The directories walked through, open, by layer and path.
    dirs: HashMap<(u64, usize, Vec<u8>), Arc<OwnedFd>>,
    /// The directories' keys, the most recently used last.
    order: VecDeque<(u64, usize, Vec<u8>)>,
}

impl Kept {
    /// Let go of the descriptors when they would pass [`FDS`].
    fn room_for_one(&mut self) {
        if self.layers.len() + self.dirs.len() >= FDS {
            self.layers.clear();
            self.dirs.clear();
            self.order.clear();
        }
    }
}

static KEPT: crate::firstlock::Mutex<Option<Kept>> = crate::firstlock::Mutex::new(None);

fn kept() -> std::sync::MutexGuard<'static, Option<Kept>> {
    KEPT.lock().unwrap_or_else(|e| e.into_inner())
}

/// The directories of the records this process uses (it holds them, as
/// the process's record shows: [`crate::threadfs`]).
pub fn held_dirs() -> Vec<Vec<u8>> {
    // (Records never taken are none.)
    if !KEPT.taken() {
        return Vec::new();
    }
    kept_dirs()
}

/// [`held_dirs`], of records taken.
#[inline(never)]
fn kept_dirs() -> Vec<Vec<u8>> {
    kept()
        .as_ref()
        .map_or_else(Vec::new, |k| k.records.values().map(|r| r.dir().to_vec()).collect())
}

/// `open`'s descriptor, moved into fwe's reserved range.
fn aside(open: impl FnOnce() -> Result<OwnedFd, i32>) -> Result<OwnedFd, i32> {
    let fd = open()?.into_raw_fd();
    let high = crate::fdtable::reserve(fd)?;
    // SAFETY: the descriptor `reserve` made, ours alone.
    Ok(unsafe { OwnedFd::from_raw_fd(high) })
}

/// Lower layer `index` of overlay instance `instance`, whose top directory
/// `open` opens (the first time this process uses it).
pub fn layer(
    instance: u64,
    index: usize,
    open: impl FnOnce() -> Result<OwnedFd, i32>,
) -> Result<Arc<Layer>, i32> {
    let mut fresh = false;
    let l = {
        let mut k = kept();
        let k = k.get_or_insert_with(Kept::default);
        if let Some(l) = k.layers.get(&(instance, index)) {
            return Ok(l.clone());
        }
        let names = match k.records.get(&instance) {
            Some(r) => r.clone(),
            None => {
                let r = Arc::new(Record::named(&record_name(instance), 0, Names::default)?);
                k.records.insert(instance, r.clone());
                fresh = true;
                r
            }
        };
        k.room_for_one();
        let l = Arc::new(Layer { root: Arc::new(aside(open)?), index, names });
        k.layers.insert((instance, index), l.clone());
        l
    };
    if fresh {
        // Held from now on (with no record locked).
        crate::threadfs::publish_held();
    }
    Ok(l)
}

/// Directory `path` of lower layer `index` of overlay instance `instance`
/// (from its top), open: kept, or opened by `open` (from the descriptor
/// given, the layer's top) and kept.
pub fn dir(
    instance: u64,
    index: usize,
    layer: &Layer,
    path: &[u8],
    open: impl FnOnce(&OwnedFd) -> Result<OwnedFd, i32>,
) -> Result<Arc<OwnedFd>, i32> {
    let key = (instance, index, path.to_vec());
    let mut k = kept();
    let k = k.get_or_insert_with(Kept::default);
    if let Some(d) = k.dirs.get(&key).cloned() {
        if let Some(i) = k.order.iter().position(|p| *p == key) {
            let p = k.order.remove(i).expect("listed");
            k.order.push_back(p);
        }
        return Ok(d);
    }
    let d = Arc::new(aside(|| open(&layer.root))?);
    k.room_for_one();
    k.dirs.insert(key.clone(), d.clone());
    k.order.push_back(key);
    Ok(d)
}

impl Layer {
    /// What `path` (in the layer) is, if any fwe process looked before.
    pub fn seen(&self, path: &[u8]) -> Option<Seen> {
        self.names.get().get(self.index, path)
    }

    /// `path` (in the layer) is `seen`, for every fwe process. Kept by
    /// none if the record cannot take it (the next look looks again).
    pub fn keep(&self, path: &[u8], seen: Seen) {
        let _ = self.names.update(|n| {
            if n.count >= NAMES {
                n.clear();
                n.added.clear();
                n.cleared = true;
            }
            n.put(self.index, path.to_vec(), seen);
            n.added.push((self.index as u32, path.to_vec(), seen));
            Ok(())
        });
    }
}

/// This module's locks a fork holds ([`crate::forklock`]): threads take
/// them outside the kernel lock, and a fork child takes them.
pub(crate) fn fork_locks() -> Vec<&'static dyn crate::forklock::ForkLock> {
    vec![&KEPT]
}
#[cfg(test)]
mod tests {
    use super::*;

    fn some_dir() -> Result<OwnedFd, i32> {
        Ok(std::fs::File::open(std::env::temp_dir()).unwrap().into())
    }

    // Each runs in a process of its own: what is kept is the whole
    // process's, which another test's lookups in overlays can let go.
    #[test]
    fn an_instance_layer_is_opened_once_out_of_reach() {
        if !crate::alone::in_own_process(
            module_path!(),
            "an_instance_layer_is_opened_once_out_of_reach",
        ) {
            return;
        }
        let instance = crate::shared::unique();
        let a = layer(instance, 0, some_dir).unwrap();
        let b = layer(instance, 0, || panic!("opened again")).unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        use std::os::fd::AsRawFd;
        assert!(!crate::fdtable::guest_visible(a.root.as_raw_fd()));
        let other = layer(instance, 1, some_dir).unwrap();
        assert!(!Arc::ptr_eq(&a, &other));
        assert!(held_dirs().iter().any(|d| d.ends_with(record_name(instance).as_bytes())));
    }

    #[test]
    fn names_and_directories_are_kept() {
        if !crate::alone::in_own_process(module_path!(), "names_and_directories_are_kept") {
            return;
        }
        let instance = crate::shared::unique();
        let l = layer(instance, 0, some_dir).unwrap();
        assert!(l.seen(b"lib").is_none());
        l.keep(b"lib", Seen::Dir { opaque: true });
        assert!(matches!(l.seen(b"lib"), Some(Seen::Dir { opaque: true })));
        let d = dir(instance, 0, &l, b"lib", |_| some_dir()).unwrap();
        let again = dir(instance, 0, &l, b"lib", |_| panic!("opened again")).unwrap();
        assert!(Arc::ptr_eq(&d, &again));
    }

    #[test]
    fn names_round_trip_whole_and_as_changes() {
        // SAFETY: zeroed bytes are a valid `stat`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        st.st_ino = 77;
        st.st_size = 4096;
        st.st_mtime_nsec = 5;
        let mut n = Names::default();
        n.put(1, b"lib/file".to_vec(), Seen::Other(st));
        n.put(0, b"lib".to_vec(), Seen::Dir { opaque: false });
        n.put(0, b"gone".to_vec(), Seen::Whiteout);
        let mut e = Enc::new();
        n.encode(&mut e);
        let bytes = e.into_bytes();
        let whole = Names::decode(&mut Dec::new(&bytes));
        assert_eq!(whole.count, 3);
        let Some(Seen::Other(back)) = whole.get(1, b"lib/file") else { panic!("lost") };
        assert_eq!((back.st_ino, back.st_size, back.st_mtime_nsec), (77, 4096, 5));
        assert!(matches!(whole.get(0, b"gone"), Some(Seen::Whiteout)));
        // As changes: a clear, then a name.
        let mut c = whole.clone();
        c.clear();
        c.cleared = true;
        c.put(0, b"bin".to_vec(), Seen::Missing);
        c.added.push((0, b"bin".to_vec(), Seen::Missing));
        let mut e = Enc::new();
        assert!(c.changes(&mut e));
        let bytes = e.into_bytes();
        let mut other = whole;
        other.apply(&mut Dec::new(&bytes));
        assert_eq!(other.count, 1);
        assert!(matches!(other.get(0, b"bin"), Some(Seen::Missing)));
        assert!(other.get(1, b"lib/file").is_none());
    }
}
