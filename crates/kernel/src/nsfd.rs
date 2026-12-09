//! Namespace descriptors: `/proc/<pid>/ns/<kind>` opened, what `setns`
//! joins and the `NS_GET_*` requests ask about.
//!
//! A descriptor names a namespace by kind, identity and the directory of
//! its shared record ([`crate::shared::Record`]; none for an initial
//! namespace other than the mount namespace, whose initial table is a
//! record too). The process keeps that against a descriptor standing for
//! it ([`crate::anonfd`], [`Mark::Ns`]), which `fstat` shows as nsfs shows
//! a namespace: its identity is the inode. `setns` joins the namespace the
//! descriptor names, as `unshare` moves to a new one.

use crate::fdmarks::{self, Mark};
use crate::{Kernel, Platform, uaccess};
use fwe_abi::clone::*;
use fwe_abi::{err, errno};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};

/// A namespace a descriptor names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NsRef {
    /// Its `CLONE_NEW*` type.
    pub kind: u64,
    /// Its identity (the number `/proc/<pid>/ns/<kind>` shows).
    pub id: u64,
    /// Its record's directory (none: the initial namespace of its kind).
    pub dir: Option<Vec<u8>>,
}

/// The `ioctl` requests on a namespace descriptor (`linux/nsfs.h`).
pub(crate) const NS_GET_USERNS: u64 = 0xb701;
pub(crate) const NS_GET_PARENT: u64 = 0xb702;
const NS_GET_NSTYPE: u64 = 0xb703;
const NS_GET_OWNER_UID: u64 = 0xb704;
const NS_GET_MNTNS_ID: u64 = 0x8008_b705;

/// The device nsfs's files are on.
pub const NSFS_DEV: (u32, u32) = (0, 4);

pub(crate) static FDS: crate::firstlock::Mutex<Option<HashMap<u32, NsRef>>> =
    crate::firstlock::Mutex::new(None);
static NEXT: AtomicU32 = AtomicU32::new(1);

fn with<R>(f: impl FnOnce(&mut HashMap<u32, NsRef>) -> R) -> R {
    let mut g = FDS.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(HashMap::new))
}

/// The `CLONE_NEW*` type of `/proc/<pid>/ns` entry `name`.
pub fn kind_of(name: &[u8]) -> Option<u64> {
    Some(match name {
        b"uts" => CLONE_NEWUTS,
        b"ipc" => CLONE_NEWIPC,
        b"net" => CLONE_NEWNET,
        b"pid" | b"pid_for_children" => CLONE_NEWPID,
        b"user" => CLONE_NEWUSER,
        b"cgroup" => CLONE_NEWCGROUP,
        b"mnt" => CLONE_NEWNS,
        _ => return None,
    })
}

/// The name a namespace of `CLONE_NEW*` type `kind` goes by.
pub fn name_of(kind: u64) -> &'static str {
    match kind {
        CLONE_NEWUTS => "uts",
        CLONE_NEWIPC => "ipc",
        CLONE_NEWNET => "net",
        CLONE_NEWPID => "pid",
        CLONE_NEWUSER => "user",
        CLONE_NEWCGROUP => "cgroup",
        _ => "mnt",
    }
}

/// The record directory, among a process's namespace records `dirs`, of
/// its namespace named `name` (`pid` for `pid_for_children`).
pub fn dir_among(name: &[u8], dirs: &[Vec<u8>]) -> Option<Vec<u8>> {
    let k: &[u8] = if name == b"pid_for_children" { b"pid" } else { name };
    let prefix = [format!("v{}-", crate::shared::FORMAT).as_bytes(), k, b"-"].concat();
    dirs.iter()
        .find(|d| d.rsplit(|&b| b == b'/').next().is_some_and(|n| n.starts_with(&prefix)))
        .cloned()
}

/// The namespace descriptor `fd` is, if it is one.
pub fn of(fd: i32) -> Option<NsRef> {
    match fdmarks::marked_if(fd, |m| matches!(m, Mark::Ns(_))) {
        Some(Mark::Ns(k)) => with(|m| m.get(&k).cloned()),
        _ => None,
    }
}

/// A read, write or copy of a namespace descriptor: refused (`EINVAL`),
/// as nsfs has neither. `None` for another descriptor.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn io(nr: u64, a: &[u64; 6]) -> Option<i64> {
    crate::anonfd::refuse_io(nr, a, is_ns)
}

/// Whether `fd` is a namespace's descriptor.
#[inline(never)]
fn is_ns(fd: i32) -> bool {
    of(fd).is_some()
}

/// What `/proc/self/fd/<fd>` links to for a namespace descriptor.
pub fn target(fd: i32) -> Option<Vec<u8>> {
    of(fd).map(|n| format!("{}:[{}]", name_of(n.kind), n.id).into_bytes())
}

/// `fd` is closed: what it named goes with its last descriptor.
pub fn closed(fd: i32) {
    // The mark first: finding another descriptor of the same file lists
    // them all.
    let Some(Mark::Ns(k)) = fdmarks::marked_if(fd, |m| matches!(m, Mark::Ns(_))) else {
        return;
    };
    if !fdmarks::shared_elsewhere(fd) {
        let gone = with(|m| {
            let dir = m.remove(&k)?.dir?;
            (!m.values().any(|n| n.dir.as_ref() == Some(&dir))).then_some(())
        });
        if gone.is_some() {
            crate::threadfs::publish_held();
        }
    }
}

/// The namespaces this process's namespace descriptors hold (records'
/// directories): a namespace lasts while a descriptor of it is open.
pub(crate) fn held_dirs() -> Vec<Vec<u8>> {
    // (A table never taken holds none.)
    if !FDS.taken() {
        return Vec::new();
    }
    table_dirs()
}

/// [`held_dirs`], of a table taken.
#[inline(never)]
fn table_dirs() -> Vec<Vec<u8>> {
    with(|m| {
        let mut v: Vec<Vec<u8>> = m.values().filter_map(|n| n.dir.clone()).collect();
        v.sort();
        v.dedup();
        v
    })
}

/// A new descriptor of namespace `n`, close-on-exec if `cloexec`.
pub fn open(n: NsRef, cloexec: bool) -> i64 {
    let fd = match crate::anonfd::new(cloexec) {
        Ok(fd) => fd,
        Err(e) => return err(e),
    };
    let k = NEXT.fetch_add(1, Ordering::Relaxed);
    let new = with(|m| {
        let new = n.dir.as_ref().is_some_and(|d| !m.values().any(|o| o.dir.as_ref() == Some(d)));
        m.insert(k, n);
        new
    });
    fdmarks::mark(fd, Mark::Ns(k));
    if new {
        crate::threadfs::publish_held();
    }
    fd as i64
}

/// Write the process's namespace descriptors into a fork snapshot or exec
/// state (the descriptors go with it: [`crate::fdmarks`]).
pub(crate) fn save(e: &mut crate::snapshot::Enc) {
    e.u32(NEXT.load(Ordering::Relaxed));
    with(|m| {
        e.u64(m.len() as u64);
        for (&k, n) in m.iter() {
            e.u32(k);
            e.u64(n.kind);
            e.u64(n.id);
            e.bool(n.dir.is_some());
            e.bytes(n.dir.as_deref().unwrap_or_default());
        }
    });
}

/// What [`save`] wrote, in the new process.
pub(crate) fn load(d: &mut crate::snapshot::Dec) {
    NEXT.store(d.u32(), Ordering::Relaxed);
    let count = d.count(29);
    for _ in 0..count {
        let (k, kind, id, some, dir) = (d.u32(), d.u64(), d.u64(), d.bool(), d.bytes());
        with(|m| m.insert(k, NsRef { kind, id, dir: some.then_some(dir) }));
    }
}

/// The namespace the record at `dir` (with identity `id`) is inside, for
/// a user or pid namespace: its parent's directory and identity (none for
/// one inside the initial namespace).
fn parent_of(kind: u64, dir: &[u8], id: u64) -> Option<Option<(Vec<u8>, u64)>> {
    match kind {
        CLONE_NEWUSER => crate::shared::Record::<crate::userns::UserNs>::join(dir, id)
            .ok()
            .map(|r| r.get().parent.clone()),
        CLONE_NEWPID => crate::shared::Record::<crate::pidns::PidNs>::join(dir, id)
            .ok()
            .map(|r| r.get().parent.clone()),
        _ => None,
    }
}

impl<P: Platform> Kernel<P> {
    /// Open the namespace `/proc/<pid>/ns/<name>` names, for a process in
    /// the namespaces whose record directories are `dirs` (the caller's,
    /// for `self`); `link` is its link's text, `kind:[id]`.
    pub(crate) fn open_ns(&self, name: &[u8], dirs: &[Vec<u8>], link: &[u8], flags: u64) -> i64 {
        match self.ns_ref(name, dirs, link) {
            Ok(n) => open(n, flags & fwe_abi::fcntl::O_CLOEXEC != 0),
            Err(e) => err(e),
        }
    }

    /// The namespace [`open_ns`](Self::open_ns) opens.
    pub(crate) fn ns_ref(&self, name: &[u8], dirs: &[Vec<u8>], link: &[u8]) -> Result<NsRef, i32> {
        let kind = kind_of(name).ok_or(errno::ENOENT)?;
        let id = link.iter().position(|&b| b == b'[').and_then(|o| {
            std::str::from_utf8(link[o + 1..].strip_suffix(b"]")?).ok()?.parse().ok()
        });
        let id = id.ok_or(errno::ENOENT)?;
        let dir = dir_among(name, dirs).or_else(|| {
            // The initial mount namespace's table is a record too.
            (kind == CLONE_NEWNS).then(|| self.fs().mount_ns().dir().to_vec())
        });
        Ok(NsRef { kind, id, dir })
    }

    /// An `ioctl` on namespace descriptor `fd`: `None` for another one.
    pub(crate) fn ns_ioctl(&mut self, fd: i32, req: u64, arg: u64) -> Option<i64> {
        let n = of(fd)?;
        let fresh = |n: NsRef| open(n, true);
        Some(match req {
            NS_GET_NSTYPE => n.kind as i64,
            NS_GET_OWNER_UID => {
                if n.kind != CLONE_NEWUSER {
                    return Some(err(errno::EINVAL));
                }
                let owner = n
                    .dir
                    .as_ref()
                    .and_then(|d| {
                        crate::shared::Record::<crate::userns::UserNs>::join(d, n.id).ok()
                    })
                    .map_or(0, |r| r.get().owner);
                let uid = crate::userns::to_ns(owner, false);
                match uaccess::write(arg, uid) {
                    Ok(()) => 0,
                    Err(e) => err(e),
                }
            }
            NS_GET_MNTNS_ID => {
                if n.kind != CLONE_NEWNS {
                    return Some(err(errno::EINVAL));
                }
                match uaccess::write(arg, n.id) {
                    Ok(()) => 0,
                    Err(e) => err(e),
                }
            }
            NS_GET_PARENT | NS_GET_USERNS => {
                if req == NS_GET_PARENT && !matches!(n.kind, CLONE_NEWPID | CLONE_NEWUSER) {
                    return Some(err(errno::EINVAL));
                }
                let kind = if req == NS_GET_PARENT { n.kind } else { CLONE_NEWUSER };
                // What is asked for: the parent (a user namespace's owner
                // is its parent); for another kind's owner, the user
                // namespace it was made in ([`crate::ns::owner_of`]; the
                // initial one for an initial namespace). `None`: there is
                // none (an initial namespace's parent); `Some(None)`: the
                // initial namespace.
                let wanted: Option<Option<(Vec<u8>, u64)>> =
                    if req == NS_GET_USERNS && n.kind != CLONE_NEWUSER {
                        Some(n.dir.as_deref().and_then(crate::ns::owner_of))
                    } else {
                        match &n.dir {
                            None => None,
                            Some(d) => match parent_of(kind, d, n.id) {
                                Some(p) => Some(p),
                                None => return Some(err(errno::EINVAL)),
                            },
                        }
                    };
                // Only one the caller can see, as Linux has it: its own, or
                // one its own is inside.
                let Some(wanted) = wanted else { return Some(err(errno::EPERM)) };
                if !self.reaches(kind, &wanted) {
                    return Some(err(errno::EPERM));
                }
                let init =
                    if kind == CLONE_NEWPID { crate::ns::INIT_PID } else { crate::ns::INIT_USER };
                match wanted {
                    Some((d, id)) => fresh(NsRef { kind, id, dir: Some(d) }),
                    None => fresh(NsRef { kind, id: init, dir: None }),
                }
            }
            _ => err(errno::ENOTTY),
        })
    }

    /// Whether the caller can join namespace `n`, as Linux's `setns` has
    /// it: `CAP_SYS_ADMIN` in a user namespace it joins; for another kind,
    /// `CAP_SYS_ADMIN` in the user namespace that owns it and in its own
    /// (and for a mount namespace `CAP_SYS_CHROOT` in its own too).
    fn may_join(&self, n: &NsRef) -> bool {
        use crate::caps::{CAP_SYS_ADMIN, CAP_SYS_CHROOT};
        let dir = n.dir.as_deref().unwrap_or_default();
        let c = &self.creds;
        match n.kind {
            CLONE_NEWUSER => c.has_in(dir, CAP_SYS_ADMIN),
            CLONE_NEWNS => {
                let owner = crate::mounts::store::Ns::join(dir, n.id)
                    .map_or_else(|_| Vec::new(), |m| m.table().owner.clone());
                c.has_in(&owner, CAP_SYS_ADMIN)
                    && c.has_own(CAP_SYS_CHROOT)
                    && c.has_own(CAP_SYS_ADMIN)
            }
            _ => {
                let owner = if dir.is_empty() { Vec::new() } else { crate::ns::owner_dir(dir) };
                c.has_in(&owner, CAP_SYS_ADMIN) && c.has_own(CAP_SYS_ADMIN)
            }
        }
    }

    /// Whether, from namespace `start` of `kind` (`None`: the initial one)
    /// and up through its parents, the caller's own is reached.
    fn reaches(&self, kind: u64, start: &Option<(Vec<u8>, u64)>) -> bool {
        let ns = &self.fs().ns;
        let own: Option<Vec<u8>> = if kind == CLONE_NEWPID {
            ns.pid.as_ref().map(|r| r.dir().to_vec())
        } else {
            ns.user.as_ref().map(|r| r.dir().to_vec())
        };
        let Some(own) = own else { return true };
        let mut at = start.clone();
        for _ in 0..64 {
            let Some((d, id)) = at else { return false };
            if d == own {
                return true;
            }
            at = parent_of(kind, &d, id).flatten();
        }
        false
    }

    /// `setns(fd, nstype)`: join the namespace `fd` names.
    pub(crate) fn sys_setns(&mut self, fd: u64, nstype: u64) -> i64 {
        let fd = fd as i32;
        // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a valid out-parameter.
        if fd < 0 || unsafe { libc::fstat(fd, &mut st) } != 0 {
            return err(errno::EBADF);
        }
        let Some(n) = of(fd) else { return err(errno::EINVAL) };
        let nstype = nstype as u32 as u64;
        if nstype != 0 && nstype != n.kind {
            return err(errno::EINVAL);
        }
        // A user namespace is joined, as Linux's `userns_install` has it,
        // only if it is not the caller's own, the caller is a single thread
        // and no other process shares its root and working directory
        // (`EINVAL`), before the capability is asked for.
        if n.kind == CLONE_NEWUSER {
            let own = self.fs().ns.user.as_ref().map(|r| r.dir().to_vec());
            if own == n.dir
                || crate::thread::live_threads() > 1
                || crate::fsshare::shared_with_others()
            {
                return err(errno::EINVAL);
            }
        }
        if !self.may_join(&n) {
            return err(errno::EPERM);
        }
        // A pid namespace (for the caller's children) is its own or one
        // below it, as Linux's `pidns_install` allows (`EINVAL`).
        if n.kind == CLONE_NEWPID && !self.reaches(CLONE_NEWPID, &n.dir.clone().map(|d| (d, n.id)))
        {
            return err(errno::EINVAL);
        }
        // A mount namespace is joined by a thread that shares its root and
        // working directory with no other thread or process.
        if n.kind == CLONE_NEWNS
            && (crate::threadfs::current().is_none() || crate::threadfs::shares())
            && (crate::thread::live_threads() > 1 || crate::fsshare::shared_with_others())
        {
            return err(errno::EINVAL);
        }
        if let Err(e) = self.own_view(false) {
            return err(e);
        }
        let r = self.join_ns(&n);
        if let Err(e) = r {
            return err(e);
        }
        self.namespaces_changed();
        0
    }

    /// Make namespace `n` the process's (for a pid namespace, its
    /// children's).
    fn join_ns(&mut self, n: &NsRef) -> Result<(), i32> {
        use crate::shared::Record;
        use std::sync::Arc;
        fn join<T: crate::shared::Data>(n: &NsRef) -> Result<Option<Arc<Record<T>>>, i32> {
            n.dir.as_ref().map(|d| Record::join(d, n.id).map(Arc::new)).transpose()
        }
        let fs = self.fs_mut();
        match n.kind {
            CLONE_NEWUTS => fs.ns.uts = join(n)?,
            CLONE_NEWIPC => fs.ns.ipc = join(n)?,
            CLONE_NEWNET => fs.ns.net = join(n)?,
            CLONE_NEWCGROUP => fs.ns.cgroup = join(n)?,
            CLONE_NEWPID => fs.ns.pid_children = join(n)?,
            CLONE_NEWUSER => {
                fs.ns.user = join(n)?;
                // In the namespace it joins, the caller has every
                // capability, as Linux gives it.
                self.creds.caps = crate::caps::Caps {
                    effective: crate::caps::ALL,
                    permitted: crate::caps::ALL,
                    inheritable: 0,
                    bounding: crate::caps::ALL,
                    ambient: 0,
                    securebits: 0,
                };
            }
            _ => {
                let dir = n.dir.as_ref().ok_or(errno::EINVAL)?;
                let ns = crate::mounts::store::Ns::join(dir, n.id)?;
                fs.set_mount_ns(Arc::new(ns));
                // At the namespace's root, as Linux leaves the caller.
                fs.set_root(b"/".to_vec(), b"/".to_vec(), None);
                fs.set_mounts(0, 0);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_and_records_are_named_as_proc_names_them() {
        assert_eq!(kind_of(b"pid_for_children"), Some(CLONE_NEWPID));
        assert_eq!(kind_of(b"time"), None);
        assert_eq!(name_of(CLONE_NEWNS), "mnt");
        let f = crate::shared::FORMAT;
        let dirs =
            vec![format!("/x/v{f}-uts-1-2-3").into_bytes(), format!("/x/v{f}-pid-4").into_bytes()];
        assert_eq!(dir_among(b"pid_for_children", &dirs), Some(dirs[1].clone()));
        assert_eq!(dir_among(b"net", &dirs), None);
    }
}
