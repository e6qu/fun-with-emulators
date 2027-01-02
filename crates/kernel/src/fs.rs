//! A root filesystem and path resolution.
//!
//! The guest sees a filesystem rooted at a host directory (the rootfs), with
//! what is mounted on it ([`crate::mounts`]): `/proc`, `/sys`, `/dev/shm` and
//! whatever the guest mounts. Guest paths are resolved component by
//! component, following symlinks ourselves, crossing into a mount where one
//! is attached and clamping `..` at the process's root, so a path can never
//! escape it — the containment `openat2(RESOLVE_IN_ROOT)` gives on Linux, done
//! by hand so it works on macOS too. With no rootfs configured the root is
//! the host `/`, which reproduces pass-through behaviour.
//!
//! A process's root is a path in its mount namespace's view (`/` until it
//! calls `chroot`, or `pivot_root` moves the namespace's root), and its
//! working directory a path from that root.
//!
//! Guest file descriptors are host file descriptors: an opened file's host fd
//! is handed back to the guest unchanged, so `read`, `write`, `lseek` and the
//! rest act on it directly.

use crate::host::{errno_to_linux, last_errno};
use crate::mounts::{self, FsType, Mount, Source, Table, store::Ns};
use crate::overlay::{self, Layers};
use fwe_abi::{errno, fcntl};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;

/// Maximum symlinks followed while resolving one path.
const MAX_SYMLINKS: u32 = 40;

/// The device nodes every Linux system has in `/dev`, which the guest finds
/// there whatever the rootfs holds: they are the host's own nodes (a rootfs
/// unpacked without privileges has none, and Linux mounts `/dev` over it).
/// The loop devices' nodes are there too ([`crate::loopdev::node_named`]).
const DEVICES: &[&[u8]] = &[b"null", b"zero", b"full", b"random", b"urandom", b"tty"];

/// The standard device node `absolute` (a path in the view) names by its
/// last two components (`…/dev/<name>`), if it names one. The GPU's
/// (`fwe-gpu`) is there where it is ([`crate::vulkan::device::present`]).
fn device_name(absolute: &[u8]) -> Option<&[u8]> {
    let (parent, name) = absolute.split_at(absolute.iter().rposition(|&b| b == b'/')? + 1);
    (parent.ends_with(b"/dev/")
        && (DEVICES.contains(&name)
            || crate::loopdev::node_named(name).is_some()
            || (name == b"fwe-gpu" && crate::vulkan::device::present())
            || (name == b"ntsync" && crate::ntsync::present())))
    .then_some(name)
}

/// fwe's Vulkan driver's files `absolute` names (`…/etc/vulkan/icd.d`, or a
/// name in it), from `icd.d` on, where the GPU is
/// ([`crate::vulkan::files`]).
fn vulkan_name(absolute: &[u8]) -> Option<&[u8]> {
    let place = crate::vulkan::files::PLACE;
    let at = if absolute.ends_with(place) {
        absolute.len() - place.len()
    } else {
        let (parent, _) = absolute.split_at(absolute.iter().rposition(|&b| b == b'/')?);
        parent.ends_with(place).then(|| parent.len() - place.len())?
    };
    if !crate::vulkan::device::present() {
        return None;
    }
    Some(&absolute[at + b"/etc/vulkan/".len()..])
}

/// Whether `absolute` names fwe's driconf file (`…/etc/drirc`), where the
/// GPU is ([`crate::vulkan::files::DRICONF`]).
fn is_driconf(absolute: &[u8]) -> bool {
    absolute.ends_with(crate::vulkan::files::DRICONF) && crate::vulkan::device::present()
}

/// The standard device node `absolute` names in the rootfs's own /dev,
/// wherever the rootfs is mounted (a sandbox's `pivot_root` puts it under
/// the new root, its /dev at `<put_old>/dev`): `absolute` is in mount `m`
/// at `rest` (inside it).
fn rootfs_device<'a>(
    absolute: &'a [u8],
    m: &Mount,
    rest: &[u8],
    root_host: &[u8],
) -> Option<&'a [u8]> {
    let name = device_name(absolute)?;
    (is_rootfs(m, root_host) && rest.strip_prefix(b"/dev/") == Some(name)).then_some(name)
}

/// `/dev` entries that are links into `/proc/self/fd`, as on Linux.
fn dev_link(absolute: &[u8]) -> Option<Vec<u8>> {
    let fd = match absolute {
        b"/dev/fd" => return Some(b"/proc/self/fd".to_vec()),
        b"/dev/stdin" => 0,
        b"/dev/stdout" => 1,
        b"/dev/stderr" => 2,
        _ => return None,
    };
    Some(format!("/proc/self/fd/{fd}").into_bytes())
}

/// The last host errno as a Linux errno.
fn e() -> i32 {
    errno_to_linux(last_errno())
}

fn cstr(bytes: &[u8]) -> Result<CString, i32> {
    CString::new(bytes).map_err(|_| errno::EINVAL)
}

/// Duplicate `fd` with close-on-exec set.
fn dup_cloexec(fd: i32) -> Result<OwnedFd, i32> {
    let new = crate::host::sys::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0);
    if new < 0 {
        return Err(e());
    }
    // SAFETY: [ffi] `new` is a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(new) })
}

/// The links at the top of macOS's sealed system volume, each to the
/// directory of its name in `/private`.
const SEALED_LINKS: [&[u8]; 3] = [b"tmp", b"var", b"etc"];

/// On the host's own root, absolute `path` with a link of [`SEALED_LINKS`]
/// followed, if it goes through one (a name follows it): the same way,
/// without the link to read.
fn through_sealed_link(path: &[u8]) -> Option<Vec<u8>> {
    let rest = path.strip_prefix(b"/")?;
    let rest = &rest[rest.iter().position(|&b| b != b'/')?..];
    let slash = rest.iter().position(|&b| b == b'/')?;
    SEALED_LINKS.contains(&&rest[..slash]).then(|| [b"/private/".as_slice(), rest].concat())
}

/// [`Fs::direct`] in view `v`: a path (from `dirfd`) the host can look up
/// in one call from the root, refusing any link (`*_NOFOLLOW_ANY`), where
/// it finds what the walk would: absolute or from the working directory,
/// no `..`, no mount on the way but the root's, no `/dev`, and no search
/// permission to check.
fn direct_in(v: &View, dirfd: i32, path: &[u8]) -> Option<Direct> {
    if path.is_empty() || path.last() == Some(&b'/') {
        return None;
    }
    // A relative path from the working directory: its path in front, as
    // the walk enters it.
    let joined;
    let path = if path.first() == Some(&b'/') {
        path
    } else if dirfd as i64 == fcntl::AT_FDCWD {
        joined = [v.cwd, b"/", path].concat();
        &joined[..]
    } else {
        return None;
    };
    let mut names = path.split(|&b| b == b'/').filter(|c| !c.is_empty() && *c != b".");
    let first = names.next()?;
    let more = names.clone().next().is_some();
    // `/dev`, fwe's Vulkan driver's files and its PipeWire module are
    // fwe's to answer.
    if first == b"dev"
        || names.clone().any(|c| c == b"..")
        || first == b".."
        || vulkan_name(path).is_some()
        || is_driconf(path)
        || crate::pipewire::is_module(path)
    {
        return None;
    }
    if access_checked(v) {
        return None;
    }
    let table = v.ns.table();
    if !table.expiring.is_empty() {
        return None;
    }
    let (m, rest) = table.locate(v.proc_root);
    let rootfs = matches!(&m.source, Source::Host(base) if base == v.root_host);
    let whole = m.root.split(|&b| b == b'/').all(|c| c.is_empty() || c == b".");
    if !rest.is_empty() || !whole || !rootfs {
        return None;
    }
    // No mount under the way's top directory but the root.
    let clear = |top: &[u8]| {
        !table.mounts.iter().any(|o| o.id != m.id && at_or_under_joined(&o.point, v.proc_root, top))
    };
    if !clear(first) {
        return None;
    }
    // (With room for "private/" and the NUL.)
    let mut name = Vec::with_capacity(path.len() + 10);
    // On the host's own root, the links of its sealed system volume
    // into `/private`, which never change, followed here: the host
    // follows no link in the call.
    if v.root_host == b"/" && more && SEALED_LINKS.contains(&first) {
        if !clear(b"private") {
            return None;
        }
        name.extend_from_slice(b"private/");
    }
    name.extend_from_slice(first);
    for c in names {
        name.push(b'/');
        name.extend_from_slice(c);
    }
    name.push(0);
    Some(Direct {
        dir: v.root,
        name: CString::from_vec_with_nul(name).ok()?,
        mount_id: m.id,
        mount_flags: m.flags,
        fstype: m.fstype,
        opened: None,
    })
}

/// Whether the normalized absolute path `path` is at or under
/// `mounts::join(dir, name)`, for a non-empty `name`, made without joining
/// them.
fn at_or_under_joined(path: &[u8], dir: &[u8], name: &[u8]) -> bool {
    let name = name.strip_prefix(b"/").unwrap_or(name);
    let Some(rest) = path.strip_prefix(dir) else { return false };
    let rest = if dir.last() == Some(&b'/') { Some(rest) } else { rest.strip_prefix(b"/") };
    rest.and_then(|r| r.strip_prefix(name))
        .is_some_and(|r| r.is_empty() || r.first() == Some(&b'/'))
}

/// The target of the link at `path` (from its root) in filesystem `id` of
/// fwe's store, if a link is there.
fn store_link(id: u64, path: &[u8]) -> Option<Vec<u8>> {
    let fs = crate::filestore::fs::get(id, false).ok()?;
    let t = fs.lock().ok()?;
    let mut ino = t.root();
    for comp in components(path) {
        ino = t.lookup(ino, &comp).ok()?;
    }
    let st = t.stat(ino).ok()?;
    (st.mode & crate::filestore::tree::S_IFMT == crate::filestore::tree::S_IFLNK)
        .then(|| t.readlink(ino).ok())
        .flatten()
}

/// Whether `path` ends in a slash after a name: it names a directory.
pub fn trailing_slash(path: &[u8]) -> bool {
    path.ends_with(b"/") && path.iter().any(|&b| b != b'/')
}

/// Split a path into components, dropping empty ones and ".".
fn components(path: &[u8]) -> Vec<Vec<u8>> {
    path.split(|&b| b == b'/').filter(|c| !c.is_empty() && c != b".").map(<[u8]>::to_vec).collect()
}

/// The name `execve` gives the thread of a program run by the path
/// `run_by`, as Linux's does: the path's last component (`exe` for
/// `/proc/self/exe`; a script's own, for a script), or, for a program
/// `execveat` ran through a descriptor (`/dev/fd/N`), the name of the file
/// `exe` (what the descriptor names), as Linux takes it then.
pub fn exec_name(run_by: &[u8], exe: &[u8]) -> Vec<u8> {
    let last = |p: &[u8]| p.rsplit(|&b| b == b'/').next().unwrap_or(p).to_vec();
    if run_by.starts_with(b"/dev/fd/") {
        let named = last(exe);
        named.strip_suffix(b" (deleted)").map_or(named.clone(), <[u8]>::to_vec)
    } else {
        last(run_by)
    }
}

/// `path` from `dir`, a path in fwe's `/proc` or `/sys` (`/proc/42/fd`),
/// kept in that filesystem: `..` stops at its root.
fn within_synthetic(dir: &[u8], path: &[u8]) -> Vec<u8> {
    let base: &[u8] = if dir.starts_with(b"/sys") { b"/sys" } else { b"/proc" };
    let inside = dir.strip_prefix(base).unwrap_or(b"/");
    let inside = if inside.is_empty() { &b"/"[..] } else { inside };
    mounts::join(base, &normalize(inside, path))
}

/// Lexically normalize `path` against the absolute `base`, clamping `..` at
/// the root. Used for the stored working directory, not for access.
pub fn normalize(base: &[u8], path: &[u8]) -> Vec<u8> {
    let mut stack: Vec<Vec<u8>> =
        if path.first() == Some(&b'/') { Vec::new() } else { components(base) };
    for comp in components(path) {
        if comp == b".." {
            stack.pop();
        } else {
            stack.push(comp);
        }
    }
    let mut out = Vec::with_capacity(1 + stack.iter().map(|c| c.len() + 1).sum::<usize>());
    for comp in &stack {
        out.push(b'/');
        out.extend_from_slice(comp);
    }
    if out.is_empty() {
        out.push(b'/');
    }
    out
}

/// A path the host looks up in one call ([`Fs::direct`]).
pub struct Direct {
    /// The rootfs's descriptor, which the [`Fs`] owns.
    pub dir: i32,
    /// The path below it.
    pub name: CString,
    pub mount_id: u32,
    pub mount_flags: u64,
    pub fstype: FsType,
    /// The file opened already to read, and its host metadata: a regular
    /// file or a directory [`open_fifo_unlocked`] opened for the locked
    /// open to take.
    pub opened: Option<(OwnedFd, libc::stat)>,
}

/// Links on the way of lookups that take one host call ([`Fs::direct`]):
/// one a lookup meets (the host's `*_NOFOLLOW_ANY` refuses it) is learnt,
/// its target read once ([`learn`](links::learn)); a later lookup through it is the
/// lookup of its target's path with the rest after it, made in one call
/// again ([`through`](links::through)), once the host has looked at the link itself
/// (one call that follows no link on its way) and found it the same file,
/// unchanged since (device, inode and change time: a link's target never
/// changes in place). So what it finds is what the walk would find now,
/// and Wine's way to every file (`dosdevices/z:`, a link to `/`) costs a
/// call more, not a walk.
#[cfg(target_os = "macos")]
pub(crate) mod links {
    use super::{AT_SYMLINK_NOFOLLOW_ANY, Direct, View, direct_in};

    /// A link learnt: the root it is in (the host's directory), where in
    /// it, the host's identity of it, and its target as a path in the
    /// root (normalized, with no leading `/`).
    #[derive(Clone)]
    pub(crate) struct Link {
        root: Vec<u8>,
        at: Vec<u8>,
        id: (u64, u64, i64, i64),
        target: Vec<u8>,
    }

    /// The links learnt (a few: Wine's drives), shared by the process's
    /// threads; a host fork MUST NOT copy it held ([`crate::forklock`]).
    pub(crate) static LINKS: crate::kept::Kept<Vec<Link>> = crate::kept::Kept::new(Vec::new());

    /// The most kept: the oldest goes first.
    const MOST: usize = 64;

    /// The host's identity of the file at `name` in root `dir`, looked at
    /// with no link followed on its way or at its end, if it is a link.
    fn link_id(dir: i32, name: &std::ffi::CStr) -> Result<Option<(u64, u64, i64, i64)>, i32> {
        let mut st: libc::stat = crate::host::sys::zeroed();
        // SAFETY: [ffi] the root's descriptor, a NUL-terminated name and a
        // valid out-parameter.
        if unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, AT_SYMLINK_NOFOLLOW_ANY) } != 0 {
            return Err(crate::host::last_errno().raw());
        }
        Ok((st.st_mode & libc::S_IFMT == libc::S_IFLNK).then_some((
            st.st_dev as u64,
            st.st_ino,
            st.st_ctime,
            st.st_ctime_nsec,
        )))
    }

    /// `d`, a one-call lookup, through the links learnt on its way: each
    /// the same link still, the lookup of its target's path with the rest
    /// after it. A link changed is forgotten, and the lookup goes on from
    /// before it (the host then refuses the link, and the walk follows it).
    pub(super) fn through(v: &View, mut d: Direct) -> Direct {
        if d.opened.is_some() {
            return d;
        }
        for _ in 0..8 {
            let name = d.name.to_bytes();
            let hit = LINKS.if_used().and_then(|l| {
                l.iter()
                    .find(|k| {
                        k.root == v.root_host
                            && name.starts_with(&k.at)
                            && name.get(k.at.len()) == Some(&b'/')
                    })
                    .cloned()
            });
            let Some(k) = hit else { return d };
            // The link's own way, as the lookup would find it.
            let Some(at) = direct_in(v, libc::AT_FDCWD, &[b"/", &k.at[..]].concat()) else {
                return d;
            };
            if link_id(at.dir, &at.name) != Ok(Some(k.id)) {
                LINKS.lock().retain(|o| !(o.root == k.root && o.at == k.at));
                return d;
            }
            let rest = &name[k.at.len()..];
            let path = [b"/", &k.target[..], rest].concat();
            match direct_in(v, libc::AT_FDCWD, &path) {
                Some(next) => d = next,
                None => return d,
            }
        }
        d
    }

    /// Learn the first link on the way of `d` (not its end, which the
    /// caller follows or not), whose lookup the host refused: its target,
    /// read from the directory it is in, opened with no link followed on
    /// the way.
    pub(super) fn learn(v: &View, d: Direct) {
        let name = d.name.to_bytes().to_vec();
        // A link at its end only: nothing to learn.
        if link_id(d.dir, &d.name) != Err(libc::ELOOP) {
            return;
        }
        for (i, _) in name.iter().enumerate().filter(|&(_, &b)| b == b'/') {
            let at = &name[..i];
            let Ok(c) = std::ffi::CString::new(at) else { return };
            match link_id(d.dir, &c) {
                // A directory on the way: on.
                Ok(None) => continue,
                Ok(Some(id)) => {
                    let Some(target) = read_link(d.dir, at) else { return };
                    let parent = at.iter().rposition(|&b| b == b'/').map_or(&at[..0], |p| &at[..p]);
                    let target = normalized(parent, &target);
                    let mut l = LINKS.lock();
                    l.retain(|o| !(o.root == v.root_host && o.at == at));
                    if l.len() >= MOST {
                        l.remove(0);
                    }
                    l.push(Link { root: v.root_host.to_vec(), at: at.to_vec(), id, target });
                    return;
                }
                Err(_) => return,
            }
        }
    }

    /// The target of the link at `at` in root `dir`: read from the
    /// directory holding it, opened with no link followed on its way.
    fn read_link(dir: i32, at: &[u8]) -> Option<Vec<u8>> {
        let (parent, last) = match at.iter().rposition(|&b| b == b'/') {
            Some(p) => (&at[..p], &at[p + 1..]),
            None => (&b"."[..], at),
        };
        let parent = std::ffi::CString::new(parent).ok()?;
        let last = std::ffi::CString::new(last).ok()?;
        // SAFETY: [ffi] the root's descriptor and a NUL-terminated name.
        let pfd = unsafe {
            libc::openat(
                dir,
                parent.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW_ANY | libc::O_CLOEXEC,
            )
        };
        if pfd < 0 {
            return None;
        }
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: [ffi] a directory just opened, a NUL-terminated name and a
        // buffer of its length.
        let n = unsafe { libc::readlinkat(pfd, last.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        crate::host::sys::close(pfd);
        (n > 0).then(|| {
            buf.truncate(n as usize);
            buf
        })
    }

    /// Link target `target`, of a link in directory `parent` (a path in
    /// the root with no link on it, as the host just found), as a path in
    /// the root: from the root if absolute, else from `parent`, its `.`
    /// and `..` taken out (`..` of the root is the root, as Linux has it).
    pub(crate) fn normalized(parent: &[u8], target: &[u8]) -> Vec<u8> {
        let full = super::normalize(&[b"/", parent].concat(), target);
        full.strip_prefix(b"/").unwrap_or(&full).to_vec()
    }
}

/// `fstatat`'s flag that refuses to follow a link anywhere in the path (a
/// last one is looked at itself). `libc` does not have it.
#[cfg(target_os = "macos")]
pub const AT_SYMLINK_NOFOLLOW_ANY: i32 = 0x0800;

/// A resolved path: the directory holding the final component, and its name.
pub struct Resolved {
    /// The directory, fwe's own (shared with a layer of an overlay kept
    /// open, [`crate::layercache`]).
    pub dir: Arc<OwnedFd>,
    /// Final component, or "." when the path names the directory itself.
    pub name: Vec<u8>,
    /// Where it is in the mount namespace's view, when known (not for a
    /// path relative to a directory outside the process's root).
    pub ns_path: Option<Vec<u8>>,
    /// The flags of the mount it is in (`MS_RDONLY` and the like).
    pub mount_flags: u64,
    /// The type of the filesystem it is in.
    pub fstype: FsType,
    /// The mount it is in (0 when not known).
    pub mount_id: u32,
    /// It is the root of a mount (which cannot be removed or renamed).
    pub mount_root: bool,
    /// Where it is in an overlay, when it is in one.
    pub ovl: Option<Ovl>,
    /// The directory of fwe's file store holding the name (the directory
    /// itself, for `.`), when it is in one (a tmpfs): `dir` is then an
    /// empty directory nothing is found or made in.
    pub store: Option<StoreDir>,
    /// What [`Resolved::prepare`] set up for a file being made in an
    /// overlay, which [`Resolved::finish`] puts in place.
    created: Option<overlay::Created>,
    /// The host's `lstat` of the name as the lookup saw it (`Err` with the
    /// host's error), when the lookup looked at it: callers that would
    /// look again take this.
    pub(crate) seen: Option<Result<libc::stat, i32>>,
}

/// Where a resolved name is in an overlay mount ([`crate::overlay`]).
pub struct Ovl {
    pub layers: Arc<Layers>,
    /// The overlay path of the directory holding the name (of the
    /// directory itself, for `.`).
    pub parent: Vec<u8>,
    /// What the name is there.
    pub found: overlay::Found,
}

impl Ovl {
    /// The overlay path of what was resolved.
    pub fn path(&self, name: &[u8]) -> Vec<u8> {
        if name == b"." { self.parent.clone() } else { mounts::join(&self.parent, name) }
    }
}

/// How a call is about to change what it resolved ([`Resolved::prepare`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Make it (it is missing).
    Create,
    /// Change the file that is there: its data or its metadata.
    Modify,
    /// Remove or rename it, which an overlay does its own way
    /// ([`crate::overlay::remove`], [`crate::overlay::rename`]): nothing
    /// to prepare but the check of the mount.
    Remove,
}

impl Resolved {
    pub fn name_c(&self) -> Result<CString, i32> {
        cstr(&self.name)
    }

    /// `EROFS` when the mount is read-only.
    pub fn writable(&self) -> Result<(), i32> {
        if self.mount_flags & mounts::ms::RDONLY != 0 { Err(errno::EROFS) } else { Ok(()) }
    }

    /// The target of the symbolic link the name is (`EINVAL` for another
    /// file).
    pub fn readlink(&self) -> Result<Vec<u8>, i32> {
        if let Some(d) = &self.store {
            let (ino, _) = d.find(&self.name)?;
            return d.fs.lock()?.readlink(ino);
        }
        let name = self.name_c()?;
        let mut target = vec![0u8; crate::uaccess::PATH_MAX];
        // SAFETY: [ffi] a NUL-terminated name in an open directory, and a
        // buffer of its length.
        let n = unsafe {
            libc::readlinkat(
                self.dir.as_raw_fd(),
                name.as_ptr(),
                target.as_mut_ptr().cast(),
                target.len(),
            )
        };
        if n < 0 {
            return Err(e());
        }
        target.truncate(n as usize);
        Ok(target)
    }

    /// The file of fwe's store the name is, if it is in the store
    /// (`ENOENT` where there is none).
    pub fn store_file(&self) -> Result<Option<crate::filestore::desc::File>, i32> {
        let Some(d) = &self.store else { return Ok(None) };
        let (ino, _) = d.find(&self.name)?;
        Ok(Some(crate::filestore::desc::File { fs: d.fs.id, ino }))
    }

    /// Something is there under the name (a mount's root too).
    pub fn exists(&self) -> bool {
        self.mount_root
            || match &self.ovl {
                Some(o) => !matches!(o.found, overlay::Found::Missing),
                None => self.lstat().is_some(),
            }
    }

    /// The host's `lstat` of the name: as the lookup saw it, or looked at
    /// now.
    pub(crate) fn lstat(&self) -> Option<libc::stat> {
        if let Some(seen) = self.seen {
            return seen.ok();
        }
        if let Some(d) = &self.store {
            let (ino, _) = d.find(&self.name).ok()?;
            return d.host_stat(ino).ok();
        }
        let name = self.name_c().ok()?;
        let mut st: libc::stat = crate::host::sys::zeroed();
        // SAFETY: [ffi] a live directory, a NUL-terminated name, a valid
        // out-parameter.
        let r = unsafe {
            libc::fstatat(self.dir.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
        };
        (r == 0).then_some(st)
    }

    /// Get ready for a call that is about to change what was resolved, as
    /// `how` says: `EROFS` on a read-only mount; in an overlay, the copy-up
    /// that puts it (or, to make it, its directory) in the upper layer,
    /// after which [`dir`](Self::dir) and [`name`](Self::name) are where the
    /// call acts. A call that makes a file calls [`finish`](Self::finish)
    /// once it has.
    pub fn prepare(&mut self, how: Change) -> Result<(), i32> {
        // A name to make that is there already is `EEXIST` before a
        // read-only mount's `EROFS`, as Linux's `filename_create` looks it
        // up first.
        if how == Change::Create && self.exists() {
            return Err(errno::EEXIST);
        }
        self.writable()?;
        // fwe's store makes and changes its files itself.
        if self.store.is_some() && self.ovl.is_none() {
            return Ok(());
        }
        // What it sets up is looked at afresh.
        self.seen = None;
        let Some(o) = &self.ovl else { return Ok(()) };
        let upper = o.layers.upper.is_some();
        let dir = match (&o.found, how) {
            (_, Change::Modify) if self.name == b"." => overlay::upper_dir(&o.layers, &o.parent)?,
            // Nothing there to change, or already in the upper layer.
            (overlay::Found::Missing, Change::Modify) => return Ok(()),
            (overlay::Found::Other { layer: 0, .. }, _) if upper => return Ok(()),
            (overlay::Found::Dir(d), _) if upper && d.dirs[0].is_some() => return Ok(()),
            (overlay::Found::Missing, Change::Create) => {
                let made = overlay::create(&o.layers, &o.parent, &self.name)?;
                (self.dir, self.store) = stand_in(&made.dir)?;
                self.name = made.target().to_vec();
                self.created = Some(made);
                return Ok(());
            }
            // Made already: the call fails as it would anywhere.
            (_, Change::Create) | (_, Change::Remove) => return Ok(()),
            (_, Change::Modify) => overlay::copy_up(&o.layers, &o.path(&self.name))?,
        };
        (self.dir, self.store) = stand_in(&dir)?;
        Ok(())
    }

    /// The layers of the overlay it is in, if it is in one.
    pub fn layers(&self) -> Option<Arc<Layers>> {
        self.ovl.as_ref().map(|o| o.layers.clone())
    }

    /// After [`prepare`](Self::prepare) for a file to be made in an
    /// overlay's upper layer of fwe's store, where a whiteout is at the
    /// name: the attribute a directory made in its place takes (the
    /// store's call replaces the whiteout, [`overlay::Created`]).
    pub fn over_whiteout(&self) -> Option<&'static [u8]> {
        self.created.as_ref().and_then(overlay::Created::over_whiteout)
    }

    /// Get ready for a `bind` to make a socket's node at what was
    /// resolved: in an overlay, the directory copied up, and a whiteout in
    /// the way removed from a host layer (the host makes the node where
    /// `bind` says, so it cannot be made aside and moved over the
    /// whiteout; the store's `bind` replaces one itself,
    /// [`Self::over_whiteout`]). With `host_root` (no root filesystem),
    /// the host's own directories are left to its checks.
    pub fn prepare_bind(&mut self, host_root: bool) -> Result<(), i32> {
        // A name there already is an address in use, which Linux finds
        // first; then a read-only mount takes no new node (`EROFS`), and a
        // caller needs to write and search the directory (`EACCES`), as for
        // any file it makes: the directory the node goes in, an overlay's
        // copied up.
        let made = match &self.ovl {
            Some(o) if !matches!(o.found, overlay::Found::Missing) => return Ok(()),
            Some(o) => {
                self.writable()?;
                let made = overlay::create(&o.layers, &o.parent, &self.name)?;
                (self.dir, self.store) = stand_in(&made.dir)?;
                Some(made)
            }
            None if self.lstat().is_some() => return Ok(()),
            None => None,
        };
        if self.store.is_none() {
            self.writable()?;
            let a = crate::creds::access();
            if let Some(st) = guest_stat(self.dir.as_raw_fd())
                && !(st.st_uid == 0 && st.st_gid == 0 && host_root)
                && !a.permits(&st, 2 | 1)
            {
                return Err(errno::EACCES);
            }
        }
        match made {
            Some(made) if matches!(made.dir, overlay::LDir::Store(_)) => self.created = Some(made),
            Some(made) if made.target() != made.name => {
                // SAFETY: [ffi] a NUL-terminated name in a live directory.
                if unsafe { libc::unlinkat(self.dir.as_raw_fd(), cstr(&made.name)?.as_ptr(), 0) }
                    != 0
                {
                    return Err(e());
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Put a file made after [`prepare`](Self::prepare) with
    /// [`Change::Create`] in place (`made`), or clear up after a call that
    /// failed to make it.
    pub fn finish(&mut self, made: bool) -> Result<(), i32> {
        match self.created.take() {
            Some(c) => {
                let r = c.finish(made);
                (self.dir, self.store) = stand_in(&c.dir)?;
                self.name = c.name.clone();
                r
            }
            None => Ok(()),
        }
    }

    fn plain(dir: OwnedFd, name: Vec<u8>) -> Resolved {
        Resolved {
            dir: out_of_reach(Arc::new(dir)),
            name,
            ns_path: None,
            mount_flags: 0,
            fstype: FsType::Ext4,
            mount_root: false,
            mount_id: 0,
            ovl: None,
            store: None,
            created: None,
            seen: None,
        }
    }
}

/// A directory of fwe's file store ([`crate::filestore`]): a tmpfs's.
#[derive(Clone)]
pub struct StoreDir {
    pub fs: Arc<crate::filestore::fs::Fs>,
    pub ino: crate::filestore::tree::Ino,
}

impl StoreDir {
    /// The directory at `path` (from the filesystem's root) of filesystem
    /// `id`, its names taken as they are (no link followed).
    pub fn at(id: u64, path: &[u8]) -> Result<StoreDir, i32> {
        let fs = crate::filestore::fs::get(id, false)?;
        let ino = {
            let t = fs.lock()?;
            let mut ino = t.root();
            for comp in components(path) {
                ino = t.lookup(ino, &comp)?;
                if t.stat(ino)?.mode & crate::filestore::tree::S_IFMT
                    != crate::filestore::tree::S_IFDIR
                {
                    return Err(errno::ENOTDIR);
                }
            }
            ino
        };
        Ok(StoreDir { fs, ino })
    }

    /// The status of `ino` of its filesystem, as the host's `stat` lays it
    /// out (the guest's owner and mode).
    pub fn host_stat(&self, ino: crate::filestore::tree::Ino) -> Result<libc::stat, i32> {
        self.host_stat_flags(ino).map(|(s, _)| s)
    }

    /// [`Self::host_stat`], with the inode's flags (`FS_*_FL`).
    pub fn host_stat_flags(
        &self,
        ino: crate::filestore::tree::Ino,
    ) -> Result<(libc::stat, u32), i32> {
        let t = self.fs.lock()?;
        let st = t.stat(ino)?;
        Ok((crate::filestore::io::host_stat(t.dev(), &st), st.flags))
    }

    /// What `name` is in it: its inode and status (`.` and `..` too).
    pub fn find(
        &self,
        name: &[u8],
    ) -> Result<(crate::filestore::tree::Ino, crate::filestore::tree::Stat), i32> {
        let t = self.fs.lock()?;
        let ino = t.lookup(self.ino, name)?;
        Ok((ino, t.stat(ino)?))
    }
}

/// Where the resolver stands in directory `d` of an overlay's layer: a
/// host directory's descriptor (a duplicate), or [`empty_dir`] with the
/// store's directory.
pub(crate) fn stand_in(d: &overlay::LDir) -> Result<(Arc<OwnedFd>, Option<StoreDir>), i32> {
    match d {
        // Shared, not copied: a layer's directory is fwe's own.
        overlay::LDir::Host(fd) => Ok((fd.clone(), None)),
        overlay::LDir::Store(s) => Ok((Arc::new(empty_dir()?), Some(s.clone()))),
    }
}

thread_local! {
    /// This thread is looking up an unmount's target, which is no use of
    /// the mount ([`Fs::resolve`], `MNT_EXPIRE`).
    pub static UNMOUNTING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The guest's view of the filesystem.
pub struct Fs {
    /// The rootfs: the host directory of the initial namespace's root
    /// mount, fwe's own descriptor of it.
    root: OwnedFd,
    /// Its host path.
    root_host: Vec<u8>,
    /// The mount namespace.
    mnt: Arc<Ns>,
    /// The process's root, a path in the namespace's view.
    proc_root: Vec<u8>,
    /// Current working directory, a normalized absolute path from the
    /// process's root.
    cwd: Vec<u8>,
    /// The mount it was entered through (0 when not known), which it stays
    /// in when another is mounted over it, as on Linux.
    cwd_mount: u32,
    /// Where the working directory is when a `chroot` left it outside the
    /// root (a path in the namespace's view): `getcwd` reports it
    /// unreachable, as Linux does, until the next `chdir`.
    cwd_outside: Option<Vec<u8>>,
    /// The mount the root was set in (0 when not known), which it stays in
    /// when another is mounted over it.
    root_mount: u32,
    /// The process whose directory in fwe's `/proc` the root, and the
    /// working directory, are in, if they are.
    root_pin: Option<ProcPin>,
    cwd_pin: Option<ProcPin>,
    umask: u32,
    proc: crate::procfs::ProcInfo,
    /// The process's other namespaces.
    pub ns: crate::ns::Namespaces,
}

impl Drop for Fs {
    fn drop(&mut self) {
        crate::fdtable::root_closed(self.root.as_raw_fd());
    }
}

/// A process's directory in fwe's `/proc` (`/proc/<pid>`) that a root or
/// working directory is in, kept with the process it is of.
///
/// Linux finds `/proc/self` as the walk reaches it, so a root changed to
/// `/proc/self/fdinfo` is that process's directory for good: once the
/// process ends, the directory is still there, and holds nothing. A walk
/// that starts in it fails, with `ESRCH` in its `fd` and `fdinfo` (whose
/// lookups Linux checks against the process), and `ENOENT` elsewhere.
/// Chromium's and Firefox's sandboxes empty their roots so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcPin {
    /// `/proc/<pid>`, a path in the namespace's view.
    pub dir: Vec<u8>,
    /// The process: its host pid and start time.
    pub host: (i32, u64),
}

impl ProcPin {
    /// Whether the process has ended (or its pid is another's now).
    fn gone(&self) -> bool {
        !crate::procreg::alive_kept(self.host)
    }

    pub(crate) fn save(p: &Option<ProcPin>, e: &mut crate::snapshot::Enc) {
        e.bool(p.is_some());
        if let Some(p) = p {
            e.bytes(&p.dir);
            e.i32(p.host.0);
            e.u64(p.host.1);
        }
    }

    pub(crate) fn load(d: &mut crate::snapshot::Dec) -> Option<ProcPin> {
        d.bool().then(|| ProcPin { dir: d.bytes(), host: (d.i32(), d.u64()) })
    }
}

/// A directory of fwe's own filesystems a path names
/// ([`Fs::synthetic_dir`]): its path in the mount namespace's view (which
/// can lie outside the process's root), and the process whose `/proc`
/// directory it is in, if it is in one.
pub(crate) struct SynthDir {
    pub ns: Vec<u8>,
    pub pin: Option<ProcPin>,
}

/// Where a path's walk starts in a directory of a process that has ended
/// ([`ProcPin`]): whether the path names that directory itself (it has no
/// component: Linux checks each one against the directory), and the errno
/// the walk fails with otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Gone {
    pub itself: bool,
    pub errno: i32,
}

impl Fs {
    /// Write the filesystem view into a fork snapshot. The root directory
    /// descriptor is inherited, so its number is enough.
    pub(crate) fn save(&self, e: &mut crate::snapshot::Enc) {
        use std::os::fd::AsRawFd;
        e.i32(self.root.as_raw_fd());
        e.bytes(&self.cwd);
        e.u32(self.cwd_mount);
        e.u32(self.root_mount);
        e.bytes(&self.root_host);
        e.bytes(self.mnt.dir());
        e.u64(self.mnt.id());
        e.bytes(&self.proc_root);
        e.u32(self.umask);
        e.bool(self.cwd_outside.is_some());
        e.bytes(self.cwd_outside.as_deref().unwrap_or_default());
        ProcPin::save(&self.root_pin, e);
        ProcPin::save(&self.cwd_pin, e);
        e.bytes(&self.proc.exe);
        e.bytes(&self.proc.cmdline);
        e.u32(self.proc.ncpu);
        e.bytes(&self.proc.hostname);
        // Inherited like the root's.
        e.i32(self.proc.exe_fd.unwrap_or(-1));
        e.bytes(&self.proc.auxv);
        self.ns.save(e);
    }

    /// The filesystem view [`Fs::save`] wrote, in a fork child.
    pub(crate) fn restore(d: &mut crate::snapshot::Dec) -> Fs {
        use std::os::fd::FromRawFd;
        let fd = d.i32();
        // SAFETY: [ffi] the parent's root descriptor, inherited at the same
        // number and owned by nothing else in this process.
        let root = unsafe { OwnedFd::from_raw_fd(fd) };
        crate::fdtable::root_is(fd);
        let cwd = d.bytes();
        let cwd_mount = d.u32();
        let root_mount = d.u32();
        let root_host = d.bytes();
        let (dir, id) = (d.bytes(), d.u64());
        let mnt = match Ns::join(&dir, id) {
            Ok(ns) => Arc::new(ns),
            // The parent is in it, so it exists; failing that, the rootfs's.
            Err(_) => Arc::new(
                Ns::initial(
                    &root_host,
                    Some(shm::store(&root_host).expect("the rootfs's /dev/shm")),
                )
                .expect("the initial mount namespace"),
            ),
        };
        let proc_root = d.bytes();
        let umask = d.u32();
        let outside = d.bool();
        let outside_at = d.bytes();
        Fs {
            root,
            cwd,
            cwd_mount,
            cwd_outside: outside.then_some(outside_at),
            root_mount,
            root_pin: ProcPin::load(d),
            cwd_pin: ProcPin::load(d),
            root_host,
            mnt,
            proc_root,
            umask,
            proc: crate::procfs::ProcInfo {
                exe: d.bytes(),
                cmdline: d.bytes(),
                ncpu: d.u32(),
                hostname: d.bytes(),
                exe_fd: Some(d.i32()).filter(|&fd| fd >= 0),
                auxv: d.bytes(),
            },
            ns: {
                let ns = crate::ns::Namespaces::load(d).unwrap_or_default();
                ns.activate();
                ns
            },
        }
    }

    /// Record the mount namespace and the process's root, for an `execve`
    /// that re-executes fwe ([`crate::Kernel::exec_state`]).
    pub(crate) fn save_view(&self, e: &mut crate::snapshot::Enc) {
        e.bytes(self.mnt.dir());
        e.u64(self.mnt.id());
        e.bytes(&self.proc_root);
        ProcPin::save(&self.root_pin, e);
        self.ns.save(e);
    }

    pub(crate) fn skip_view(d: &mut crate::snapshot::Dec) {
        let _ = (d.bytes(), d.u64(), d.bytes());
        let _ = ProcPin::load(d);
        let _ = crate::ns::Namespaces::load(d);
    }

    /// Take the mount namespace and root an exec state records, in a
    /// process fwe re-executed for a guest `execve`, before anything is
    /// looked up in them. A state with no view leaves the initial one.
    pub fn adopt_exec_view(&mut self, state: &[u8]) -> Result<(), String> {
        let mut d = crate::exec_state_body(state)?;
        if !d.bool() {
            return Ok(());
        }
        let (dir, id, root) = (d.bytes(), d.u64(), d.bytes());
        self.root_pin = ProcPin::load(&mut d);
        if dir != self.mnt.dir() {
            let ns = Ns::join(&dir, id)
                .map_err(|e| format!("joining the mount namespace: errno {e}"))?;
            self.mnt = Arc::new(ns);
        }
        self.proc_root = root;
        self.ns = crate::ns::Namespaces::load(&mut d)
            .map_err(|e| format!("joining the namespaces: errno {e}"))?;
        self.ns.activate();
        self.republish();
        Ok(())
    }

    /// Open `path` as the rootfs, or the host `/` when `path` is `None`.
    pub fn new(path: Option<&[u8]>) -> Result<Fs, i32> {
        let path = cstr(path.unwrap_or(b"/"))?;
        // SAFETY: [ffi] opening a directory by path.
        let fd = unsafe {
            libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
        };
        if fd < 0 {
            return Err(e());
        }
        // The root is fwe's: in the reserved range, out of the guest's
        // reach ([`crate::fdtable::reserve_root`]).
        let root = crate::fdtable::reserve_root(fd);
        crate::host::sys::close(fd);
        // SAFETY: [ffi] `root` is a fresh owned directory descriptor.
        let root = unsafe { OwnedFd::from_raw_fd(root?) };
        let root_host = fd_path(root.as_raw_fd()).unwrap_or_else(|| b"/".to_vec());
        let shm = shm::store(&root_host).inspect_err(|&e| {
            let name = fwe_abi::errno_name(e).unwrap_or("?");
            eprintln!("fwe: the rootfs's /dev/shm cannot be had: {name} ({e})");
        })?;
        let mnt = Arc::new(Ns::initial(&root_host, Some(shm))?);
        Ok(Fs {
            root,
            cwd: b"/".to_vec(),
            cwd_mount: 0,
            cwd_outside: None,
            root_mount: 0,
            root_pin: None,
            cwd_pin: None,
            root_host,
            mnt,
            proc_root: b"/".to_vec(),
            umask: 0o022,
            proc: crate::procfs::ProcInfo::default(),
            ns: crate::ns::Namespaces::default(),
        })
    }

    /// Show host directory `host` read-only at `point` (an absolute path
    /// whose parent is a directory; the root needs no directory for the
    /// point itself, as a path crosses into a mount by its name), in a
    /// mount namespace of the process's own, a copy of the rootfs's: other
    /// runs on the same root do not see it. For a program fwe runs from
    /// outside the root (gVisor's runsc, and the files it looks for beside
    /// itself).
    ///
    /// A point below a directory that is not there is refused (`ENOENT`),
    /// as Linux's `mount` refuses it: each name on the way to a mount is a
    /// directory a walk finds, one name at a time (Go's `EvalSymlinks`
    /// takes each with `lstat`).
    pub fn bind_host_read_only(&mut self, host: &[u8], point: &[u8]) -> Result<(), i32> {
        let parent = normalize(point, b"..");
        let dir = self.resolve(fcntl::AT_FDCWD as i32, &parent, true)?;
        if dir.lstat().is_none_or(|s| s.st_mode & libc::S_IFMT != libc::S_IFDIR) {
            return Err(errno::ENOENT);
        }
        let owner = self.mnt.table().owner.clone();
        let ns = self.mnt.copy(&owner)?;
        ns.update(|t| {
            Ok(t.mount(
                point,
                FsType::Ext4,
                Source::Host(host.to_vec()),
                b"/".to_vec(),
                mounts::ms::RDONLY | mounts::ms::NOSUID | mounts::ms::NODEV,
                host.to_vec(),
                b"ro".to_vec(),
            ))
        })?;
        self.mnt = Arc::new(ns);
        Ok(())
    }

    /// Set what the synthetic `/proc` files report of the process: the
    /// program `exe` (a relative one is taken against the working
    /// directory: `/proc/self/exe` is always absolute), its thread's name
    /// `named` ([`exec_name`]).
    pub fn set_proc_info(
        &mut self,
        exe: Vec<u8>,
        named: &[u8],
        cmdline: Vec<u8>,
        ncpu: u32,
        hostname: Vec<u8>,
    ) {
        let exe = if exe.starts_with(b"/") { exe } else { normalize(&self.cwd, &exe) };
        // The program's own path, not the links it was run through (such as
        // `/proc/self/exe`).
        let exe = if self.proc.exe_fd.is_some() { exe } else { self.program_path(&exe) };
        let exe_fd = self.proc.exe_fd;
        let auxv = std::mem::take(&mut self.proc.auxv);
        crate::procreg::own_program(&exe, named, &cmdline);
        crate::prmm::reset();
        crate::syscalls::publish_limits();
        // The program's file, for `/proc/self/maps`: through the descriptor
        // it was run by, if it has no path.
        let id = match exe_fd {
            Some(fd) => crate::fsops::linux_fstat(fd).ok().map(|st| (st.st_dev, st.st_ino)),
            None => self.file_id(&exe),
        };
        crate::maps::record().set_exe(exe.clone(), id.unwrap_or((0, 0)));
        // The program's file is busy while it runs (`ETXTBSY`).
        let host_id = match exe_fd {
            Some(fd) => crate::fsops::host_identity(fd),
            None => self.file_id(&exe),
        };
        if let Some((dev, ino)) = host_id {
            crate::textbusy::running(dev, ino);
        }
        crate::maps::publish();
        self.proc = crate::procfs::ProcInfo { exe, cmdline, ncpu, hostname, exe_fd, auxv };
    }

    /// The command line `/proc/self/cmdline` shows.
    pub fn proc_cmdline(&self) -> &[u8] {
        &self.proc.cmdline
    }

    /// The command line is `cmdline` from now on (`PR_SET_MM`'s argument
    /// range), for other processes' `/proc/<pid>/cmdline` too.
    pub fn set_proc_cmdline(&mut self, cmdline: Vec<u8>) {
        crate::procreg::own_cmdline(&cmdline);
        self.proc.cmdline = cmdline;
    }

    /// The program file is the one at guest path `exe` from now on
    /// (`PR_SET_MM_EXE_FILE`), as `/proc/<pid>/exe` and the maps name it.
    pub fn set_proc_exe(&mut self, exe: Vec<u8>) {
        crate::procreg::own_exe(&exe);
        let id = self.file_id(&exe).unwrap_or((0, 0));
        crate::maps::record().set_exe(exe.clone(), id);
        crate::maps::publish();
        self.proc.exe = exe;
        self.set_exe_fd(None);
    }

    /// The auxiliary vector the running program started with.
    pub fn auxv(&self) -> &[u8] {
        &self.proc.auxv
    }

    /// The running program started with the auxiliary vector `auxv` (its
    /// words, `AT_NULL` included), which `/proc/self/auxv` shows.
    pub fn set_auxv(&mut self, auxv: Vec<u8>) {
        // Other processes' `/proc/<pid>/auxv` too.
        crate::procreg::own_auxv(&auxv);
        self.proc.auxv = auxv;
    }

    /// The guest path of the file `path` names, its links followed (`path`
    /// itself if that cannot be found).
    pub fn program_path(&self, path: &[u8]) -> Vec<u8> {
        let mut p = path.to_vec();
        for _ in 0..40 {
            use crate::procfs::Entry;
            match self.synthetic(fcntl::AT_FDCWD as i32, &p) {
                Some(Entry::Symlink(t)) if t.starts_with(b"/") => p = t,
                Some(Entry::Fd { fd, .. }) => return self.fd_target(fd),
                Some(_) => return p,
                None => break,
            }
        }
        let Ok(r) = self.resolve(fcntl::AT_FDCWD as i32, &p, true) else { return p };
        // Where its host path is, the file never opened ([`crate::reclocks`]).
        match host_path_in(r.dir.as_raw_fd(), &r.name) {
            Some(host) => self.host_to_guest(&host).unwrap_or(host),
            None => p,
        }
    }

    /// Hold `fd` (fwe's, in the reserved range) as the running program's
    /// open file, which `/proc/self/exe` reaches whatever becomes of its
    /// path, as Linux's `exe_file` is held ([`Fs::open_program`]); set
    /// before [`Fs::set_proc_info`], for a program with no path, it names
    /// the program too. The descriptor held before is closed.
    pub fn set_exe_fd(&mut self, fd: Option<i32>) {
        if let Some(old) = self.proc.exe_fd
            && Some(old) != fd
        {
            // What fwe keeps of it goes with it (a detached tree it held).
            crate::mountapi::closed(old);
            crate::fdmarks::closed(old);
            crate::host::sys::close(old);
        }
        self.proc.exe_fd = fd;
    }

    /// What the descriptor of the running program names (see
    /// [`set_exe_fd`](Self::set_exe_fd)).
    pub fn exe_fd_target(&self) -> Option<Vec<u8>> {
        self.proc.exe_fd.map(|fd| self.fd_target(fd))
    }

    /// The descriptor `path` reaches when it names an open file through
    /// one (`/dev/fd/N` or `/proc/self/fd/N`, or `/proc/self/exe` of a
    /// program run that way), which is then read and executed through the
    /// descriptor, as Linux runs the open file whatever has become of its
    /// path.
    pub fn exec_fd(&self, path: &[u8]) -> Option<i32> {
        match self.synthetic(fcntl::AT_FDCWD as i32, path)? {
            crate::procfs::Entry::Fd { fd, .. } => Some(fd),
            _ => None,
        }
    }

    /// The program `path` names, a `/proc` link such as `/proc/self/exe`
    /// followed to where it leads (the process that runs it next would
    /// find its own there), as a path a new process can open.
    pub fn exec_target(&self, path: &[u8]) -> Vec<u8> {
        let mut p = path.to_vec();
        for _ in 0..8 {
            match self.synthetic(fcntl::AT_FDCWD as i32, &p) {
                Some(crate::procfs::Entry::Symlink(t)) if t.starts_with(b"/") => p = t,
                _ => break,
            }
        }
        p
    }

    /// The host path of the rootfs, or `None` when the root is the host `/`
    /// (pass-through). Used to root `AF_UNIX` socket paths.
    pub fn root_host_path(&self) -> Option<std::path::PathBuf> {
        if self.root_host == b"/" {
            None
        } else {
            use std::os::unix::ffi::OsStrExt;
            Some(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&self.root_host)))
        }
    }

    /// The directories of the shared records of the process's namespaces,
    /// for its record ([`crate::procreg`]).
    pub fn ns_dirs(&self) -> Vec<Vec<u8>> {
        let mut d = vec![self.mnt.dir().to_vec()];
        d.extend(self.ns.dirs());
        d
    }

    /// The mount namespace.
    pub fn mount_ns(&self) -> &Arc<Ns> {
        &self.mnt
    }

    /// The mount table as it is now.
    pub fn mounts(&self) -> Arc<Table> {
        self.mnt.table()
    }

    /// A copy of this view, for a thread to have as its own
    /// ([`crate::threadfs`]), with its own descriptor of the rootfs.
    pub fn copy(&self) -> Result<Fs, i32> {
        // In fwe's own range, out of the guest's reach (a program that
        // closes or replaces its descriptors cannot take the root).
        let root = crate::fdtable::dup_reserved(self.root.as_raw_fd())?;
        // SAFETY: [ffi] a fresh descriptor of fwe's, owned by nothing else.
        let root = unsafe { OwnedFd::from_raw_fd(root) };
        Ok(Fs {
            root,
            root_host: self.root_host.clone(),
            mnt: self.mnt.clone(),
            proc_root: self.proc_root.clone(),
            cwd: self.cwd.clone(),
            cwd_mount: self.cwd_mount,
            cwd_outside: self.cwd_outside.clone(),
            root_mount: self.root_mount,
            root_pin: self.root_pin.clone(),
            cwd_pin: self.cwd_pin.clone(),
            umask: self.umask,
            proc: self.proc.clone(),
            ns: self.ns.clone(),
        })
    }

    /// Take `from`'s root, working directory and umask: a thread that
    /// shares them changed them ([`crate::threadfs::share_view`]).
    pub fn set_view(&mut self, from: &Fs) {
        self.set_shared_view(&from.shared_view());
    }

    /// The part of the view threads, and processes made with `CLONE_FS`,
    /// share: the root, the working directory and the umask.
    pub fn shared_view(&self) -> crate::fsshare::View {
        crate::fsshare::View {
            root: self.proc_root.clone(),
            cwd: self.cwd.clone(),
            cwd_outside: self.cwd_outside.clone(),
            root_mount: self.root_mount,
            cwd_mount: self.cwd_mount,
            root_pin: self.root_pin.clone(),
            cwd_pin: self.cwd_pin.clone(),
            umask: self.umask,
        }
    }

    /// Take `v` ([`Fs::shared_view`] of a view that shares this one's).
    pub fn set_shared_view(&mut self, v: &crate::fsshare::View) {
        self.proc_root = v.root.clone();
        self.cwd = v.cwd.clone();
        self.cwd_mount = v.cwd_mount;
        self.cwd_outside = v.cwd_outside.clone();
        self.root_mount = v.root_mount;
        self.root_pin = v.root_pin.clone();
        self.cwd_pin = v.cwd_pin.clone();
        self.umask = v.umask;
        self.republish();
    }

    /// Move to the mount namespace `ns` (`unshare`, `setns`), keeping the
    /// root and working directory at the same paths.
    pub fn set_mount_ns(&mut self, ns: Arc<Ns>) {
        self.mnt = ns;
        self.republish();
    }

    /// The process's root, a path in the namespace's view.
    pub fn proc_root(&self) -> &[u8] {
        &self.proc_root
    }

    /// The process whose directory in fwe's `/proc` the root is in, if it is.
    pub fn root_pin(&self) -> Option<&ProcPin> {
        self.root_pin.as_ref()
    }

    /// Make the namespace path `root` the process's root (`chroot`), or
    /// keep it while the namespace's root moved (`pivot_root`), with the
    /// working directory `cwd` from it.
    pub fn set_root(&mut self, root: Vec<u8>, cwd: Vec<u8>, pin: Option<ProcPin>) {
        self.proc_root = root;
        self.cwd = cwd;
        self.root_pin = pin;
        self.republish();
    }

    /// The mounts the root and the working directory are in now (0: not
    /// known), as `chroot`, `pivot_root` and `setns` leave them.
    pub fn set_mounts(&mut self, root: u32, cwd: u32) {
        self.root_mount = root;
        self.cwd_mount = cwd;
    }

    /// The mount the working directory is in, if fwe knows it.
    pub fn cwd_mount(&self) -> Option<u32> {
        (self.cwd_mount != 0).then_some(self.cwd_mount)
    }

    /// The mount the root is in, if fwe knows it.
    pub fn root_mount(&self) -> Option<u32> {
        (self.root_mount != 0).then_some(self.root_mount)
    }

    /// The namespace path of `path`, an absolute guest path.
    pub fn to_ns(&self, path: &[u8]) -> Vec<u8> {
        to_ns(&self.proc_root, path)
    }

    /// The guest path of the namespace path `ns`, if it is under the
    /// process's root.
    pub fn from_ns(&self, ns: &[u8]) -> Option<Vec<u8>> {
        from_ns(&self.proc_root, ns)
    }

    /// Where the walk goes on from the synthetic link `path` (relative to
    /// `dirfd`) to `target`, as a directory descriptor and a path from
    /// it: `target` from the root if absolute, else from the link's own
    /// directory, as Linux's walk goes on. That directory can be outside
    /// the root (`self` in a `/proc` a `chroot` left the working directory
    /// in), where no path from the root leads.
    pub fn link_target(&self, dirfd: i32, path: &[u8], target: &[u8]) -> (i32, Vec<u8>) {
        if target.first() == Some(&b'/') {
            return (fcntl::AT_FDCWD as i32, target.to_vec());
        }
        let named = path.strip_suffix(b"/").unwrap_or(path);
        let dir = match named.iter().rposition(|&b| b == b'/') {
            Some(i) => &named[..=i],
            None => &b""[..],
        };
        (dirfd, [dir, target].concat())
    }

    /// The mount the absolute guest path `path` is in (taken lexically),
    /// and the path inside its filesystem.
    pub fn mount_of(&self, path: &[u8]) -> (Mount, Vec<u8>) {
        self.mount_of_ns(&self.to_ns(path))
    }

    /// `f` of the mount `path` is in and the rest of `path` inside it, as
    /// [`mount_of`](Self::mount_of) finds them, the mount lent, not copied.
    pub fn with_mount_of<R>(&self, path: &[u8], f: impl FnOnce(&Mount, &[u8]) -> R) -> R {
        let table = self.mnt.table();
        let (m, rest) = table.locate(&self.to_ns(path));
        f(m, &rest)
    }

    /// [`mount_of`](Self::mount_of) for a path in the namespace's view.
    pub fn mount_of_ns(&self, ns: &[u8]) -> (Mount, Vec<u8>) {
        let table = self.mnt.table();
        let (m, rest) = table.locate(ns);
        let fs_path = m.fs_path(&rest);
        (m.clone(), fs_path)
    }

    /// As [`synthetic`](Self::synthetic), following a symbolic link of the
    /// host's that `path` ends in (`/etc/mtab` to `/proc/self/mounts`, say):
    /// what the link leads to, if that is fwe's.
    pub fn synthetic_followed(&self, dirfd: i32, path: &[u8]) -> Option<crate::procfs::Entry> {
        if let Some(e) = self.synthetic(dirfd, path) {
            return Some(e);
        }
        self.synthetic(fcntl::AT_FDCWD as i32, &self.synthetic_target(dirfd, path)?)
    }

    /// The path in fwe's `/proc` or `/sys` that the host's symbolic link
    /// `path` ends in leads to (through further links of the host's), if
    /// it leads there.
    pub fn synthetic_target(&self, dirfd: i32, path: &[u8]) -> Option<Vec<u8>> {
        let mut at = self.absolute(dirfd, path)?;
        for _ in 0..40 {
            let r = self.resolve(fcntl::AT_FDCWD as i32, &at, false).ok()?;
            let target = r.readlink().ok().filter(|t| !t.is_empty())?;
            at = if target.starts_with(b"/") {
                target
            } else {
                mounts::join(&normalize(&at, b".."), &target)
            };
            if self.synthetic(fcntl::AT_FDCWD as i32, &at).is_some() {
                return Some(at);
            }
        }
        None
    }

    /// The namespace bound to `path` (an nsfs mount) when the path reaches
    /// it through a symbolic link of its directories (`/var/run` to `/run`):
    /// looked for only while one is bound somewhere.
    fn bound_ns_through_links(&self, dirfd: i32, path: &[u8]) -> Option<crate::nsfd::NsRef> {
        let table = self.mnt.table();
        if !table.mounts.iter().any(|m| m.fstype == FsType::Nsfs) {
            return None;
        }
        let (parent, name) = match path.iter().rposition(|&b| b == b'/') {
            Some(0) => (&b"/"[..], &path[1..]),
            Some(i) => (&path[..i], &path[i + 1..]),
            None => (&b"."[..], path),
        };
        if name.is_empty() || name == b"." || name == b".." {
            return None;
        }
        let dir = self.resolve(dirfd, parent, true).ok()?.ns_path?;
        let at = mounts::join(&dir, name);
        let (m, rest) = table.locate(&at);
        match &m.source {
            Source::Ns(n) if m.fstype == FsType::Nsfs && rest.is_empty() => Some(n.clone()),
            _ => None,
        }
    }

    /// A synthetic `/proc` or `/sys` entry for `path` (from `dirfd`), if it
    /// names one.
    pub fn synthetic(&self, dirfd: i32, path: &[u8]) -> Option<crate::procfs::Entry> {
        use crate::lookups::{Kind, counted};
        let entry = self.synthetic_uncounted(dirfd, path);
        if let Some(e) = &entry {
            counted(Kind::Synthetic);
            if matches!(e, crate::procfs::Entry::Missing(errno::ENOENT)) {
                counted(Kind::Absent);
            }
        }
        entry
    }

    /// [`Self::synthetic`]'s lookup.
    fn synthetic_uncounted(&self, dirfd: i32, path: &[u8]) -> Option<crate::procfs::Entry> {
        if path.is_empty() {
            // Names nothing (`AT_EMPTY_PATH` is the callers' to handle).
            return None;
        }
        // A walk that starts in a directory of a process that has ended:
        // the directory, or nothing.
        if let Some(g) = self.gone_walk(dirfd, path) {
            return Some(if g.itself {
                crate::procfs::Entry::Dir
            } else {
                crate::procfs::Entry::Missing(g.errno)
            });
        }
        // Relative to a detached tree of `proc` or `sysfs` (crun reaches
        // `/proc` through one it makes with `fsmount`): that filesystem's
        // file, whatever is mounted where.
        if path.first() != Some(&b'/')
            && let Some((fstype, root)) = crate::mountapi::detached_synthetic(dirfd)
        {
            let base = if fstype == FsType::Proc { &b"/proc"[..] } else { &b"/sys"[..] };
            let absolute = mounts::join(base, &normalize(&root, path));
            if let Some(link) = own_link(&absolute, path) {
                return Some(link);
            }
            return self.synthetic_entry(absolute);
        }
        // Relative to a synthetic directory its path no longer leads to:
        // its own filesystem's file.
        if path.first() != Some(&b'/')
            && let Some(fs) = self.synthetic_dir_off_path(dirfd)
        {
            let absolute = within_synthetic(&fs, path);
            if let Some(link) = own_link(&absolute, path) {
                return Some(link);
            }
            return self.synthetic_entry(absolute);
        }
        // As `absolute_ns`, the mount located once where no link of fwe's
        // store can lead elsewhere.
        let named = self.absolute_ns_named(dirfd, path)?;
        let table = self.mnt.table();
        let (mut m, mut rest) = table.locate(&named);
        if matches!(m.source, Source::Store(_))
            && let Some(ns) = self.through_store_links(&named)
        {
            (m, rest) = table.locate(&ns);
        }
        let fs_path = m.fs_path(&rest);
        if m.fstype != FsType::Nsfs
            && let Some(n) = self.bound_ns_through_links(dirfd, path)
        {
            return Some(crate::procfs::Entry::Ns(n));
        }
        self.synthetic_in(m, fs_path)
    }

    /// The path a walk of `ns` (a path in the namespace's view) reaches
    /// through the links of fwe's store among its directories
    /// (its last name is left as it is, for the caller to follow or not),
    /// if one changed it: looked for only in a store mount (a tmpfs) that
    /// one of fwe's own filesystems is mounted inside. gVisor's sandbox
    /// makes its `/proc` a tmpfs whose `self` links to a `proc` mounted in
    /// it, and runs a program by its descriptor's link there
    /// (`/proc/self/fd/N`).
    fn through_store_links(&self, ns: &[u8]) -> Option<Vec<u8>> {
        let table = self.mnt.table();
        let (m, _) = table.locate(ns);
        let Source::Store(_) = &m.source else { return None };
        if !table
            .mounts
            .iter()
            .any(|o| o.source == Source::Synthetic && mounts::under(&o.point, &m.point).is_some())
        {
            return None;
        }
        let mut at = ns.to_vec();
        let mut changed = false;
        'walk: for _ in 0..MAX_SYMLINKS {
            let comps = components(&at);
            let mut prefix = b"/".to_vec();
            let dirs = comps.len().saturating_sub(1);
            for (i, c) in comps[..dirs].iter().enumerate() {
                let next = mounts::join(&prefix, c);
                let (mount, rest) = table.locate(&next);
                if let Source::Store(id) = &mount.source
                    && let Some(target) = store_link(*id, &mount.fs_path(&rest))
                {
                    let base = if target.first() == Some(&b'/') {
                        self.to_ns(&normalize(b"/", &target))
                    } else {
                        normalize(&prefix, &target)
                    };
                    at = normalize(&base, &comps[i + 1..].join(&b'/'));
                    changed = true;
                    continue 'walk;
                }
                prefix = next;
            }
            return changed.then_some(at);
        }
        None
    }

    /// The path in its filesystem of `fs_path` in mount `m` of one of fwe's
    /// own filesystems, as [`synthetic_ino`] takes it: `/proc/...` and
    /// `/sys/...`, and the others' by their type (`devpts:/0`).
    pub(crate) fn synthetic_fs_path(&self, m: &Mount, fs_path: &[u8]) -> Vec<u8> {
        match m.fstype {
            FsType::Proc => mounts::join(b"/proc", fs_path),
            FsType::Sysfs => mounts::join(b"/sys", fs_path),
            t => [format!("{t:?}:").as_bytes(), fs_path].concat(),
        }
    }

    /// The device and inode numbers of the entry of fwe's own filesystems
    /// at `path` (from `dirfd`): its mount's device, as
    /// `/proc/self/mountinfo` gives it, and [`synthetic_ino`].
    pub fn synthetic_identity(&self, dirfd: i32, path: &[u8]) -> Option<(u64, u64)> {
        let ns = self.absolute_ns(dirfd, path)?;
        let table = self.mnt.table();
        let (m, rest) = table.locate(&ns);
        let fs_path = m.fs_path(&rest);
        let (major, minor) = m.device_numbers();
        let dev = crate::devnodes::makedev(major, minor);
        Some((dev, synthetic_ino(&self.synthetic_fs_path(m, &fs_path))))
    }

    /// For synthetic directory `fd` that its path in the namespace no
    /// longer leads to (its mount unmounted lazily, `MNT_DETACH`, while it
    /// was open, as gVisor's Sentry keeps proc's `self/fd` past `/proc`'s
    /// unmounting; or another mounted over it), its path in its own
    /// filesystem: on Linux a descriptor keeps its mount, and a path
    /// relative to it stays in that filesystem.
    fn synthetic_dir_off_path(&self, fd: i32) -> Option<Vec<u8>> {
        let (ns, fs) = crate::synthdir::paths_of(fd)?;
        let table = self.mnt.table();
        let (m, rest) = table.locate(&ns);
        let at = m.fs_path(&rest);
        let synthetic = matches!(m.fstype, FsType::Proc | FsType::Sysfs);
        (!synthetic || self.synthetic_fs_path(m, &at) != fs).then_some(fs)
    }

    /// [`synthetic`](Self::synthetic) at a path in the namespace's view.
    fn synthetic_at_ns(&self, ns: &[u8]) -> Option<crate::procfs::Entry> {
        let table = self.mnt.table();
        let (m, rest) = table.locate(ns);
        let fs_path = m.fs_path(&rest);
        self.synthetic_in(m, fs_path)
    }

    /// What fwe has at `fs_path` in the filesystem of mount `m`.
    fn synthetic_in(&self, m: &Mount, fs_path: Vec<u8>) -> Option<crate::procfs::Entry> {
        let absolute = match m.fstype {
            FsType::Nsfs => {
                let Source::Ns(n) = &m.source else { return None };
                return Some(crate::procfs::Entry::Ns(n.clone()));
            }
            FsType::Proc => {
                let absolute = mounts::join(b"/proc", &fs_path);
                if let Some(link) = own_link(&absolute, &fs_path) {
                    return Some(link);
                }
                absolute
            }
            FsType::Sysfs => mounts::join(b"/sys", &fs_path),
            FsType::Devpts | FsType::Mqueue => {
                // Directories of their own: the message queues' holds a file
                // of each queue's, which reads as its status line.
                let queue = fs_path.strip_prefix(b"/").filter(|_| m.fstype == FsType::Mqueue);
                return Some(if fs_path == b"/" {
                    crate::procfs::Entry::Dir
                } else if let Some(status) = queue.and_then(crate::mqueue::status_of) {
                    crate::procfs::Entry::File(status)
                } else {
                    crate::procfs::Entry::Missing(fwe_abi::errno::ENOENT)
                });
            }
            _ if is_rootfs(m, &self.root_host) => {
                if let Some(target) = dev_link(&fs_path) {
                    return Some(crate::procfs::Entry::Symlink(target));
                }
                [b"/proc/self/fd/", fs_path.strip_prefix(b"/dev/fd/")?].concat()
            }
            _ => return None,
        };
        self.synthetic_entry(absolute)
    }

    /// What fwe's `/proc` or `/sys` holds at `absolute` (a path starting
    /// `/proc` or `/sys`, as that filesystem shows it), whatever is
    /// mounted where.
    fn synthetic_entry(&self, absolute: Vec<u8>) -> Option<crate::procfs::Entry> {
        // Through the links of `/sys` on the way.
        let absolute = if absolute.starts_with(b"/sys/") {
            crate::procfs::through_sys_links(&absolute)
        } else {
            absolute
        };
        // Through the `/proc/net` link, the reader's own.
        if let Some(rest) = absolute.strip_prefix(b"/proc/net/") {
            return self.synthetic_entry([b"/proc/self/net/", rest].concat());
        }
        if let Some(own) = thread_self(&absolute) {
            return self.synthetic_entry(own);
        }
        // /proc/<pid>: the reader's own is /proc/self; another, what fwe
        // knows of it.
        let absolute = match own_or_other(&absolute) {
            Ok(a) => task_shared(a),
            Err((host, pid, sub)) => {
                // A path through its root or working directory is the
                // resolver's to follow, in its view ([`resolve_other`]).
                if host.is_some() && (sub.starts_with(b"/root/") || sub.starts_with(b"/cwd/")) {
                    return None;
                }
                return Some(match host {
                    Some(h) if sub == b"/fd" => match crate::procreg::read(h) {
                        Some(_) => crate::procfs::Entry::Dir,
                        None => crate::procfs::Entry::Missing(fwe_abi::errno::ENOENT),
                    },
                    Some(h) if sub.starts_with(b"/fd/") => self.other_fd(h, &sub[4..]),
                    Some(h) if sub == b"/cgroup" && crate::procreg::read(h).is_some() => {
                        crate::procfs::Entry::File(crate::cgroupfs::proc_cgroup(
                            &crate::procreg::cgroup_of(h),
                            &self.cgroup_root(),
                        ))
                    }
                    Some(h) => match crate::procreg::read(h).and_then(|_| self.other_view(h, &sub))
                    {
                        Some(e) => e,
                        None => crate::procpid::entry(h, pid, &sub),
                    },
                    None => crate::procfs::Entry::Missing(fwe_abi::errno::ENOENT),
                });
            }
        };
        // A path through one of the process's magic links is the
        // resolver's to follow, out of `/proc`.
        if let Some(rel) = absolute.strip_prefix(b"/proc/")
            && let Some((link, rest)) = through_magic_link(rel)
        {
            // What the link leads to, if fwe knows its path, is asked
            // again; else the resolver follows the descriptor itself.
            let base = match link {
                MagicLink::Cwd => self.cwd.clone(),
                MagicLink::Root => b"/".to_vec(),
                MagicLink::Fd(fd) => self.fd_target(fd),
                // In the other process's view: the resolver's to follow.
                MagicLink::Other { .. } => return None,
            };
            if !base.starts_with(b"/") {
                return None;
            }
            return self.synthetic_uncounted(fcntl::AT_FDCWD as i32, &mounts::join(&base, &rest));
        }
        match &absolute[..] {
            b"/proc/self/cwd" => return Some(crate::procfs::Entry::Symlink(self.cwd.clone())),
            b"/proc/self/root" => return Some(crate::procfs::Entry::Symlink(b"/".to_vec())),
            _ => {}
        }
        if let Some(kind) = absolute.strip_prefix(b"/proc/self/ns/") {
            return Some(match self.ns.link(kind, self.mnt.id()) {
                Some(link) => crate::procfs::Entry::Symlink(link),
                None => crate::procfs::Entry::Missing(fwe_abi::errno::ENOENT),
            });
        }
        if absolute == b"/proc/self/task" {
            return Some(crate::procfs::Entry::Dir);
        }
        // The process's network namespace, the thread's own if it has one.
        if let Some(name) = absolute.strip_prefix(b"/proc/self/net/") {
            let net = crate::netns::current();
            return Some(
                crate::procnet::file(name, net.as_deref(), &|h| self.host_to_guest(h)).map_or(
                    crate::procfs::Entry::Missing(fwe_abi::errno::ENOENT),
                    crate::procfs::Entry::File,
                ),
            );
        }
        if absolute == b"/proc/self/maps" || absolute == b"/proc/self/smaps" {
            return Some(crate::procfs::Entry::File(self.maps(absolute.ends_with(b"/smaps"))));
        }
        // The calling process's IPC namespace's objects.
        if let Some(kind) = absolute.strip_prefix(b"/proc/sysvipc/") {
            use crate::sysvipc::Kind;
            let kind = match kind {
                b"shm" => Kind::Shm,
                b"sem" => Kind::Sem,
                b"msg" => Kind::Msg,
                _ => return Some(crate::procfs::Entry::Missing(fwe_abi::errno::ENOENT)),
            };
            let r = self.ns.ipc.clone().or_else(crate::sysvipc::initial);
            return Some(crate::procfs::Entry::File(
                r.map_or_else(Vec::new, |r| crate::sysvipc::proc_listing(&r, kind)),
            ));
        }
        if let Some(rest) = absolute.strip_prefix(b"/proc/self/task/") {
            if let Some((tid, kind)) = task_ns(rest) {
                return Some(match kind {
                    None => crate::procfs::Entry::Dir,
                    Some(kind) => match self.task_ns_link(tid, kind) {
                        Some(link) => crate::procfs::Entry::Symlink(link),
                        None => crate::procfs::Entry::Missing(fwe_abi::errno::ENOENT),
                    },
                });
            }
            return Some(task_entry(rest));
        }
        match &absolute[..] {
            b"/proc/self/stat" => {
                let me = crate::thread::tgid();
                let host = crate::host::pid();
                let comm = crate::procreg::read(host).map(|r| r.comm).unwrap_or_default();
                let h = crate::procpid::host_info(host).unwrap_or_default();
                return Some(crate::procfs::Entry::File(crate::procpid::stat_line(me, &comm, &h)));
            }
            // The kernel's view of the process fills it in (see
            // `Kernel::self_status`); its place is held here.
            b"/proc/self/status" => return Some(crate::procfs::Entry::File(Vec::new())),
            // Read and written by address (`crate::procmem`).
            b"/proc/self/mem" | b"/proc/self/pagemap" => {
                return Some(crate::procfs::Entry::File(Vec::new()));
            }
            b"/proc/self/coredump_filter" => {
                return Some(crate::procfs::Entry::File(crate::coredump::FILTER.to_vec()));
            }
            b"/proc/self/timerslack_ns" => {
                let (slack, _) = crate::procreg::slack(crate::host::pid());
                return Some(crate::procfs::Entry::File(format!("{slack}\n").into_bytes()));
            }
            // The main thread's name, as the process's.
            b"/proc/self/comm" => {
                let host = crate::host::pid();
                let comm = crate::procreg::read(host).map(|r| r.comm).unwrap_or_default();
                return Some(crate::procfs::Entry::File([&comm[..], b"\n"].concat()));
            }
            b"/proc/self/uid_map" | b"/proc/self/gid_map" | b"/proc/self/setgroups" => {
                if let Some(u) = &self.ns.user {
                    let n = u.get();
                    return Some(crate::procfs::Entry::File(match &absolute[..] {
                        b"/proc/self/uid_map" => crate::userns::show_map(&n.uid_map),
                        b"/proc/self/gid_map" => crate::userns::show_map(&n.gid_map),
                        _ => {
                            if n.setgroups_deny {
                                b"deny\n".to_vec()
                            } else {
                                b"allow\n".to_vec()
                            }
                        }
                    }));
                }
            }
            b"/proc/self/oom_score_adj" | b"/proc/self/oom_adj" | b"/proc/self/oom_score" => {
                let sub = &absolute[b"/proc/self".len()..];
                let adj = crate::procreg::oom_score_adj(crate::host::pid());
                return Some(crate::procfs::Entry::File(crate::procpid::oom_file(sub, adj)));
            }
            b"/proc/self/cgroup" => {
                return Some(crate::procfs::Entry::File(crate::cgroupfs::proc_cgroup(
                    &crate::cgroupfs::current(),
                    &self.cgroup_root(),
                )));
            }
            b"/proc/sys/kernel/hostname" => {
                return Some(crate::procfs::Entry::File([&self.ns.hostname()[..], b"\n"].concat()));
            }
            b"/proc/sys/kernel/domainname" => {
                return Some(crate::procfs::Entry::File(
                    [&self.ns.domainname()[..], b"\n"].concat(),
                ));
            }
            b"/proc/self/mountinfo" => {
                return Some(crate::procfs::Entry::File(self.mounts().mountinfo(&self.proc_root)));
            }
            b"/proc/self/mounts" => {
                return Some(crate::procfs::Entry::File(
                    self.mounts().mounts_file(&self.proc_root),
                ));
            }
            b"/proc/mounts" => return Some(crate::procfs::Entry::Symlink(b"self/mounts".to_vec())),
            _ => {}
        }
        if absolute == b"/proc/self/fdinfo" {
            return Some(crate::procfs::Entry::Dir);
        }
        if let Some(n) = absolute.strip_prefix(b"/proc/self/fdinfo/") {
            let fd = std::str::from_utf8(n).ok().and_then(|n| n.parse::<i32>().ok());
            return Some(match fd.filter(|&fd| self.guest_fd_open(fd)) {
                Some(fd) => crate::procfs::Entry::File(self.fdinfo(fd)),
                None => crate::procfs::Entry::Missing(fwe_abi::errno::ENOENT),
            });
        }
        if let Some(n) = absolute.strip_prefix(b"/proc/self/fd/") {
            let fd = std::str::from_utf8(n).ok().and_then(|n| n.parse::<i32>().ok());
            let open = fd.is_some_and(|fd| {
                fd >= 0
                    && crate::fdtable::guest_visible(fd)
                    && crate::host::sys::fcntl(fd, libc::F_GETFD, 0) >= 0
            });
            return Some(match fd {
                Some(fd) if open => crate::procfs::Entry::Fd { fd, target: self.fd_target(fd) },
                _ => crate::procfs::Entry::Missing(fwe_abi::errno::ENOENT),
            });
        }
        crate::procfs::lookup(&absolute, &self.proc)
    }

    /// What of another process's `/proc/<pid>` (host process `host`,
    /// file `sub`) is drawn from its view of the files and its network
    /// namespace: its working directory and root, as the reader names
    /// them (a namespace path where the reader is in another mount
    /// namespace), its mounts, and its network files.
    fn other_view(&self, host: crate::ids::HostPid, sub: &[u8]) -> Option<crate::procfs::Entry> {
        use crate::procfs::Entry;
        if sub == b"/net" {
            return Some(Entry::Dir);
        }
        if let Some(name) = sub.strip_prefix(b"/net/") {
            let rec = crate::procreg::read(host)?;
            let net = crate::nsfd::dir_among(b"net", &rec.ns)
                .and_then(|d| crate::shared::Record::<crate::ns::Net>::join(&d, 0).ok());
            return Some(
                crate::procnet::file(name, net.as_ref(), &|h| self.host_to_guest(h))
                    .map_or(Entry::Missing(fwe_abi::errno::ENOENT), Entry::File),
            );
        }
        if !matches!(sub, b"/cwd" | b"/root" | b"/mountinfo" | b"/mounts") {
            return None;
        }
        let Some(v) = OtherView::of(host) else {
            return Some(Entry::Missing(fwe_abi::errno::ENOENT));
        };
        let same = v.mnt == self.mnt.dir();
        let shown =
            |ns: &[u8]| if same { self.from_ns(ns).unwrap_or(ns.to_vec()) } else { ns.to_vec() };
        Some(match sub {
            b"/cwd" => Entry::Symlink(shown(&v.cwd)),
            b"/root" => Entry::Symlink(shown(&v.root)),
            _ => {
                let Ok(ns) = crate::mounts::store::Ns::join(&v.mnt, 0) else {
                    return Some(Entry::Missing(fwe_abi::errno::ENOENT));
                };
                let t = ns.table();
                Entry::File(if sub == b"/mountinfo" {
                    t.mountinfo(&v.root)
                } else {
                    t.mounts_file(&v.root)
                })
            }
        })
    }

    /// The root of the process's cgroup namespace, a cgroup.
    fn cgroup_root(&self) -> Vec<u8> {
        self.ns.cgroup.as_ref().map_or(b"/".to_vec(), |c| c.get().root.clone())
    }

    /// What `/proc/self/fd/<fd>` links to: the guest path of the open file,
    /// or Linux's name for an object with none.
    pub fn fd_target(&self, fd: i32) -> Vec<u8> {
        if let Some(name) = crate::memfd::name(fd) {
            return [&b"/memfd:"[..], &name, b" (deleted)"].concat();
        }
        if let Some(link) = crate::dmabuf::link(fd) {
            return link;
        }
        if crate::bpf::prog_of(fd).is_some() {
            return b"anon_inode:bpf-prog".to_vec();
        }
        if crate::bpfmap::of(fd).is_some() {
            return b"anon_inode:bpf-map".to_vec();
        }
        if let Some(p) = crate::synthdir::path_of(fd) {
            return self.from_ns(&p).unwrap_or(p);
        }
        if let Some(p) = crate::procfile::path_of(fd) {
            return p;
        }
        if crate::landlock::is_ruleset(fd) {
            return b"anon_inode:[landlock-ruleset]".to_vec();
        }
        if crate::syncfile::is(fd) {
            return b"anon_inode:sync_file".to_vec();
        }
        if crate::ntsync::is_object(fd) {
            return b"anon_inode:ntsync".to_vec();
        }
        if let Some(name) = crate::specialfd::anon_name(fd) {
            return format!("anon_inode:{name}").into_bytes();
        }
        if crate::signalfd::is_signalfd(fd) {
            return b"anon_inode:[signalfd]".to_vec();
        }
        if let Some(t) = crate::nsfd::target(fd) {
            return t;
        }
        if crate::pidfd::of(fd).is_some() {
            return b"anon_inode:[pidfd]".to_vec();
        }
        // A descriptor of a `/proc` link: the link's path.
        if let Some(link) = crate::fdmarks::proc_link(fd).and_then(|ns| self.from_ns(&ns)) {
            return link;
        }
        if let Some(file) = crate::filestore::desc::of(fd)
            && let Some(t) = self.store_fd_target(fd, file)
        {
            return t;
        }
        if crate::inotify::instance_of(fd).is_some() {
            return b"anon_inode:inotify".to_vec();
        }
        if crate::mountapi::is_context(fd) {
            return b"anon_inode:[fscontext]".to_vec();
        }
        let mut st: libc::stat = crate::host::sys::zeroed();
        if crate::host::sys::fstat(fd, &mut st) != 0 {
            return b"anon_inode:[unknown]".to_vec();
        }
        match st.st_mode & libc::S_IFMT {
            // A pipe; a named FIFO has its path.
            libc::S_IFIFO if fd_path(fd).is_none() => {
                return format!("pipe:[{}]", st.st_ino).into_bytes();
            }
            libc::S_IFSOCK => {
                // Named as other processes see it ([`crate::procpid::socket_id`]).
                let id = crate::procpid::socket_id(crate::host::pid(), fd);
                return format!("socket:[{}]", id.unwrap_or(st.st_ino)).into_bytes();
            }
            _ => {}
        }
        if let Some(guest) = crate::fdmarks::origin(fd).and_then(|o| self.from_ns(&o.ns_path)) {
            return guest;
        }
        match fd_path(fd) {
            Some(host) => self.host_to_guest(&host).unwrap_or(host),
            // A kqueue (an epoll descriptor) has neither path nor type.
            None => b"anon_inode:[eventpoll]".to_vec(),
        }
    }

    /// [`Fs::fd_target`] of `fd`, a descriptor of `file` of fwe's store:
    /// its path as Linux's `d_path` gives it, where it was opened while its
    /// name is still there, where it is now if it moved (in the mount it
    /// was opened through), and with ` (deleted)` once it has no name (an
    /// `O_TMPFILE` never named, `#` and its inode in its directory).
    fn store_fd_target(&self, fd: i32, file: crate::filestore::desc::File) -> Option<Vec<u8>> {
        use crate::filestore::tree::{S_IFDIR, S_IFMT};
        let origin = crate::fdmarks::origin(fd)?;
        let opened = self.from_ns(&origin.ns_path)?;
        let fs = file.fs().ok()?;
        let (inner, deleted) = {
            let t = fs.lock().ok()?;
            let st = t.stat(file.ino).ok()?;
            let place = crate::filestore::desc::place(fd);
            match &place {
                Some((d, name)) if t.lookup(*d, name).ok() == Some(file.ino) => {
                    return Some(opened);
                }
                _ if st.nlink > 0 => (t.any_path(file.ino), false),
                _ => match t.last_name(file.ino) {
                    // Where its last name was.
                    Some((d, name)) => (t.any_path(d).map(|p| mounts::join(&p, &name)), true),
                    // An `O_TMPFILE` never named.
                    None if place.is_none() && st.mode & S_IFMT != S_IFDIR => {
                        let mut p = opened;
                        p.extend_from_slice(format!("/#{} (deleted)", st.ino).as_bytes());
                        return Some(p);
                    }
                    None => (None, true),
                },
            }
        };
        // In the mount it was opened through.
        let table = self.mnt.table();
        let now = inner.and_then(|inner| {
            let m = table.get(origin.mount)?;
            let rest = mounts::under(&inner, &m.root)?;
            self.from_ns(&mounts::join(&m.point, rest))
        });
        let mut p = now.unwrap_or(opened);
        if deleted {
            p.extend_from_slice(b" (deleted)");
        }
        Some(p)
    }

    /// `/proc/<pid>/fd/<n>` of another process, host process `host`: a
    /// link to what its descriptor `n` is open on, a path as this process
    /// sees it.
    fn other_fd(&self, host: crate::ids::HostPid, n: &[u8]) -> crate::procfs::Entry {
        use crate::procpid::FdTarget;
        let Some(fd) = std::str::from_utf8(n).ok().and_then(|n| n.parse::<i32>().ok()) else {
            return crate::procfs::Entry::Missing(fwe_abi::errno::ENOENT);
        };
        let Some((_, target)) = crate::procpid::fds(host).into_iter().find(|(f, _)| *f == fd)
        else {
            return crate::procfs::Entry::Missing(fwe_abi::errno::ENOENT);
        };
        crate::procfs::Entry::Symlink(match target {
            FdTarget::Path(p) => self.host_to_guest(&p).unwrap_or(p),
            FdTarget::Pipe(id) => format!("pipe:[{id}]").into_bytes(),
            FdTarget::Socket(id) => format!("socket:[{id}]").into_bytes(),
            FdTarget::Anon(name) => name.as_bytes().to_vec(),
        })
    }

    /// Whether guest descriptor `fd` is open.
    fn guest_fd_open(&self, fd: i32) -> bool {
        fd >= 0
            && crate::fdtable::guest_visible(fd)
            && crate::host::sys::fcntl(fd, libc::F_GETFD, 0) >= 0
    }

    /// `/proc/self/fdinfo/<fd>`: the descriptor's offset, flags (Linux's),
    /// mount and inode, and for a BPF program its type, tag and identity.
    #[allow(clippy::unnecessary_cast)] // `libc::stat` field types differ by host
    fn fdinfo(&self, fd: i32) -> Vec<u8> {
        let (pos, status, fd_flags) = (
            crate::host::sys::lseek(fd, 0, libc::SEEK_CUR).max(0),
            crate::host::sys::fcntl(fd, libc::F_GETFL, 0),
            crate::host::sys::fcntl(fd, libc::F_GETFD, 0),
        );
        let mut flags = crate::fdmarks::status_flags(fd, status);
        if fd_flags & libc::FD_CLOEXEC != 0 {
            flags |= fcntl::O_CLOEXEC;
        }
        let mut st: libc::stat = crate::host::sys::zeroed();
        match crate::fdmarks::stand_in(fd).and_then(|h| std::ffi::CString::new(h).ok()) {
            // An O_PATH stand-in: the file it names.
            Some(host) => {
                flags = flags & fcntl::O_CLOEXEC | fcntl::O_PATH;
                // SAFETY: [ffi] a NUL-terminated path and a valid
                // out-parameter.
                unsafe { libc::lstat(host.as_ptr(), &mut st) };
            }
            None => {
                crate::host::sys::fstat(fd, &mut st);
            }
        }
        let mnt = crate::fdmarks::origin(fd)
            .filter(|o| !o.ns_path.is_empty())
            .map_or(self.mnt.table().root().id, |o| self.mnt.table().locate(&o.ns_path).0.id);
        let mut out = format!(
            "pos:\t{pos}\nflags:\t0{flags:o}\nmnt_id:\t{mnt}\nino:\t{}\n",
            st.st_ino as u64
        );
        if let Some(crate::bpf::Loaded { id, ty, insns, .. }) = crate::bpf::prog_of(fd) {
            out.push_str(&format!(
                "prog_type:\t{ty}\nprog_jited:\t0\nprog_tag:\t{}\nmemlock:\t4096\n\
                 prog_id:\t{id}\nrun_time_ns:\t0\nrun_cnt:\t0\nrecursion_misses:\t0\n\
                 verified_insns:\t{}\n",
                crate::bpf::tag_hex(&insns),
                insns.len() / 8
            ));
        }
        if let Some(lines) = crate::inotify::fdinfo(fd) {
            out.push_str(&lines);
        }
        if let Some(lines) = crate::pidfd::fdinfo(fd) {
            out.push_str(&lines);
        }
        out.into_bytes()
    }

    /// Whether `path` names `/proc/self/fd`, whose listing is the open
    /// descriptors.
    pub fn lists_fds(&self, dirfd: i32, path: &[u8]) -> bool {
        self.synthetic_path(dirfd, path).as_deref() == Some(b"/proc/self/fd")
    }

    /// The `/proc` path `path` names, the reader's own process as
    /// `/proc/self`, if it is in a `proc` mount.
    pub fn proc_path(&self, dirfd: i32, path: &[u8]) -> Option<Vec<u8>> {
        let p = self.synthetic_path(dirfd, path)?;
        own_or_other(&p).ok()
    }

    /// The process a `/proc/<pid>/...` path (from `dirfd`) is about and the
    /// rest of the path: `None` for the caller (`self` or its own pid),
    /// else its host pid (`None` inside when it has none), with the rest.
    pub fn proc_target(
        &self,
        dirfd: i32,
        path: &[u8],
    ) -> Option<(Option<Option<crate::ids::HostPid>>, Vec<u8>)> {
        proc_target_of(&self.synthetic_path(dirfd, path)?)
    }

    /// The path in fwe's synthetic tree (`/proc/...`, `/sys/...`) of
    /// `path` relative to a descriptor whose mount is no longer where it
    /// was opened (a detached tree of `proc` or `sysfs`, or a synthetic
    /// directory its path no longer leads to): a descriptor keeps its
    /// mount, and a path relative to it stays in that filesystem.
    pub(crate) fn in_kept_mount(&self, dirfd: i32, path: &[u8]) -> Option<Vec<u8>> {
        if path.first() == Some(&b'/')
            || (crate::mountapi::detached_synthetic(dirfd).is_none()
                && self.synthetic_dir_off_path(dirfd).is_none())
        {
            return None;
        }
        self.absolute(dirfd, path)
    }

    /// The path in fwe's synthetic tree (`/proc/...`, `/sys/...`) that
    /// `path` names, if it is in a `proc` or `sysfs` mount.
    fn synthetic_path(&self, dirfd: i32, path: &[u8]) -> Option<Vec<u8>> {
        if let Some(kept) = self.in_kept_mount(dirfd, path) {
            return Some(kept);
        }
        let ns = self.absolute_ns(dirfd, path)?;
        let table = self.mnt.table();
        let (m, rest) = table.locate(&ns);
        let fs_path = m.fs_path(&rest);
        match m.fstype {
            FsType::Proc => Some(mounts::join(b"/proc", &fs_path)),
            FsType::Sysfs => Some(mounts::join(b"/sys", &fs_path)),
            _ => None,
        }
    }

    /// The entries of a synthetic `/proc` or `/sys` directory `path`, if it is
    /// one. Normalizes like [`synthetic`](Self::synthetic).
    pub fn synth_children(&self, dirfd: i32, path: &[u8]) -> Option<Vec<(Vec<u8>, u8)>> {
        let Some(absolute) = self.synthetic_path(dirfd, path) else {
            // The directories of the filesystems fwe has nothing in yet.
            let ns = self.absolute_ns(dirfd, path)?;
            let table = self.mnt.table();
            let (m, rest) = table.locate(&ns);
            let fs_path = m.fs_path(&rest);
            return match m.fstype {
                FsType::Devpts | FsType::Mqueue if fs_path == b"/" => {
                    let mut out = vec![
                        (b".".to_vec(), crate::procfs::DT_DIR),
                        (b"..".to_vec(), crate::procfs::DT_DIR),
                    ];
                    if m.fstype == FsType::Mqueue {
                        let names = crate::mqueue::names();
                        out.extend(names.into_iter().map(|n| (n, crate::procfs::DT_REG)));
                    }
                    Some(out)
                }
                _ => None,
            };
        };
        // `/proc/thread-self` as the calling thread's directory, as a
        // lookup takes it ([`Self::synthetic_entry`]).
        let absolute = thread_self(&absolute).unwrap_or(absolute);
        let absolute = match own_or_other(&absolute) {
            Ok(a) => task_shared(a),
            Err((Some(h), _, sub)) if sub == b"/fd" => {
                let mut out = vec![
                    (b".".to_vec(), crate::procfs::DT_DIR),
                    (b"..".to_vec(), crate::procfs::DT_DIR),
                ];
                out.extend(
                    crate::procpid::fds(h)
                        .into_iter()
                        .map(|(fd, _)| (fd.to_string().into_bytes(), crate::procfs::DT_LNK)),
                );
                return Some(out);
            }
            Err((Some(_), pid, sub)) => return crate::procpid::children(pid, &sub),
            Err((None, _, _)) => return None,
        };
        if absolute == b"/proc" {
            let mut out = crate::procfs::children(b"/proc")?;
            out.extend(
                crate::procpid::listed()
                    .into_iter()
                    .map(|p| (p.to_string().into_bytes(), crate::procfs::DT_DIR)),
            );
            return Some(out);
        }
        if absolute == b"/proc/self/fdinfo" {
            let mut out = vec![
                (b".".to_vec(), crate::procfs::DT_DIR),
                (b"..".to_vec(), crate::procfs::DT_DIR),
            ];
            out.extend(
                crate::fdtable::open_fds()
                    .into_iter()
                    .map(|fd| (fd.to_string().into_bytes(), crate::procfs::DT_REG)),
            );
            return Some(out);
        }
        if absolute == b"/proc/self/task" {
            let mut out = vec![
                (b".".to_vec(), crate::procfs::DT_DIR),
                (b"..".to_vec(), crate::procfs::DT_DIR),
            ];
            out.extend(
                crate::thread::tids()
                    .into_iter()
                    .map(|t| (t.to_string().into_bytes(), crate::procfs::DT_DIR)),
            );
            return Some(out);
        }
        if let Some(t) = absolute.strip_prefix(b"/proc/self/task/")
            && matches!(task_entry(t), crate::procfs::Entry::Dir)
        {
            let mut out = vec![
                (b".".to_vec(), crate::procfs::DT_DIR),
                (b"..".to_vec(), crate::procfs::DT_DIR),
            ];
            out.extend(TASK_FILES.iter().map(|n| (n.to_vec(), crate::procfs::DT_REG)));
            return Some(out);
        }
        if absolute == b"/proc/self/fd" {
            let mut out = vec![
                (b".".to_vec(), crate::procfs::DT_DIR),
                (b"..".to_vec(), crate::procfs::DT_DIR),
            ];
            out.extend(
                crate::fdtable::open_fds()
                    .into_iter()
                    .map(|fd| (fd.to_string().into_bytes(), crate::procfs::DT_LNK)),
            );
            return Some(out);
        }
        if absolute.starts_with(b"/sys/") {
            return crate::procfs::children(&crate::procfs::through_sys_links(&absolute));
        }
        crate::procfs::children(&absolute)
    }

    pub fn cwd(&self) -> &[u8] {
        &self.cwd
    }

    /// The working directory's path in the namespace's view, when a
    /// `chroot` left it outside the root.
    pub fn cwd_outside(&self) -> Option<&[u8]> {
        self.cwd_outside.as_deref()
    }

    /// A `chroot` left the working directory outside the root, at `path`
    /// (or inside it, `None`).
    pub fn set_cwd_outside(&mut self, path: Option<Vec<u8>>) {
        self.cwd_outside = path;
    }

    pub fn umask(&self) -> u32 {
        self.umask
    }

    /// Set the umask, returning the previous value.
    pub fn set_umask(&mut self, mask: u32) -> u32 {
        std::mem::replace(&mut self.umask, mask & 0o777)
    }

    /// The guest path of the program the process runs (`/proc/self/exe`).
    pub fn exe(&self) -> &[u8] {
        &self.proc.exe
    }

    /// Apply the umask to a creation mode.
    pub fn apply_umask(&self, mode: u32) -> u32 {
        mode & !self.umask & 0o7777
    }

    /// `path` as a normalized absolute guest path (taken lexically), if fwe
    /// can place it: absolute, relative to the working directory, or to a
    /// directory descriptor whose place it knows (a synthetic directory, or
    /// one opened through a mount of the process's).
    fn absolute(&self, dirfd: i32, path: &[u8]) -> Option<Vec<u8>> {
        if path.first() == Some(&b'/') {
            return Some(normalize(b"/", path));
        }
        if dirfd as i64 == fcntl::AT_FDCWD {
            return Some(normalize(&self.cwd, path));
        }
        // A detached tree of `proc` or `sysfs`: that filesystem's path, as
        // fwe's own mount of it shows it.
        if let Some((fstype, root)) = crate::mountapi::detached_synthetic(dirfd) {
            let base = if fstype == FsType::Proc { &b"/proc"[..] } else { &b"/sys"[..] };
            return Some(mounts::join(base, &normalize(&root, path)));
        }
        // A synthetic directory whose path leads elsewhere now: its own.
        if let Some(fs) = self.synthetic_dir_off_path(dirfd) {
            return Some(within_synthetic(&fs, path));
        }
        let dir = self.fd_ns_path(dirfd).and_then(|ns| self.from_ns(&ns))?;
        Some(normalize(&dir, path))
    }

    /// Where the file `fd` is open on is in the namespace's view, if fwe
    /// can tell: a synthetic directory's path, where the file was opened,
    /// or else the mount showing its host path.
    pub fn fd_ns_path(&self, fd: i32) -> Option<Vec<u8>> {
        if let Some(p) = crate::synthdir::path_of(fd) {
            return Some(p);
        }
        crate::fdmarks::origin(fd).map(|o| o.ns_path).or_else(|| self.ns_path_of_fd(fd))
    }

    /// [`absolute`](Self::absolute), for the callers outside.
    pub fn absolute_path(&self, dirfd: i32, path: &[u8]) -> Option<Vec<u8>> {
        self.absolute(dirfd, path)
    }

    /// [`absolute`](Self::absolute) in the mount namespace's view, which
    /// also names a place outside the process's root, as Linux's walk
    /// reaches it: from a working directory a `chroot` left outside, or
    /// from a descriptor opened there (Chromium's sandbox keeps one of
    /// `/proc` across its `chroot`). The links of fwe's store among its
    /// directories are followed into the filesystems of fwe's mounted
    /// there ([`Self::through_store_links`]).
    pub(crate) fn absolute_ns(&self, dirfd: i32, path: &[u8]) -> Option<Vec<u8>> {
        let ns = self.absolute_ns_named(dirfd, path)?;
        Some(self.through_store_links(&ns).unwrap_or(ns))
    }

    /// [`Self::absolute_ns`] as the names in `path` give it, no link
    /// followed.
    fn absolute_ns_named(&self, dirfd: i32, path: &[u8]) -> Option<Vec<u8>> {
        if path.first() == Some(&b'/') {
            return Some(self.to_ns(&normalize(b"/", path)));
        }
        if dirfd as i64 == fcntl::AT_FDCWD {
            return Some(match &self.cwd_outside {
                Some(outside) => normalize(outside, path),
                None => self.to_ns(&normalize(&self.cwd, path)),
            });
        }
        if crate::mountapi::detached_synthetic(dirfd).is_some()
            || self.synthetic_dir_off_path(dirfd).is_some()
        {
            return Some(self.to_ns(&self.absolute(dirfd, path)?));
        }
        let dir = self.fd_ns_path(dirfd)?;
        Some(match self.from_ns(&dir) {
            // Under the root: `..` stops there.
            Some(guest) => self.to_ns(&normalize(&guest, path)),
            None => normalize(&dir, path),
        })
    }

    /// Resolve `path` relative to `dirfd`. Every symlink is followed except,
    /// when `follow_final` is false, one that is the last component. The
    /// standard device nodes ([`DEVICES`]) resolve to the host's, and
    /// names in a filesystem of fwe's store (a tmpfs, `/dev/shm`: [`shm`])
    /// to that store's directory ([`Resolved::store`]).
    pub fn resolve(&self, dirfd: i32, path: &[u8], follow_final: bool) -> Result<Resolved, i32> {
        // A trailing slash names a directory, as on Linux: a final link is
        // followed, and anything but a directory found is `ENOTDIR`.
        let slash = trailing_slash(path);
        let r = self.resolve_once(dirfd, path, follow_final || slash)?;
        if slash && r.lstat().is_some_and(|st| st.st_mode & libc::S_IFMT != libc::S_IFDIR) {
            return Err(errno::ENOTDIR);
        }
        Ok(r)
    }

    /// [`resolve`](Self::resolve) for a call that makes, removes or renames
    /// the final name itself, which is never followed: a trailing slash is
    /// the caller's to judge ([`trailing_slash`]), as what Linux answers
    /// differs by call.
    pub fn resolve_entry(&self, dirfd: i32, path: &[u8]) -> Result<Resolved, i32> {
        self.resolve_once(dirfd, path, false)
    }

    fn resolve_once(&self, dirfd: i32, path: &[u8], follow_final: bool) -> Result<Resolved, i32> {
        if path.is_empty() {
            // An empty path names nothing, as on Linux; a call that takes
            // `AT_EMPTY_PATH` acts on its descriptor before resolving.
            return Err(errno::ENOENT);
        }
        let view = self.view();
        let r = match ahead::take(&view, dirfd, path, follow_final) {
            Some(r) => r,
            None => resolve_in(&view, dirfd, path, follow_final)?,
        };
        // A mount marked to expire (`MNT_EXPIRE`) is in use again (but by
        // the lookup of an unmount's own target).
        let t = self.mnt.table();
        if !t.expiring.is_empty()
            && !UNMOUNTING.with(std::cell::Cell::get)
            && let Some(ns) = &r.ns_path
        {
            let used: Vec<u32> = t
                .expiring
                .iter()
                .copied()
                .filter(|id| t.get(*id).is_some_and(|m| mounts::under(ns, &m.point).is_some()))
                .collect();
            if !used.is_empty() {
                let _ = self.mnt.update(|t| {
                    t.expiring.retain(|i| !used.contains(i));
                    Ok(())
                });
            }
        }
        Ok(r)
    }

    /// Whether `path` (from `dirfd`) was found ahead in one host call
    /// ([`direct_in`]): under no mount but the root's, so on no special
    /// file system.
    pub fn found_direct(&self, dirfd: i32, path: &[u8]) -> bool {
        ahead::has_direct(&self.view(), dirfd, path)
    }

    /// `path` (from `dirfd`) as the host can look it up in one call from
    /// the rootfs's descriptor, where that finds what a walk name by name
    /// would ([`direct_in`] says when), with the mount it is in. The
    /// caller asks the host to follow no link on the way
    /// (`AT_SYMLINK_NOFOLLOW_ANY`), and walks after all when it meets one.
    pub fn direct(&self, dirfd: i32, path: &[u8]) -> Option<Direct> {
        let v = self.view();
        if let Some(d) = ahead::take_direct(&v, dirfd, path) {
            return Some(d);
        }
        let d = direct_in(&v, dirfd, path)?;
        #[cfg(target_os = "macos")]
        let d = links::through(&v, d);
        Some(d)
    }

    /// The link on the way of `path` (from `dirfd`), which a one-call
    /// lookup ([`Self::direct`]) refused, learnt: the next lookup through
    /// it takes one call again ([`links`]).
    #[cfg(target_os = "macos")]
    pub fn learn_link(&self, dirfd: i32, path: &[u8]) {
        let v = self.view();
        if let Some(d) = direct_in(&v, dirfd, path) {
            links::learn(&v, links::through(&v, d));
        }
    }

    /// Whether the guest's root is the host's own (no root filesystem).
    pub fn root_is_host(&self) -> bool {
        self.root_host == b"/"
    }

    fn view(&self) -> View<'_> {
        View {
            root: self.root.as_raw_fd(),
            root_host: &self.root_host,
            ns: &self.mnt,
            proc_root: &self.proc_root,
            cwd: &self.cwd,
        }
    }

    /// Resolve and read a whole file under the root (following symlinks),
    /// to run it: a program, or the dynamic linker it names (`EACCES` from
    /// a `noexec` mount).
    pub fn read(&self, path: &[u8]) -> Result<ProgramBytes, i32> {
        self.read_identified(path).map(|(data, _)| data)
    }

    /// The program at guest path `path`, open as fwe's own descriptor
    /// (above the guest's range), to hold as the running program's file
    /// ([`Fs::set_exe_fd`]); `None` if it cannot be opened (the program was
    /// read just before, so it is there).
    pub fn open_program(&self, path: &[u8]) -> Option<i32> {
        let r = self.resolve(fcntl::AT_FDCWD as i32, path, true).ok()?;
        if let Some(file) = r.store_file().ok()? {
            use crate::filestore::desc;
            let fd = desc::open(file, fcntl::O_CLOEXEC, desc::new_id(0)).ok()?;
            // Moved above the guest's range, its mark with it.
            let high = crate::fdtable::dup_reserved(fd).ok();
            if let Some(h) = high {
                crate::fdmarks::duplicated(fd, h);
            }
            crate::fdmarks::closed(fd);
            crate::host::sys::close(fd);
            desc::sync(&[]);
            return high;
        }
        let name = r.name_c().ok()?;
        // SAFETY: [ffi] `name` is NUL-terminated; `dir` is a live directory fd.
        let fd = unsafe {
            libc::openat(r.dir.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC)
        };
        crate::fdtable::reserve(fd).ok()
    }

    /// [`Fs::read`], with the identity of the file read, for what is kept
    /// of it ([`crate::prepcache`]): `None` for one of fwe's own.
    pub fn read_identified(&self, path: &[u8]) -> Result<crate::ExecFile, i32> {
        let file = self.program_file(path)?;
        Ok((file.read_all()?, file.id()))
    }

    /// [`ProgramFile::head`] of the program at guest path `path`.
    pub fn read_program_head(&self, path: &[u8]) -> Result<(Vec<u8>, u64), i32> {
        self.program_file(path)?.head()
    }

    /// The program at guest path `path`, open to be read, not from a mount
    /// that runs nothing.
    pub fn program_file(&self, path: &[u8]) -> Result<ProgramFile, i32> {
        self.file_to_read(path, true)
    }

    /// The file at guest path `path`, open to be read: a `/proc` file fwe
    /// makes, a descriptor's file, a file of fwe's store, or a host file.
    /// To be `run` as a program, not from a mount that runs nothing.
    fn file_to_read(&self, path: &[u8], run: bool) -> Result<ProgramFile, i32> {
        if let Some(entry) = self.synthetic(fcntl::AT_FDCWD as i32, path) {
            use crate::procfs::Entry;
            return match entry {
                Entry::File(data) => Ok(ProgramFile::Made(data)),
                Entry::Fd { fd, .. } => {
                    // Through the descriptor: only a regular file is run.
                    if !regular_fd(fd) {
                        return Err(errno::EACCES);
                    }
                    Ok(ProgramFile::Guest(fd))
                }
                Entry::Symlink(t) if t.starts_with(b"/") => self.file_to_read(&t, run),
                Entry::Dir => Err(errno::EISDIR),
                _ => Err(errno::ENOENT),
            };
        }
        let resolved = self.resolve(fcntl::AT_FDCWD as i32, path, true)?;
        // Nothing is run from a mount that runs nothing.
        if run && resolved.mount_flags & mounts::ms::NOEXEC != 0 {
            return Err(errno::EACCES);
        }
        if let Some(file) = resolved.store_file()? {
            return Ok(ProgramFile::Store(file, resolved.mount_flags));
        }
        let name = resolved.name_c()?;
        // SAFETY: [ffi] `name` is NUL-terminated; `dir` is a live directory fd.
        let fd = unsafe {
            libc::openat(resolved.dir.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC)
        };
        if fd < 0 {
            return Err(e());
        }
        // SAFETY: [ffi] `fd` is a fresh owned descriptor.
        Ok(ProgramFile::Host(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// `/proc/self/maps`, or with `smaps` `/proc/self/smaps`: the guest's
    /// mappings (see [`crate::maps`]).
    fn maps(&self, smaps: bool) -> Vec<u8> {
        let me = crate::host::pid();
        crate::mm::MapsView::of(me).map_or_else(Vec::new, |v| v.render(smaps))
    }

    /// The first `len` bytes (or fewer, at its end) of the regular file
    /// `path` names, as [`Fs::read`] finds it (a descriptor's file for
    /// `/dev/fd/N`), from a mount that runs programs or not.
    pub fn read_head(&self, path: &[u8], len: usize) -> Result<Vec<u8>, i32> {
        self.file_to_read(path, false)?.read_at(0, len as u64)
    }

    /// The device and inode numbers of the file `path` names, following
    /// symbolic links, as `stat` gives them.
    pub fn file_id(&self, path: &[u8]) -> Option<(u64, u64)> {
        let resolved = self.resolve(fcntl::AT_FDCWD as i32, path, true).ok()?;
        if let Some(d) = &resolved.store {
            let st = d.host_stat(d.find(&resolved.name).ok()?.0).ok()?;
            #[allow(clippy::unnecessary_cast)] // the field types differ by host
            return Some((crate::host::dev_of(&st), st.st_ino as u64));
        }
        let name = resolved.name_c().ok()?;
        let mut st: libc::stat = crate::host::sys::zeroed();
        // SAFETY: [ffi] a NUL-terminated name, a live directory fd and a valid
        // out-parameter.
        let ok = unsafe { libc::fstatat(resolved.dir.as_raw_fd(), name.as_ptr(), &mut st, 0) } == 0;
        #[allow(clippy::unnecessary_cast)] // the field types differ by host
        ok.then_some((crate::host::dev_of(&st), st.st_ino as u64))
    }

    /// Make this the view the socket calls resolve `AF_UNIX` paths in (see
    /// [`resolve_host`]). Called once the process's filesystem is set up.
    pub fn publish(&self) {
        self.share();
        let mut view = published();
        VIEW_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Release);
        *view = Some(Published {
            root: self.root.as_raw_fd(),
            root_host: self.root_host.clone(),
            ns: self.mnt.clone(),
            proc_root: self.proc_root.clone(),
            cwd: self.cwd.clone(),
        });
    }

    /// Bring the published view's working directory up to date, if this is
    /// the published view.
    fn republish(&self) {
        let mut published = published();
        if let Some(v) = published.as_mut().filter(|v| v.root == self.root.as_raw_fd()) {
            VIEW_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Release);
            v.cwd = self.cwd.clone();
            v.ns = self.mnt.clone();
            v.proc_root = self.proc_root.clone();
            drop(published);
            self.share();
        }
    }

    /// Let other processes see this view, the process's: its mount
    /// namespace, root and working directory (namespace paths), and the
    /// process's resource limits ([`OtherView`]).
    pub fn share(&self) {
        crate::procstore::put_own(crate::procstore::Kind::View, Some(&self.shared()));
    }

    /// What [`Fs::share`] lets other processes see.
    pub fn shared(&self) -> Vec<u8> {
        // Made with room for the last view encoded, as a fork makes one
        // each time: no block of each size it grew through.
        static LAST_SIZE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let mut e = crate::snapshot::Enc::with_capacity(
            LAST_SIZE.load(std::sync::atomic::Ordering::Relaxed),
        );
        e.bytes(self.mnt.dir());
        e.bytes(&self.proc_root);
        match &self.cwd_outside {
            Some(cwd) => e.bytes(cwd),
            None => e.bytes(&to_ns(&self.proc_root, &self.cwd)),
        }
        for res in 0..fwe_abi::resource::RLIM_NLIMITS {
            let (soft, hard) = crate::syscalls::own_limit(res).unwrap_or((u64::MAX, u64::MAX));
            e.u64(soft);
            e.u64(hard);
        }
        let bytes = e.into_bytes();
        LAST_SIZE.store(bytes.len(), std::sync::atomic::Ordering::Relaxed);
        bytes
    }

    /// Translate a host path to the guest path it is reached by, through
    /// the mounts the process can see.
    pub fn host_to_guest(&self, host: &[u8]) -> Option<Vec<u8>> {
        let ns = host_to_ns(&self.mnt.table(), host)?;
        self.from_ns(&ns)
    }

    /// The namespace path of the directory `fd` is open on, if fwe can tell.
    pub fn ns_path_of_fd(&self, fd: i32) -> Option<Vec<u8>> {
        host_to_ns(&self.mnt.table(), &fd_path(fd)?)
    }

    /// The host file `path` stands for, if it names one of the standard
    /// device nodes fwe serves in the rootfs's own `/dev` (see
    /// [`resolve_in`]): what a bind mount of it shows.
    pub fn device_host(&self, path: &[u8]) -> Option<Vec<u8>> {
        // Through a descriptor of one (`/proc/self/fd/N`, `/dev/fd/N`), as
        // crun binds `/dev/null` over the files it masks; not one of fwe's
        // that a host file stands in for (`/dev/null` behind a directory of
        // its `/proc`, which bubblewrap binds through its descriptor).
        if let Some(crate::procfs::Entry::Fd { fd, .. }) =
            self.synthetic(fcntl::AT_FDCWD as i32, path)
        {
            if stands_in(fd) {
                return None;
            }
            return device_of_fd(fd);
        }
        let absolute = self.absolute_path(fcntl::AT_FDCWD as i32, path)?;
        device_name(&absolute)?;
        let in_rootfs = {
            let table = self.mnt.table();
            let (m, rest) = table.locate(&self.to_ns(&absolute));
            rootfs_device(&absolute, m, &rest, &self.root_host).is_some()
        };
        if !in_rootfs {
            return None;
        }
        let r = self.resolve(fcntl::AT_FDCWD as i32, path, true).ok()?;
        let dir = fd_path(r.dir.as_raw_fd())?;
        Some(mounts::join(&dir, &r.name))
    }

    /// Set the working directory to the resolved `path`.
    pub fn chdir(&mut self, dirfd: i32, path: &[u8]) -> Result<(), i32> {
        // A directory of fwe's `/proc` or `/sys`.
        if let Some(found) = self.synthetic_dir(dirfd, path) {
            let SynthDir { ns, pin } = found?;
            self.cwd_mount = self.mnt.table().locate(&ns).0.id;
            // Outside the root, from a descriptor opened there.
            (self.cwd, self.cwd_outside) = match self.from_ns(&ns) {
                Some(guest) => (guest, None),
                None => (b"/".to_vec(), Some(ns)),
            };
            self.cwd_pin = pin;
            self.republish();
            return Ok(());
        }
        let resolved = self.resolve(dirfd, path, true)?;
        // Confirm it is a directory we can enter.
        if let Some(d) = &resolved.store {
            let (_, st) = d.find(&resolved.name)?;
            if st.mode & crate::filestore::tree::S_IFMT != crate::filestore::tree::S_IFDIR {
                return Err(errno::ENOTDIR);
            }
        } else {
            let child = match &resolved.name[..] {
                b"." => dup_cloexec(resolved.dir.as_raw_fd())?,
                name => open_dir(resolved.dir.as_raw_fd(), &cstr(name)?)?,
            };
            drop(child);
        }
        let guest = resolved.ns_path.as_deref().and_then(|ns| self.from_ns(ns));
        self.cwd_mount = resolved.mount_id;
        self.cwd_outside = None;
        self.cwd_pin = None;
        self.cwd = match guest {
            Some(g) => g,
            None => {
                let absolute = if path.first() == Some(&b'/') {
                    path.to_vec()
                } else {
                    normalize(&self.cwd, path)
                };
                normalize(&absolute, b"")
            }
        };
        self.republish();
        Ok(())
    }

    /// Set the working directory to the host directory `fd` refers to.
    pub fn fchdir(&mut self, fd: i32) -> Result<(), i32> {
        // A directory of fwe's `/proc` or `/sys`.
        if crate::synthdir::path_of(fd).is_some() {
            return self.chdir(fd, b".");
        }
        self.cwd_pin = None;
        let table = self.mnt.table();
        // A directory of fwe's store: where it is in the namespace.
        if let Some(here) = store_here(&table, &self.proc_root, fd)? {
            let (mount, ns) = here.at.ok_or(errno::EACCES)?;
            let guest = self.from_ns(&ns).ok_or(errno::EACCES)?;
            self.cwd = guest;
            self.cwd_outside = None;
            self.cwd_mount = mount;
            self.republish();
            return Ok(());
        }
        let host = fd_path(fd).ok_or(errno::EBADF)?;
        // A directory opened through an overlay is that overlay's: its host
        // path is in one of the layers, which says nothing of where.
        let opened = overlay_here(&table, &self.proc_root, fd)
            .ok()
            .flatten()
            .and_then(|h| h.at)
            .and_then(|(_, ns)| self.from_ns(&ns));
        let overlaid = crate::fdmarks::origin(fd).is_some_and(|o| o.ovl.is_some());
        let fallback = if overlaid { None } else { self.host_to_guest(&host) };
        match opened.or(fallback) {
            Some(guest) => {
                self.cwd = guest;
                self.cwd_outside = None;
                self.cwd_mount = crate::fdmarks::origin(fd).map_or(0, |o| o.mount);
                self.republish();
                Ok(())
            }
            None => Err(errno::EACCES),
        }
    }
}

impl Fs {
    /// The directory `path` names in fwe's own filesystems (`/proc`,
    /// `/sys`), their links followed: its guest path as the walk that ends
    /// there finds it, and the process whose `/proc` directory it is in, if
    /// it is in one ([`Fs::pin_proc`]). `None` if `path` is not in them.
    pub(crate) fn synthetic_dir(&self, dirfd: i32, path: &[u8]) -> Option<Result<SynthDir, i32>> {
        use crate::procfs::Entry;
        let mut entry = self.synthetic(dirfd, path)?;
        let mut at = self.absolute_ns(dirfd, path)?;
        for _ in 0..40 {
            match entry {
                Entry::Dir => {
                    let (ns, pin) = self.pin_proc(&at);
                    return Some(Ok(SynthDir { ns, pin }));
                }
                Entry::Symlink(t) if t.first() == Some(&b'/') => {
                    at = self.to_ns(&normalize(b"/", &t));
                    entry = self.synthetic(fcntl::AT_FDCWD as i32, &t)?;
                }
                Entry::Symlink(t) => {
                    at = normalize(&normalize(&at, b".."), &t);
                    entry = self.synthetic_at_ns(&at)?;
                }
                Entry::Missing(e) => return Some(Err(e)),
                Entry::Fd { .. } | Entry::File(_) | Entry::Ns(_) => {
                    return Some(Err(errno::ENOTDIR));
                }
            }
        }
        Some(Err(errno::ELOOP))
    }

    /// The directory of fwe's at `ns` (a path in the namespace's view),
    /// with `/proc/self` and `/proc/thread-self` taken as this process and
    /// thread, as Linux's walk finds them, and the process whose
    /// `/proc/<pid>` it is in, if it is in one ([`ProcPin`]).
    fn pin_proc(&self, ns: &[u8]) -> (Vec<u8>, Option<ProcPin>) {
        // In a directory pinned already: that process's still (ended, its
        // pid names no process to look up again).
        if let Some(p) = [&self.root_pin, &self.cwd_pin]
            .into_iter()
            .flatten()
            .find(|p| mounts::under(ns, &p.dir).is_some())
        {
            return (ns.to_vec(), Some(p.clone()));
        }
        let table = self.mnt.table();
        let (m, rest) = table.locate(ns);
        if m.fstype != FsType::Proc || m.root != b"/" {
            return (ns.to_vec(), None);
        }
        let rest = rest.strip_prefix(b"/").unwrap_or(&rest);
        let (first, sub) = match rest.iter().position(|&b| b == b'/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, &b""[..]),
        };
        let tgid = crate::thread::tgid();
        let (pid, sub) = match first {
            b"self" => (tgid, sub.to_vec()),
            b"thread-self" => {
                (tgid, [format!("/task/{}", crate::thread::tid()).as_bytes(), sub].concat())
            }
            n if !n.is_empty() && n.iter().all(u8::is_ascii_digit) => {
                match std::str::from_utf8(n).ok().and_then(|n| n.parse().ok()) {
                    Some(pid) => (pid, sub.to_vec()),
                    None => return (ns.to_vec(), None),
                }
            }
            _ => return (ns.to_vec(), None),
        };
        let Some(host) = crate::pidns::to_host(pid) else { return (ns.to_vec(), None) };
        let Some(start) = crate::procreg::start_time(host) else { return (ns.to_vec(), None) };
        let dir = mounts::join(&m.point, format!("/{pid}").as_bytes());
        ([&dir[..], &sub].concat(), Some(ProcPin { dir, host: (host.get(), start) }))
    }

    /// Whether the walk of `path` from `dirfd` starts in a directory of a
    /// process that has ended ([`ProcPin`]): the root (an absolute path) or
    /// the working directory (a path from `AT_FDCWD`).
    pub(crate) fn gone_walk(&self, dirfd: i32, path: &[u8]) -> Option<Gone> {
        if self.root_pin.is_none() && self.cwd_pin.is_none() {
            return None;
        }
        let absolute = path.first() == Some(&b'/');
        let start = if absolute {
            self.proc_root.clone()
        } else if dirfd as i64 == fcntl::AT_FDCWD {
            self.cwd_outside.clone().unwrap_or_else(|| self.to_ns(&self.cwd))
        } else {
            return None;
        };
        let pin = [&self.root_pin, &self.cwd_pin]
            .into_iter()
            .flatten()
            .find(|p| mounts::under(&start, &p.dir).is_some() && p.gone())?;
        let below = mounts::under(&start, &pin.dir)?;
        let first = below.split(|&b| b == b'/').find(|c| !c.is_empty());
        let errno =
            if matches!(first, Some(b"fd" | b"fdinfo")) { errno::ESRCH } else { errno::ENOENT };
        Some(Gone { itself: absolute && path.iter().all(|&b| b == b'/'), errno })
    }
}

/// What resolution works in: the rootfs, the mount namespace, and the
/// process's root and working directory.
struct View<'a> {
    /// fwe's descriptor of the rootfs.
    root: i32,
    root_host: &'a [u8],
    ns: &'a Ns,
    proc_root: &'a [u8],
    cwd: &'a [u8],
}

/// The namespace path of the absolute guest path `path`, for a process
/// whose root is `proc_root`.
fn to_ns(proc_root: &[u8], path: &[u8]) -> Vec<u8> {
    mounts::join(proc_root, &normalize(b"/", path))
}

/// The guest path of the namespace path `ns`, if it is under `proc_root`.
fn from_ns(proc_root: &[u8], ns: &[u8]) -> Option<Vec<u8>> {
    let rest = mounts::under(ns, proc_root)?;
    Some(if rest.is_empty() { b"/".to_vec() } else { rest.to_vec() })
}

/// Whether `m` is the rootfs itself, where fwe supplies the standard
/// `/dev` entries the host's own nodes stand in for.
fn is_rootfs(m: &Mount, root_host: &[u8]) -> bool {
    m.source == Source::Host(root_host.to_vec()) && m.root == b"/"
}

/// The namespace path the host path `host` is reached by: through the
/// deepest host-backed mount showing it that resolution enters.
fn host_to_ns(table: &Table, host: &[u8]) -> Option<Vec<u8>> {
    let mut best: Option<(usize, Vec<u8>)> = None;
    // Not through an overlay's layers: a layer's directory is the
    // overlay's only when it was opened through the overlay, which its
    // descriptor's record says ([`overlay_here`]).
    for m in &table.mounts {
        let Some(top) = m.host_path(b"") else { continue };
        let Some(rest) = mounts::under(host, &top) else { continue };
        let ns = mounts::join(&m.point, rest);
        if table.locate(&ns).0.id != m.id {
            // Covered by another mount there.
            continue;
        }
        if best.as_ref().is_none_or(|(len, _)| top.len() > *len) {
            best = Some((top.len(), ns));
        }
    }
    best.map(|(_, ns)| ns)
}

/// Where descriptor `fd` is, if it was opened through an overlay: that
/// overlay's directory at the path the descriptor is at in its layer, in
/// the mount of that overlay that shows it inside the process's root (if
/// one still does).
fn overlay_here(table: &Table, root_ns: &[u8], fd: i32) -> Result<Option<Here>, i32> {
    let Some(origin) = crate::fdmarks::origin(fd) else { return Ok(None) };
    let Some(l) = origin.ovl else { return Ok(None) };
    let path = overlay::path_of(&l, fd).ok_or(errno::ENOENT)?;
    let place = |m: &Mount| {
        let Source::Overlay(ml) = &m.source else { return None };
        if **ml != *l {
            return None;
        }
        let rest = mounts::under(&path, &m.root)?;
        let ns = mounts::join(&m.point, rest);
        (table.locate(&ns).0.id == m.id && mounts::under(&ns, root_ns).is_some())
            .then_some((m.id, ns))
    };
    // Where it was opened (a bind mount of the overlay, which has mounts
    // of its own below it), while that mount is there; else any mount of
    // the overlay.
    let at =
        table.get(origin.mount).and_then(place).or_else(|| table.mounts.iter().find_map(place));
    Here::overlay(&l, path, at).map(Some)
}

/// Where the walk starts from `fd`, a descriptor of a directory of fwe's
/// store (`None` for another descriptor; `ENOTDIR` for another of the
/// store's files): placed in the namespace where its filesystem is mounted
/// and its path in it is now, preferring the mount it was opened through.
fn store_here(table: &Table, root_ns: &[u8], fd: i32) -> Result<Option<Here>, i32> {
    let Some(file) = crate::filestore::desc::of(fd) else { return Ok(None) };
    let fs = file.fs()?;
    let path = {
        let t = fs.lock()?;
        if t.stat(file.ino)?.mode & crate::filestore::tree::S_IFMT
            != crate::filestore::tree::S_IFDIR
        {
            return Err(errno::ENOTDIR);
        }
        t.path(file.ino)
    };
    let place = |m: &Mount| {
        if m.source != Source::Store(fs.id) {
            return None;
        }
        let rest = mounts::under(path.as_deref()?, &m.root)?;
        let ns = mounts::join(&m.point, rest);
        (table.locate(&ns).0.id == m.id && mounts::under(&ns, root_ns).is_some())
            .then_some((m.id, ns))
    };
    let origin = crate::fdmarks::origin(fd).map_or(0, |o| o.mount);
    let at = table.get(origin).and_then(place).or_else(|| table.mounts.iter().find_map(place));
    Here::of_store(StoreDir { fs, ino: file.ino }, at).map(Some)
}

/// Whether the link of status `link` in directory `d` of fwe's store can
/// be followed by a caller of `fsuid` (`fs.protected_symlinks`): in a
/// sticky directory others can write, only its owner's or the
/// directory's owner's links (`EACCES`).
pub(crate) fn may_follow_in_store(
    d: &StoreDir,
    link: &crate::filestore::tree::Stat,
    fsuid: u32,
) -> Result<(), i32> {
    let dir = d.fs.lock()?.stat(d.ino)?;
    let open = dir.mode & 0o1002 == 0o1002;
    if !open || link.uid == fsuid || link.uid == dir.uid {
        return Ok(());
    }
    Err(errno::EACCES)
}

/// Open the directory at `rest` (a path inside the mount, from its root)
/// of the host-backed mount `m`; the rootfs through fwe's descriptor of
/// it, one component at a time, never following a link.
fn open_in_mount(v: &View, m: &Mount, rest: &[u8]) -> Result<OwnedFd, i32> {
    let Source::Host(base) = &m.source else { return Err(errno::ENOENT) };
    let mut dir = if base == v.root_host {
        let mut d = dup_cloexec(v.root)?;
        for comp in components(&m.root) {
            d = open_dir(d.as_raw_fd(), &cstr(&comp)?)?;
        }
        d
    } else {
        let top = cstr(&mounts::join(base, &m.root))?;
        // SAFETY: [ffi] opening a host directory by path.
        let fd = unsafe {
            libc::open(top.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
        };
        if fd < 0 {
            return Err(e());
        }
        // SAFETY: [ffi] `fd` is a fresh owned descriptor.
        unsafe { OwnedFd::from_raw_fd(fd) }
    };
    for comp in components(rest) {
        dir = open_dir(dir.as_raw_fd(), &cstr(&comp)?)?;
    }
    Ok(dir)
}

/// A directory of an overlay mount resolution is in.
#[derive(Clone)]
struct OvlHere {
    layers: Arc<Layers>,
    /// Its path in the overlay, from the overlay's root.
    path: Vec<u8>,
    dir: overlay::Dir,
}

/// One step's state in [`resolve_in`].
struct Here {
    dir: Arc<OwnedFd>,
    /// The mount `dir` is in, and the namespace path of `dir`, when known.
    at: Option<(u32, Vec<u8>)>,
    /// `dir` stands in for a directory that does not exist but has a mount
    /// below it (a rootfs with no `/dev` still has `/dev/shm`): the nearest
    /// directory above it that does.
    phantom: bool,
    /// In an overlay mount: the directory in each of its layers (`dir` is
    /// the topmost of them).
    ovl: Option<OvlHere>,
    /// In a filesystem of fwe's store: the directory (`dir` is an empty
    /// directory of fwe's).
    store: Option<StoreDir>,
}

impl Here {
    /// The directory at overlay path `path` of the overlay `layers`.
    fn overlay(
        layers: &Arc<Layers>,
        path: Vec<u8>,
        at: Option<(u32, Vec<u8>)>,
    ) -> Result<Here, i32> {
        let dir = overlay::open(layers, &path)?;
        Here::of_overlay(layers, path, dir, at)
    }

    fn of_overlay(
        layers: &Arc<Layers>,
        path: Vec<u8>,
        dir: overlay::Dir,
        at: Option<(u32, Vec<u8>)>,
    ) -> Result<Here, i32> {
        let (top, store) = stand_in(dir.top().1)?;
        Ok(Here {
            dir: top,
            at,
            phantom: false,
            ovl: Some(OvlHere { layers: layers.clone(), path, dir }),
            store,
        })
    }

    /// Directory `d` of fwe's store.
    fn of_store(d: StoreDir, at: Option<(u32, Vec<u8>)>) -> Result<Here, i32> {
        Ok(Here { dir: Arc::new(empty_dir()?), at, phantom: false, ovl: None, store: Some(d) })
    }

    /// Its status, as the guest sees it.
    fn stat(&self) -> Option<libc::stat> {
        match &self.store {
            Some(d) => d.host_stat(d.ino).ok(),
            None => guest_stat(self.dir.as_raw_fd()),
        }
    }
}

/// The directory at `rest` (a path inside the mount, from its root) of
/// the mount `m`, which is at namespace path `ns`.
fn open_here(v: &View, m: &Mount, rest: &[u8], ns: &[u8]) -> Result<Here, i32> {
    let at = Some((m.id, ns.to_vec()));
    match &m.source {
        Source::Overlay(l) => Here::overlay(l, m.fs_path(rest), at),
        Source::Store(id) => Here::of_store(StoreDir::at(*id, &m.fs_path(rest))?, at),
        _ => Ok(Here {
            dir: Arc::new(open_in_mount(v, m, rest)?),
            at,
            phantom: false,
            ovl: None,
            store: None,
        }),
    }
}

/// What a name in a directory resolution walks through is.
enum Step {
    /// A symbolic link, to this.
    Link(Vec<u8>),
    /// Something else that is there.
    Other,
    /// A directory of an overlay.
    OvlDir(overlay::Dir),
    /// A directory of fwe's store.
    StoreDir(crate::filestore::tree::Ino),
    Missing,
}

/// An empty directory nothing can be made in: what a name an overlay
/// does not show is resolved in, so that it is found nowhere, and a call
/// that would make it there without [`Resolved::prepare`] fails; and what
/// a name in fwe's store stands in (its own directory is the store's).
/// Opened once, out of the guest's reach, and handed out as a duplicate.
pub(crate) fn empty_dir() -> Result<OwnedFd, i32> {
    static FD: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    let fd = match FD.get() {
        Some(&fd) => fd,
        None => {
            let p = mounts::join(&shm::user_dir()?, b"empty");
            let c = cstr(&p)?;
            // SAFETY: [ffi] a NUL-terminated path in fwe's private directory.
            unsafe {
                libc::mkdir(c.as_ptr(), 0o500);
                libc::chmod(c.as_ptr(), 0o500);
            }
            let d = open_host_dir(&p)?;
            let held = crate::fdtable::dup_reserved(d.as_raw_fd())?;
            *FD.get_or_init(|| held)
        }
    };
    dup_cloexec(fd)
}

/// Whether host metadata `st` is of [`empty_dir`], which nothing can
/// be made in. Its identity is learnt once a process: every change of a
/// directory asks.
pub(crate) fn is_empty_dir(st: &libc::stat) -> bool {
    static ID: std::sync::OnceLock<Option<(u64, u64)>> = std::sync::OnceLock::new();
    #[allow(clippy::unnecessary_cast)] // `st_dev` is narrower on macOS
    let id = |s: &libc::stat| (crate::host::dev_of(s), s.st_ino as u64);
    let empty = ID.get_or_init(|| {
        let d = empty_dir().ok()?;
        let mut e: libc::stat = crate::host::sys::zeroed();
        (crate::host::sys::fstat(d.as_raw_fd(), &mut e) == 0).then(|| id(&e))
    });
    empty.is_some_and(|e| e == id(st))
}

/// Whether a caller of file-system user `fsuid` can follow the symbolic
/// link `name` in host directory `dir`, the directory open as `parent` as
/// the guest sees it (an overlay's topmost layer of it), with
/// `fs.protected_symlinks` on: one in a sticky directory anyone can write
/// to only if it is the caller's, or the directory's owner's (`EACCES`).
/// Linux asks this of a trailing link only, the last name of the path (or
/// of a trailing link's target), not of one a walk passes through.
pub(crate) fn may_follow(
    dir: i32,
    name: &std::ffi::CStr,
    parent: i32,
    fsuid: u32,
) -> Result<(), i32> {
    let mut st: libc::stat = crate::host::sys::zeroed();
    if crate::host::sys::fstatat(dir, name, &mut st, libc::AT_SYMLINK_NOFOLLOW) != 0 {
        return Ok(());
    }
    let owner = crate::owners::of_at(dir, name, &st).0;
    let Some(parent) = guest_stat(parent) else { return Ok(()) };
    follows(owner, &parent, fsuid)
}

/// `protected_symlinks`' rule: a link owned by `owner` in a directory
/// whose guest status is `parent` is followed by `fsuid` unless the
/// directory is sticky and writable by others and neither the follower
/// nor the directory's owner owns the link.
fn follows(owner: u32, parent: &libc::stat, fsuid: u32) -> Result<(), i32> {
    let open = (libc::S_ISVTX | libc::S_IWOTH) as libc::mode_t;
    if owner == fsuid || parent.st_mode & open != open || parent.st_uid == owner {
        return Ok(());
    }
    Err(errno::EACCES)
}

/// The guest's metadata of the file open as `fd`: its kept mode and
/// owner ([`crate::modes`], [`crate::owners`]).
pub(crate) fn guest_stat(fd: i32) -> Option<libc::stat> {
    let mut st: libc::stat = crate::host::sys::zeroed();
    if crate::host::sys::fstat(fd, &mut st) != 0 {
        return None;
    }
    let perm = crate::modes::guest_perm_fd(fd, &st);
    let owner = crate::owners::of_fd(fd, &st);
    crate::modes::apply(&mut st, perm);
    crate::owners::apply(&mut st, owner);
    Some(st)
}

/// [`guest_stat`] of `name` in directory `dir` (a link itself), looked at
/// without opening it ([`crate::reclocks`]).
pub(crate) fn guest_stat_at(dir: i32, name: &std::ffi::CStr) -> Option<libc::stat> {
    let mut st: libc::stat = crate::host::sys::zeroed();
    if crate::host::sys::fstatat(dir, name, &mut st, libc::AT_SYMLINK_NOFOLLOW) != 0 {
        return None;
    }
    let perm = crate::modes::guest_perm_at(dir, name, &st);
    let owner = crate::owners::of_at(dir, name, &st);
    crate::modes::apply(&mut st, perm);
    crate::owners::apply(&mut st, owner);
    Some(st)
}

/// The directory reached from `here` by the plain names `comp` and those
/// on top of `pending` (a stack: the next name last), in one host lookup:
/// with its mount and namespace path, and how many names it took. The run
/// stops before a `..`, before the last name, which the caller looks up
/// itself, and before a mount (the caller crosses into it); the host
/// follows no link in it (`O_NOFOLLOW_ANY`), so the lookup is the one the
/// walk would make name by name. `None` when it cannot be taken (the
/// caller then walks).
fn plain_run(
    table: &mounts::Table,
    here: &Here,
    comp: &[u8],
    pending: &[Vec<u8>],
) -> Option<(OwnedFd, (u32, Vec<u8>), usize)> {
    if here.phantom || here.ovl.is_some() {
        return None;
    }
    plain_run_from(table, here.dir.as_raw_fd(), here.at.as_ref()?, comp, pending)
}

/// [`plain_run`] from directory `dir`, which is `at` (its mount and
/// namespace path).
fn plain_run_from(
    table: &mounts::Table,
    dir: i32,
    at: &(u32, Vec<u8>),
    comp: &[u8],
    pending: &[Vec<u8>],
) -> Option<(OwnedFd, (u32, Vec<u8>), usize)> {
    #[cfg(target_os = "macos")]
    {
        if comp == b".." || pending.is_empty() {
            return None;
        }
        let (id, ns) = at;
        // The names before the last one, up to a `..` and up to a mount
        // (none on the way, nor at its end).
        let mut names: Vec<&[u8]> = Vec::new();
        let mut end = ns.clone();
        for c in std::iter::once(comp).chain(pending[1..].iter().rev().map(Vec::as_slice)) {
            let next = mounts::join(&end, c);
            if c == b".."
                || table.mounts.iter().any(|m| {
                    mounts::under(&m.point, ns).is_some_and(|r| !r.is_empty())
                        && mounts::under(&next, &m.point).is_some()
                })
            {
                break;
            }
            names.push(c);
            end = next;
        }
        if names.is_empty() {
            return None;
        }
        let rel = cstr(&names.join(&b'/')).ok()?;
        // SAFETY: [ffi] opening a directory relative to a live one; the result
        // is checked and owned.
        let fd = unsafe {
            libc::openat(dir, rel.as_ptr(), DIR_OPEN | libc::O_NOFOLLOW_ANY | libc::O_CLOEXEC)
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: [ffi] `fd` is a fresh owned descriptor.
        let dir = unsafe { OwnedFd::from_raw_fd(fd) };
        Some((dir, (*id, end), names.len()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (table, dir, at, comp, pending);
        None
    }
}

/// Whether each step of a lookup in view `v` checks search permission:
/// for a caller that does not pass permission bits, in a root filesystem
/// (the host's own directories, without one, are searched as the host user
/// searches them: they are all its own).
fn access_checked(v: &View) -> bool {
    !crate::creds::access().searches_any() && v.root_host != b"/"
}

/// Resolve `path` relative to `dirfd` in the view `v`: the work of
/// [`Fs::resolve`], also done for the socket calls that run without the
/// kernel lock ([`resolve_host`]).
fn resolve_in(v: &View, dirfd: i32, path: &[u8], follow_final: bool) -> Result<Resolved, i32> {
    use crate::lookups::{Kind, counted};
    let r = walk_in(v, dirfd, path, follow_final);
    match &r {
        Ok(r) if r.store.is_some() => counted(Kind::InStore),
        Ok(r) if r.ovl.is_some() => counted(Kind::InOverlay),
        Ok(_) => counted(Kind::Walked),
        Err(e) => {
            counted(Kind::Walked);
            if *e == errno::ENOENT {
                counted(Kind::Absent);
            }
        }
    }
    r
}

/// [`resolve_in`]'s walk, name by name.
fn walk_in(v: &View, dirfd: i32, path: &[u8], follow_final: bool) -> Result<Resolved, i32> {
    let sealed = (v.root_host == b"/").then(|| through_sealed_link(path)).flatten();
    let path = sealed.as_deref().unwrap_or(path);
    let table = v.ns.table();
    let absolute = if path.first() == Some(&b'/') {
        Some(normalize(b"/", path))
    } else if dirfd as i64 == fcntl::AT_FDCWD {
        Some(normalize(v.cwd, path))
    } else {
        None
    };
    // The standard device nodes, in the rootfs's own /dev, wherever the
    // rootfs is mounted (a sandbox's `pivot_root` puts it under the new
    // root, its /dev at `<put_old>/dev`).
    let device = absolute.as_deref().and_then(|a| {
        device_name(a)?;
        let ns = to_ns(v.proc_root, a);
        let (m, rest) = table.locate(&ns);
        let name = rootfs_device(a, m, &rest, v.root_host)?;
        Some((name.to_vec(), crate::loopdev::node_named(name), ns, m.flags, m.fstype, m.id))
    });
    // fwe's Vulkan driver's files, in the rootfs's own /etc/vulkan/icd.d,
    // wherever the rootfs is mounted.
    let vulkan = absolute.as_deref().and_then(|a| {
        let name = vulkan_name(a)?;
        let ns = to_ns(v.proc_root, a);
        let (m, rest) = table.locate(&ns);
        (is_rootfs(m, v.root_host) && rest.strip_prefix(b"/etc/vulkan/") == Some(name))
            .then(|| (name.to_vec(), ns, m.flags, m.fstype, m.id))
    });
    if let Some((name, ns, mount_flags, fstype, mount_id)) = vulkan {
        let (dir, name) = crate::vulkan::files::place(&name)?;
        return fixed_place(&dir, name, ns, mount_flags, fstype, mount_id);
    }
    // fwe's driconf file, the rootfs's own /etc/drirc, wherever the rootfs
    // is mounted.
    let driconf = absolute.as_deref().filter(|a| is_driconf(a)).and_then(|a| {
        let ns = to_ns(v.proc_root, a);
        let (m, rest) = table.locate(&ns);
        (is_rootfs(m, v.root_host) && rest == crate::vulkan::files::DRICONF)
            .then_some((ns, m.flags, m.fstype, m.id))
    });
    if let Some((ns, mount_flags, fstype, mount_id)) = driconf {
        let (dir, name) = crate::vulkan::files::place(b"drirc")?;
        return fixed_place(&dir, name, ns, mount_flags, fstype, mount_id);
    }
    // fwe's PipeWire tunnel module, in the rootfs's own PipeWire module
    // directory, wherever the rootfs is mounted.
    let pipewire = absolute.as_deref().filter(|a| crate::pipewire::is_module(a)).and_then(|a| {
        let ns = to_ns(v.proc_root, a);
        let (m, rest) = table.locate(&ns);
        (is_rootfs(m, v.root_host) && rest == crate::pipewire::PATH)
            .then_some((ns, m.flags, m.fstype, m.id))
    });
    if let Some((ns, mount_flags, fstype, mount_id)) = pipewire {
        let dir = crate::pipewire::dir()?;
        return fixed_place(
            &dir,
            crate::pipewire::MODULE.to_vec(),
            ns,
            mount_flags,
            fstype,
            mount_id,
        );
    }
    // The GPU's DRM nodes and their directory, `/dev/dri`, in the
    // rootfs's own /dev, wherever the rootfs is mounted.
    let dri = absolute.as_deref().and_then(|a| {
        let rel = crate::vulkan::drm::dev_path(a)?;
        let ns = to_ns(v.proc_root, a);
        let (m, rest) = table.locate(&ns);
        (is_rootfs(m, v.root_host) && rest.strip_prefix(b"/dev/") == Some(rel))
            .then(|| (rel.to_vec(), ns, m.flags, m.fstype, m.id))
    });
    if let Some((rel, ns, mount_flags, fstype, mount_id)) = dri {
        let (dir, name) = dri_place(&rel)?;
        return fixed_place(&dir, name, ns, mount_flags, fstype, mount_id);
    }
    if let Some((name, own, ns, mount_flags, fstype, mount_id)) = device {
        // The host has no /dev/full, no loop devices and no GPU device:
        // fwe's own nodes stand in for them.
        let own = match (&name[..], own) {
            (b"full", _) => Some(full_node()),
            (b"fwe-gpu", _) => Some(crate::vulkan::device::node()),
            (b"ntsync", _) => Some(crate::ntsync::node()),
            (_, own) => own,
        };
        let dir = match own {
            Some(node) => fwe_device(&name, node)?,
            None => b"/dev".to_vec(),
        };
        return fixed_place(&dir, name, ns, mount_flags, fstype, mount_id);
    }
    let root_ns = v.proc_root.to_vec();
    // The directory with namespace path `ns`, entered from the root.
    let enter = |ns: &[u8]| -> Result<Here, i32> {
        let (m, rest) = table.locate(ns);
        if m.source == Source::Synthetic {
            return Err(errno::ENOENT);
        }
        match open_here(v, m, &rest, ns) {
            Ok(here) => Ok(here),
            Err(errno::ENOENT)
                if table.mounts.iter().any(|o| mounts::under(&o.point, ns).is_some()) =>
            {
                // A missing directory a mount hangs below: stand in the
                // nearest one above that exists.
                let mut up = ns.to_vec();
                loop {
                    let parent = normalize(&up, b"..");
                    let (pm, prest) = table.locate(&parent);
                    if let Ok(found) = open_here(v, pm, &prest, &parent) {
                        let at = Some((m.id, ns.to_vec()));
                        return Ok(Here {
                            dir: found.dir,
                            at,
                            phantom: true,
                            ovl: None,
                            store: None,
                        });
                    }
                    if parent == up {
                        return Err(errno::ENOENT);
                    }
                    up = parent;
                }
            }
            Err(e) => Err(e),
        }
    };
    // An absolute path whose first names are plain is looked up from the
    // rootfs's own descriptor, with no copy of it made.
    let mut pending = components(path);
    pending.reverse();
    let from_root = || {
        let (m, rest) = table.locate(&root_ns);
        let at_top = rest.is_empty() && components(&m.root).is_empty();
        let rootfs = matches!(&m.source, Source::Host(base) if base == v.root_host);
        if !at_top || !rootfs || access_checked(v) {
            return None;
        }
        let comp = pending.last()?;
        plain_run_from(
            &table,
            v.root,
            &(m.id, root_ns.clone()),
            comp,
            &pending[..pending.len() - 1],
        )
    };
    let start = if path.first() == Some(&b'/') { from_root() } else { None };
    let mut here = match (path.first() == Some(&b'/'), dirfd as i64 == fcntl::AT_FDCWD) {
        (true, _) if let Some((dir, at, n)) = start => {
            pending.truncate(pending.len() - n);
            Here { dir: Arc::new(dir), at: Some(at), phantom: false, ovl: None, store: None }
        }
        (true, _) => enter(&root_ns)?,
        (false, true) => enter(&to_ns(v.proc_root, v.cwd))?,
        _ => {
            // From a directory descriptor: where it is, when fwe can tell
            // and it is inside the process's root; a directory of an
            // overlay is the overlay's, wherever the mount has gone.
            match overlay_here(&table, &root_ns, dirfd)? {
                Some(here) => here,
                None if let Some(here) = store_here(&table, &root_ns, dirfd)? => here,
                None => {
                    // A path relative to something that is not a directory
                    // names nothing (`ENOTDIR`).
                    let mut st: libc::stat = crate::host::sys::zeroed();
                    if crate::host::sys::fstat(dirfd, &mut st) != 0 {
                        return Err(errno::EBADF);
                    }
                    if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
                        return Err(errno::ENOTDIR);
                    }
                    let ns = fd_path(dirfd)
                        .and_then(|h| host_to_ns(&table, &h))
                        .filter(|ns| mounts::under(ns, &root_ns).is_some());
                    let dir = dup_cloexec(dirfd)?;
                    let at = ns.map(|ns| (table.locate(&ns).0.id, ns));
                    Here { dir: Arc::new(dir), at, phantom: false, ovl: None, store: None }
                }
            }
        }
    };
    let mut ancestors: Vec<Here> = Vec::new();
    let mut symlinks = 0;
    // The resolution of the name `name` in `here`; in an overlay, what
    // the name is there when the walk has looked already (`found`).
    let finish = |here: Here,
                  name: Vec<u8>,
                  mount_root: bool,
                  found: Option<overlay::Found>|
     -> Result<Resolved, i32> {
        let (ns_path, mount) = match &here.at {
            Some((id, ns)) => {
                let p = if name == b"." { ns.clone() } else { mounts::join(ns, &name) };
                let m = if mount_root {
                    table.locate(&p).0
                } else {
                    table.get(*id).unwrap_or_else(|| table.root())
                };
                let mount = (m.flags, m.fstype, m.id);
                (Some(p), Some(mount))
            }
            None => (None, None),
        };
        if here.phantom {
            // Only the mounts below a missing directory are there.
            return Err(errno::ENOENT);
        }
        let mut seen = None;
        let (dir, store, ovl) = match here.ovl {
            None => (here.dir, here.store, None),
            Some(o) if name == b"." => {
                let found = overlay::Found::Dir(o.dir.clone());
                (here.dir, here.store, Some(Ovl { layers: o.layers, parent: o.path, found }))
            }
            Some(o) => {
                let found = match found {
                    Some(found) => found,
                    None => overlay::lookup(&o.layers, &o.dir, &name)?,
                };
                let (dir, store) = match &found {
                    overlay::Found::Missing => (Arc::new(empty_dir()?), None),
                    overlay::Found::Other { layer, .. } => {
                        // What a lower layer's name is, as kept: the
                        // caller looks no more.
                        seen = overlay::kept_stat(&o.layers, &o.dir, *layer, &name).map(Ok);
                        stand_in(o.dir.dirs[*layer].as_ref().expect("its layer"))?
                    }
                    overlay::Found::Dir(d) => {
                        stand_in(o.dir.dirs[d.top().0].as_ref().expect("its layer"))?
                    }
                };
                (dir, store, Some(Ovl { layers: o.layers, parent: o.path, found }))
            }
        };
        Ok(Resolved {
            dir: out_of_reach(dir),
            name,
            ns_path,
            mount_flags: mount.map_or(0, |m| m.0),
            fstype: mount.map_or(FsType::Ext4, |m| m.1),
            mount_id: mount.map_or(0, |m| m.2),
            mount_root,
            ovl,
            store,
            created: None,
            seen,
        })
    };
    let done = |here: Here, name: Vec<u8>, mount_root: bool| finish(here, name, mount_root, None);

    // Whether each step needs search permission on its directory
    // (`access_checked`).
    let access = crate::creds::access();
    let check_search = access_checked(v);
    // Whether to try a run of plain names in one host lookup (see
    // `plain_run`); off once one failed, until a link is followed.
    let mut whole_runs = !check_search;
    let mut seen = None;
    // What the last name is in an overlay, as its step found it.
    let mut found_last = None;
    while let Some(comp) = pending.pop() {
        if whole_runs
            && here.store.is_none()
            && let Some((dir, at, n)) = plain_run(&table, &here, &comp, &pending)
        {
            pending.truncate(pending.len() + 1 - n);
            // `..` from here enters its parent by its path: no link led
            // here.
            ancestors.clear();
            here =
                Here { dir: Arc::new(dir), at: Some(at), phantom: false, ovl: None, store: None };
            continue;
        }
        whole_runs = false;
        // (A directory of fwe's store is the guest's own, its permissions
        // checked always.)
        if (check_search || here.store.is_some())
            && !here.phantom
            && let Some(st) = here.stat()
            && st.st_mode & libc::S_IFMT == libc::S_IFDIR
            && !access.permits(&st, 1)
        {
            if crate::trace::file().is_some() {
                crate::trace::note_to_file(&format!(
                    "refused search of a directory {}:{} mode {:o} on the way to {}, for {access:?}",
                    st.st_uid,
                    st.st_gid,
                    st.st_mode & 0o7777,
                    String::from_utf8_lossy(path)
                ));
            }
            return Err(errno::EACCES);
        }
        if comp == b".." {
            match &here.at {
                // At the process's root `..` stays put.
                Some((_, ns)) if *ns == root_ns => {}
                Some((_, ns)) => {
                    let parent = normalize(ns, b"..");
                    here = match ancestors.pop() {
                        Some(a) => a,
                        None => enter(&parent)?,
                    };
                }
                None if let Some(d) = &here.store => {
                    // A directory of fwe's store it cannot place: up in its
                    // filesystem, no further than its root.
                    if let Some(a) = ancestors.pop() {
                        here = a;
                    } else {
                        let (up, _) = d.find(b"..")?;
                        here = Here::of_store(StoreDir { fs: d.fs.clone(), ino: up }, None)?;
                    }
                }
                None if here.ovl.is_some() => {
                    // An overlay directory fwe cannot place: up in the
                    // overlay, no further than its root.
                    let o = here.ovl.as_ref().expect("in an overlay");
                    if let Some(a) = ancestors.pop() {
                        here = a;
                    } else if o.path != b"/" {
                        let parent = normalize(&o.path, b"..");
                        here = Here::overlay(&o.layers.clone(), parent, None)?;
                    }
                }
                None => {
                    // Somewhere fwe cannot place: up on the host, but never
                    // above the rootfs or the top of a mount's directory,
                    // and never from outside them.
                    let host = fd_path(here.dir.as_raw_fd()).ok_or(errno::ENOENT)?;
                    let tops: Vec<Vec<u8>> = std::iter::once(v.root_host.to_vec())
                        .chain(table.mounts.iter().flat_map(mount_tops))
                        .collect();
                    if tops.contains(&host) {
                        continue;
                    }
                    if !tops.iter().any(|t| mounts::under(&host, t).is_some()) {
                        return Err(errno::EACCES);
                    }
                    here.dir = Arc::new(open_dir(here.dir.as_raw_fd(), c"..")?);
                }
            }
            continue;
        }
        let is_last = pending.is_empty();
        // A mount attached here comes before what the directory holds.
        if let Some((mid, ns)) = &here.at {
            let child_ns = mounts::join(ns, &comp);
            if let Some(m) = table.child_at(*mid, &child_ns).cloned() {
                if m.source == Source::Synthetic {
                    // Served by `Fs::synthetic`, which the callers ask
                    // first; only a mount below it is reached through it.
                    if is_last {
                        return Err(errno::ENOENT);
                    }
                    let dir = here.dir.clone();
                    let next = Here {
                        dir,
                        at: Some((m.id, child_ns)),
                        phantom: true,
                        ovl: None,
                        store: None,
                    };
                    ancestors.push(std::mem::replace(&mut here, next));
                    continue;
                }
                if let Source::Overlay(l) = &m.source {
                    let at = Some((m.id, child_ns.clone()));
                    let next = match overlay::open(l, &m.root) {
                        Ok(dir) => Here::of_overlay(l, m.root.clone(), dir, at)?,
                        Err(errno::ENOTDIR) => {
                            // A file bind mount of an overlay's file.
                            if !is_last {
                                return Err(errno::ENOTDIR);
                            }
                            let (parent, name) = split_host(&m.root);
                            let parent = Here::overlay(l, parent, None)?;
                            let mut r = done(parent, name, true)?;
                            r.ns_path = Some(child_ns.clone());
                            r.mount_flags = m.flags;
                            r.fstype = m.fstype;
                            r.mount_id = m.id;
                            return Ok(r);
                        }
                        Err(e) => return Err(e),
                    };
                    if is_last {
                        return done(next, b".".to_vec(), true);
                    }
                    ancestors.push(std::mem::replace(&mut here, next));
                    continue;
                }
                if let Source::Store(id) = &m.source {
                    let at = Some((m.id, child_ns.clone()));
                    let next = match StoreDir::at(*id, &m.root) {
                        Ok(d) => Here::of_store(d, at)?,
                        Err(errno::ENOTDIR) => {
                            // A file bind mount of a file of the store.
                            if !is_last {
                                return Err(errno::ENOTDIR);
                            }
                            let (parent, name) = split_host(&m.root);
                            let parent = Here::of_store(StoreDir::at(*id, &parent)?, None)?;
                            let mut r = done(parent, name, true)?;
                            r.ns_path = Some(child_ns.clone());
                            r.mount_flags = m.flags;
                            r.fstype = m.fstype;
                            r.mount_id = m.id;
                            return Ok(r);
                        }
                        Err(e) => return Err(e),
                    };
                    if is_last {
                        return done(next, b".".to_vec(), true);
                    }
                    ancestors.push(std::mem::replace(&mut here, next));
                    continue;
                }
                // What the mount shows, found without following a link the
                // guest could have put in its source's place.
                let (parent, name) = mount_parent(v, &m)?;
                let c_name = cstr(&name)?;
                let mut st: libc::stat = crate::host::sys::zeroed();
                if crate::host::sys::fstatat(
                    parent.as_raw_fd(),
                    &c_name,
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                ) != 0
                {
                    return Err(e());
                }
                let kind = st.st_mode & libc::S_IFMT;
                if kind == libc::S_IFLNK {
                    return Err(errno::ELOOP);
                }
                if kind != libc::S_IFDIR {
                    // A file bind mount: the host file itself.
                    if !is_last {
                        return Err(errno::ENOTDIR);
                    }
                    let dir = parent;
                    let mut r = done(
                        Here {
                            dir: Arc::new(dir),
                            at: None,
                            phantom: false,
                            ovl: None,
                            store: None,
                        },
                        name,
                        true,
                    )?;
                    r.ns_path = Some(child_ns.clone());
                    r.mount_flags = m.flags;
                    r.fstype = m.fstype;
                    r.mount_id = m.id;
                    return Ok(r);
                }
                let dir = Arc::new(open_in_mount(v, &m, b"")?);
                let next = Here {
                    dir,
                    at: Some((m.id, child_ns)),
                    phantom: false,
                    ovl: None,
                    store: None,
                };
                if is_last {
                    return done(next, b".".to_vec(), true);
                }
                ancestors.push(std::mem::replace(&mut here, next));
                continue;
            }
        }
        // Inside fwe's own `/proc`: names it serves itself (`Fs::synthetic`
        // answers for the last), and the magic links that lead out of it
        // to a descriptor's file, the working directory or the root.
        if here.phantom
            && let Some((id, ns)) = &here.at
            && let Some(m) = table.get(*id).filter(|m| m.source == Source::Synthetic)
        {
            let (id, child_ns) = (*id, mounts::join(ns, &comp));
            if is_last {
                // A descriptor's link, followed: the file it was opened at.
                let link = match m.fstype {
                    FsType::Proc => mounts::under(&child_ns, &m.point).and_then(proc_magic_link),
                    _ => None,
                };
                if follow_final
                    && let Some(MagicLink::Fd(fd)) = link
                    && let Some(guest) =
                        crate::fdmarks::origin(fd).and_then(|o| from_ns(v.proc_root, &o.ns_path))
                {
                    symlinks += 1;
                    if symlinks > MAX_SYMLINKS {
                        return Err(errno::ELOOP);
                    }
                    return walk_in(v, fcntl::AT_FDCWD as i32, &guest, true);
                }
                if follow_final && let Some(MagicLink::Other { host, cwd }) = link {
                    return resolve_other(v, host, cwd, b"", true);
                }
                return done(here, comp, false);
            }
            let link = match m.fstype {
                FsType::Proc => mounts::under(&child_ns, &m.point).and_then(proc_magic_link),
                _ => None,
            };
            if let Some(MagicLink::Other { host, cwd }) = link {
                let rest: Vec<&[u8]> = pending.iter().rev().map(|c| &c[..]).collect();
                return resolve_other(v, host, cwd, &rest.join(&b'/'), follow_final);
            }
            let next = match link {
                Some(MagicLink::Other { .. }) => unreachable!("followed above"),
                Some(MagicLink::Fd(fd)) => match overlay_here(&table, &root_ns, fd)? {
                    Some(here) => here,
                    None if let Some(here) = store_here(&table, &root_ns, fd)? => here,
                    None => {
                        let ns = fd_path(fd)
                            .and_then(|h| host_to_ns(&table, &h))
                            .filter(|ns| mounts::under(ns, &root_ns).is_some());
                        let at = ns.map(|ns| (table.locate(&ns).0.id, ns));
                        Here {
                            dir: Arc::new(dup_cloexec(fd)?),
                            at,
                            phantom: false,
                            ovl: None,
                            store: None,
                        }
                    }
                },
                Some(MagicLink::Cwd) => enter(&to_ns(v.proc_root, v.cwd))?,
                Some(MagicLink::Root) => enter(&root_ns)?,
                None => {
                    let dir = dup_cloexec(here.dir.as_raw_fd())?;
                    Here {
                        dir: Arc::new(dir),
                        at: Some((id, child_ns)),
                        phantom: true,
                        ovl: None,
                        store: None,
                    }
                }
            };
            if link.is_some() {
                // `..` from there is the file's own parent.
                ancestors.clear();
                here = next;
            } else {
                ancestors.push(std::mem::replace(&mut here, next));
            }
            continue;
        }
        // A name too long for the store's directories is refused by its
        // lookup, before any check of what is done with it (as tmpfs's
        // `simple_lookup`).
        if here.store.is_some() && !here.phantom && comp.len() > crate::filestore::tree::NAME_MAX {
            return Err(errno::ENAMETOOLONG);
        }
        if is_last && !follow_final {
            return done(here, comp, false);
        }
        let comp_c = cstr(&comp)?;
        let step = if here.phantom {
            Step::Missing
        } else if let Some(d) = here.store.as_ref().filter(|_| here.ovl.is_none()) {
            // A file found, then removed by another before the look at it
            // (its link read, its status taken) is missing, as the name is.
            let found = d.find(&comp).and_then(|(ino, st)| {
                match st.mode & crate::filestore::tree::S_IFMT {
                    crate::filestore::tree::S_IFLNK => {
                        if is_last && crate::sysctl::protected_links().0 {
                            may_follow_in_store(d, &st, access.fsuid)?;
                        }
                        Ok(Step::Link(d.fs.lock()?.readlink(ino)?))
                    }
                    crate::filestore::tree::S_IFDIR if !is_last => Ok(Step::StoreDir(ino)),
                    _ => {
                        seen = Some(Ok(d.host_stat(ino)?));
                        Ok(Step::Other)
                    }
                }
            });
            match found {
                Ok(step) => step,
                Err(errno::ENOENT) => {
                    seen = Some(Err(libc::ENOENT));
                    Step::Missing
                }
                Err(e) => return Err(e),
            }
        } else if let Some(o) = &here.ovl {
            // What the walk saw on the host before is not this name's.
            seen = None;
            match overlay::lookup(&o.layers, &o.dir, &comp)? {
                overlay::Found::Missing => Step::Missing,
                overlay::Found::Dir(d) => {
                    if is_last {
                        found_last = Some(overlay::Found::Dir(d.clone()));
                    }
                    Step::OvlDir(d)
                }
                overlay::Found::Other { layer, link: true } => {
                    let in_layer = o.dir.dirs[layer].as_ref().expect("its layer");
                    // The link as its layer has it, in the directory as the
                    // topmost layer shows it.
                    if is_last && crate::sysctl::protected_links().0 {
                        let owner = match in_layer {
                            overlay::LDir::Host(fd) => {
                                guest_stat_at(fd.as_raw_fd(), &comp_c).map(|st| st.st_uid)
                            }
                            overlay::LDir::Store(d) => d.find(&comp).ok().map(|f| f.1.uid),
                        };
                        let top = here.stat();
                        if let (Some(owner), Some(top)) = (owner, top) {
                            follows(owner, &top, access.fsuid)?;
                        }
                    }
                    Step::Link(in_layer.readlink(&comp)?)
                }
                found @ overlay::Found::Other { .. } => {
                    if is_last {
                        found_last = Some(found);
                    }
                    Step::Other
                }
            }
        } else if is_last {
            // The last name is looked at, not read as a link: what it is
            // serves the caller too ([`Resolved::seen`]).
            let mut st: libc::stat = crate::host::sys::zeroed();
            let r = crate::host::sys::fstatat(
                here.dir.as_raw_fd(),
                &comp_c,
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            );
            match (r, e()) {
                (0, _) if st.st_mode & libc::S_IFMT == libc::S_IFLNK => {
                    Step::Link(readlink_at(here.dir.as_raw_fd(), &comp_c)?)
                }
                (0, _) => {
                    seen = Some(Ok(st));
                    Step::Other
                }
                (_, errno::ENOENT) => {
                    seen = Some(Err(libc::ENOENT));
                    Step::Missing
                }
                (_, other) => return Err(other),
            }
        } else {
            match readlink_at(here.dir.as_raw_fd(), &comp_c) {
                Ok(target) => Step::Link(target),
                // Not a symlink.
                Err(errno::EINVAL) => Step::Other,
                Err(errno::ENOENT) => Step::Missing,
                Err(other) => return Err(other),
            }
        };
        match step {
            Step::Link(target) => {
                symlinks += 1;
                if symlinks > MAX_SYMLINKS {
                    return Err(errno::ELOOP);
                }
                if is_last
                    && here.ovl.is_none()
                    && here.store.is_none()
                    && crate::sysctl::protected_links().0
                {
                    let d = here.dir.as_raw_fd();
                    may_follow(d, &comp_c, d, access.fsuid)?;
                }
                // A mount whose links are not followed.
                let nofollow = here
                    .at
                    .as_ref()
                    .and_then(|(id, _)| table.get(*id))
                    .is_some_and(|m| m.flags & mounts::ms::NOSYMFOLLOW != 0);
                if nofollow {
                    return Err(errno::ELOOP);
                }
                if target.first() == Some(&b'/') {
                    here = enter(&root_ns)?;
                    ancestors.clear();
                }
                whole_runs = !check_search;
                // The target's names, resolved next: `pending` is a stack
                // popped from the end, so they go on it reversed.
                let mut parts = components(&target);
                parts.reverse();
                pending.extend(parts);
            }
            Step::Other | Step::OvlDir(_) if is_last => {
                let mut r = finish(here, comp, false, found_last.take())?;
                // What the walk saw of it on the host; in an overlay,
                // `finish` gives what is kept.
                if seen.is_some() {
                    r.seen = seen;
                }
                return Ok(r);
            }
            // Not a directory, in fwe's store: nothing is below it.
            Step::Other if here.store.is_some() => return Err(errno::ENOTDIR),
            Step::StoreDir(ino) => {
                let d = here.store.as_ref().expect("in fwe's store");
                let at = here.at.as_ref().map(|(id, ns)| (*id, mounts::join(ns, &comp)));
                let next = Here::of_store(StoreDir { fs: d.fs.clone(), ino }, at)?;
                ancestors.push(std::mem::replace(&mut here, next));
            }
            Step::Other => {
                let child = open_dir(here.dir.as_raw_fd(), &comp_c)?;
                let at = here.at.as_ref().map(|(id, ns)| (*id, mounts::join(ns, &comp)));
                let next =
                    Here { dir: Arc::new(child), at, phantom: false, ovl: None, store: None };
                ancestors.push(std::mem::replace(&mut here, next));
            }
            Step::OvlDir(d) => {
                let o = here.ovl.as_ref().expect("in an overlay");
                let at = here.at.as_ref().map(|(id, ns)| (*id, mounts::join(ns, &comp)));
                let next = Here::of_overlay(&o.layers, mounts::join(&o.path, &comp), d, at)?;
                ancestors.push(std::mem::replace(&mut here, next));
            }
            Step::Missing => {
                let below = here.at.as_ref().map(|(_, ns)| mounts::join(ns, &comp)).filter(|p| {
                    table
                        .mounts
                        .iter()
                        .any(|o| mounts::under(&o.point, p).is_some_and(|r| !r.is_empty()))
                });
                if let Some(p) = below {
                    // Missing, but a mount hangs below it.
                    let at = Some((here.at.as_ref().unwrap().0, p));
                    let dir = dup_cloexec(here.dir.as_raw_fd())?;
                    let next =
                        Here { dir: Arc::new(dir), at, phantom: true, ovl: None, store: None };
                    ancestors.push(std::mem::replace(&mut here, next));
                    continue;
                }
                if is_last {
                    let mut r = done(here, comp, false)?;
                    r.seen = seen;
                    return Ok(r);
                }
                return Err(errno::ENOENT);
            }
        }
    }
    done(here, b".".to_vec(), false)
}

/// The host directories at the top of what mount `m` shows: its source's
/// directory, or each of an overlay's host layers'.
fn mount_tops(m: &Mount) -> Vec<Vec<u8>> {
    match &m.source {
        Source::Host(_) => m.host_path(b"").into_iter().collect(),
        Source::Overlay(l) => {
            l.places().filter_map(overlay::Place::host).map(|p| mounts::join(p, &m.root)).collect()
        }
        Source::Synthetic | Source::Ns(_) | Source::Store(_) => Vec::new(),
    }
}

/// Where a magic link of `/proc` leads.
#[derive(Clone, Copy)]
enum MagicLink {
    /// The file open as this process's descriptor.
    Fd(i32),
    Cwd,
    Root,
    /// Another process's root or (`cwd`) working directory: a path
    /// through it goes on in that process's view ([`resolve_other`]).
    Other {
        host: crate::ids::HostPid,
        cwd: bool,
    },
}

/// The magic link at `rel` in a `proc` mount (`self/fd/3`, `self/cwd`,
/// and the like, `self` also as this process's pid or `thread-self`), if it
/// is one of this process's, or another process's root or working
/// directory.
fn proc_magic_link(rel: &[u8]) -> Option<MagicLink> {
    let parts: Vec<&[u8]> = rel.split(|&b| b == b'/').filter(|p| !p.is_empty()).collect();
    let own = |p: &[u8]| {
        p == b"self"
            || p == b"thread-self"
            || std::str::from_utf8(p).ok().and_then(|n| n.parse::<i32>().ok())
                == Some(crate::pidns::to_guest(crate::host::pid().get()))
    };
    match parts[..] {
        [who, b"fd", n] if own(who) => {
            let fd = std::str::from_utf8(n).ok()?.parse::<i32>().ok()?;
            crate::fdtable::guest_visible(fd).then_some(MagicLink::Fd(fd))
        }
        [who, b"cwd"] if own(who) => Some(MagicLink::Cwd),
        [who, b"root"] if own(who) => Some(MagicLink::Root),
        [who, which @ (b"root" | b"cwd")] => {
            let pid = std::str::from_utf8(who).ok()?.parse::<i32>().ok()?;
            let host = crate::pidns::to_host(pid)?;
            Some(MagicLink::Other { host, cwd: which == b"cwd" })
        }
        _ => None,
    }
}

/// The rest of a path, `rest`, walked through another process's root or
/// (`cwd`) working directory (`/proc/<pid>/root`, `/proc/<pid>/cwd`),
/// resolved in that process's view: its mount namespace, from its root or
/// working directory, as Linux goes on in the other process's `fs_struct`
/// (runsc reaches a container's root so, through its gofer's).
fn resolve_other(
    v: &View,
    host: crate::ids::HostPid,
    cwd: bool,
    rest: &[u8],
    follow_final: bool,
) -> Result<Resolved, i32> {
    let o = OtherView::of(host).ok_or(errno::ENOENT)?;
    let ns = Ns::join(&o.mnt, 0)?;
    let cwd_path = from_ns(&o.root, &o.cwd).unwrap_or_else(|| b"/".to_vec());
    let view =
        View { root: v.root, root_host: v.root_host, ns: &ns, proc_root: &o.root, cwd: &cwd_path };
    let start: &[u8] = if cwd { &cwd_path } else { b"/" };
    resolve_in(&view, fcntl::AT_FDCWD as i32, &mounts::join(start, rest), follow_final)
}

/// The magic link of the process's that `rel` (a path in a `proc` mount)
/// goes through to something below what it leads to, and the rest of it.
fn through_magic_link(rel: &[u8]) -> Option<(MagicLink, Vec<u8>)> {
    let parts: Vec<&[u8]> = rel.split(|&b| b == b'/').filter(|p| !p.is_empty()).collect();
    (2..=3).filter(|&k| parts.len() > k).find_map(|k| {
        let link = proc_magic_link(&parts[..k].join(&b'/'))?;
        Some((link, parts[k..].join(&b'/')))
    })
}

/// fwe's directory of the device nodes Linux has and the host does not
/// (`full`, the loop devices), with node `name` (of `node`) made in it on
/// first use.
fn fwe_device(name: &[u8], node: crate::devnodes::Node) -> Result<Vec<u8>, i32> {
    let dir = fwe_device_dir()?;
    let d = cstr(&dir)?;
    // SAFETY: [ffi] a NUL-terminated path in fwe's private directory.
    unsafe { libc::mkdir(d.as_ptr(), 0o755) };
    let fd = open_host_dir(&dir)?;
    // Linux's modes: anyone can use /dev/full, only root and the disk
    // group a disk.
    // Anyone can use the GPU, as a Linux desktop's user can its render node.
    let anyone = node.kind == crate::devnodes::S_IFCHR && node.major == 1
        || crate::vulkan::device::is_node(node)
        || crate::ntsync::is_node(node);
    let perm = if anyone { 0o666 } else { 0o660 };
    match crate::devnodes::make_exact(fd.as_raw_fd(), &cstr(name)?, node, perm) {
        Ok(()) | Err(errno::EEXIST) => Ok(dir),
        Err(e) => Err(e),
    }
}

/// Name `name` in host directory `dir`, which fwe shows at namespace path
/// `ns` in a mount of `mount_flags`, `fstype` and `mount_id` (a device node
/// of `/dev`, a file of fwe's in `/etc/vulkan/icd.d` or PipeWire's module
/// directory).
fn fixed_place(
    dir: &[u8],
    name: Vec<u8>,
    ns: Vec<u8>,
    mount_flags: u64,
    fstype: FsType,
    mount_id: u32,
) -> Result<Resolved, i32> {
    let dir = cstr(dir)?;
    // SAFETY: [ffi] plain host call; the result is checked and owned.
    let fd =
        unsafe { libc::open(dir.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(e());
    }
    // SAFETY: [ffi] `fd` is a fresh owned descriptor.
    let mut r = Resolved::plain(unsafe { OwnedFd::from_raw_fd(fd) }, name);
    // Where it is in the namespace, which an open of it records.
    (r.ns_path, r.mount_flags, r.fstype, r.mount_id) = (Some(ns), mount_flags, fstype, mount_id);
    Ok(r)
}

/// Where `/dev/dri` or one of the GPU's DRM nodes (`rel`, the path under
/// `/dev`) is in fwe's directory of device nodes: the directory holding
/// it, and its name there; the directory and the nodes are made on first
/// use.
fn dri_place(rel: &[u8]) -> Result<(Vec<u8>, Vec<u8>), i32> {
    let devices = fwe_device_dir()?;
    let dri = mounts::join(&devices, b"dri");
    for d in [&devices, &dri] {
        let c = cstr(d)?;
        // SAFETY: [ffi] a NUL-terminated path in fwe's private directory.
        unsafe { libc::mkdir(c.as_ptr(), 0o755) };
    }
    let fd = open_host_dir(&dri)?;
    // Anyone can use the GPU, as the seat's user can a Linux desktop's.
    for kind in crate::vulkan::drm::Kind::ALL {
        match crate::devnodes::make_exact(fd.as_raw_fd(), &cstr(kind.name())?, kind.node(), 0o666) {
            Ok(()) | Err(errno::EEXIST) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(match rel.strip_prefix(b"dri/") {
        Some(name) => (dri, name.to_vec()),
        None => (devices, b"dri".to_vec()),
    })
}

/// fwe's directory of the device nodes Linux has and the host does not.
fn fwe_device_dir() -> Result<Vec<u8>, i32> {
    Ok(mounts::join(&shm::user_dir()?, format!("v{}-dev", crate::shared::FORMAT).as_bytes()))
}

/// `/dev/full`'s numbers.
fn full_node() -> crate::devnodes::Node {
    crate::devnodes::Node { kind: crate::devnodes::S_IFCHR, major: 1, minor: 7 }
}

/// The directory holding what mount `m` shows, open, and that entry's name:
/// within the rootfs, reached a component at a time without following a
/// link; elsewhere (fwe's own directories, a host device), by its path.
fn mount_parent(v: &View, m: &Mount) -> Result<(OwnedFd, Vec<u8>), i32> {
    let Source::Host(base) = &m.source else { return Err(errno::ENOENT) };
    if base == v.root_host {
        let mut comps = components(&m.root);
        let Some(name) = comps.pop() else {
            // The rootfs itself: its parent is out of reach; its own top.
            return Ok((dup_cloexec(v.root)?, b".".to_vec()));
        };
        let mut d = dup_cloexec(v.root)?;
        for c in comps {
            d = open_dir(d.as_raw_fd(), &cstr(&c)?)?;
        }
        return Ok((d, name));
    }
    let host = mounts::join(base, &m.root);
    let (parent, name) = split_host(&host);
    Ok((open_host_dir(&parent)?, name))
}

/// A host path's directory and final name.
fn split_host(host: &[u8]) -> (Vec<u8>, Vec<u8>) {
    match host.iter().rposition(|&b| b == b'/') {
        Some(0) => (b"/".to_vec(), host[1..].to_vec()),
        Some(i) => (host[..i].to_vec(), host[i + 1..].to_vec()),
        None => (b".".to_vec(), host.to_vec()),
    }
}

fn open_host_dir(path: &[u8]) -> Result<OwnedFd, i32> {
    let p = cstr(path)?;
    // SAFETY: [ffi] opening a host directory by path.
    let fd =
        unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(e());
    }
    // SAFETY: [ffi] `fd` is a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The filesystem view the socket calls resolve `AF_UNIX` paths in: they
/// run without the kernel lock, so the [`Fs`] that [`Fs::publish`] was
/// called on keeps a copy of its root and working directory here.
struct Published {
    /// The root directory descriptor, owned by that [`Fs`] (which lives as
    /// long as the process).
    root: i32,
    root_host: Vec<u8>,
    ns: Arc<Ns>,
    proc_root: Vec<u8>,
    cwd: Vec<u8>,
}

impl Published {
    fn view(&self) -> View<'_> {
        View {
            root: self.root,
            root_host: &self.root_host,
            ns: &self.ns,
            proc_root: &self.proc_root,
            cwd: &self.cwd,
        }
    }
}

// fork: held across a fork by `fs::hold`.
static PUBLISHED: std::sync::Mutex<Option<Published>> = std::sync::Mutex::new(None);

/// Moved on whenever the published view changes, under its lock: a lookup
/// made in it ([`ahead::put_direct`]) holds while this has not moved.
static VIEW_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Bring the published view's root and working directory to `v`, which
/// another process sharing them changed them to (for a call made without
/// the kernel lock; the process's [`Fs`] takes it as its next locked call
/// starts, [`crate::fsshare::take`]).
pub(crate) fn republish_shared(v: &crate::fsshare::View) {
    let mut view = published();
    if let Some(p) = view.as_mut() {
        VIEW_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Release);
        p.proc_root = v.root.clone();
        p.cwd = v.cwd.clone();
    }
}

fn published() -> std::sync::MutexGuard<'static, Option<Published>> {
    PUBLISHED.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether the published view's root is the host's own (no root
/// filesystem), whose files the host's checks are left to.
pub(crate) fn root_is_host() -> bool {
    published().as_ref().is_none_or(|p| p.root_host == b"/")
}

/// Forget the published view (for tests whose [`Fs`] goes away).
#[cfg(test)]
pub(crate) fn unpublish() {
    *published() = None;
}

/// Run `f` holding the published view's lock (see [`crate::fork_locked`]).
pub(crate) fn hold<R>(f: impl FnOnce() -> R) -> R {
    let _g = published();
    f()
}

/// The host path an `AF_UNIX` socket address's `path` names, resolved as a
/// file's path is (`follow_final` as for [`Fs::resolve`]), or `path`
/// itself when no filesystem view was published.
pub(crate) fn resolve_host(path: &[u8], follow_final: bool) -> Result<Vec<u8>, i32> {
    let view = published();
    let Some(v) = view.as_ref() else { return Ok(path.to_vec()) };
    let mut r = resolve_in(&v.view(), fcntl::AT_FDCWD as i32, path, follow_final)?;
    // A bind in an overlay: its directory copied up first, which might be
    // in fwe's store.
    if !follow_final && r.ovl.is_some() {
        r.prepare_bind(v.root_host == b"/")?;
    }
    // In fwe's store: the socket's node in fwe's directory
    // ([`crate::storenodes`]).
    if let Some(d) = &r.store {
        if follow_final {
            return crate::storenodes::connect_to(d, &r.name);
        }
        r.writable()?;
        return crate::storenodes::bind_at(d, &r.name, path, r.over_whiteout());
    }
    if !follow_final && r.ovl.is_none() {
        // A bind, which makes the socket's node there.
        r.prepare_bind(v.root_host == b"/")?;
    }
    let mut host = fd_path(r.dir.as_raw_fd()).ok_or(errno::ENOENT)?;
    if r.name != b"." {
        if host.last() != Some(&b'/') {
            host.push(b'/');
        }
        host.extend_from_slice(&r.name);
    }
    Ok(host)
}

thread_local! {
    /// A FIFO [`open_fifo_unlocked`] opened for this thread's `openat`: its
    /// descriptor, and the Linux flags it was opened with.
    static FIFO: std::cell::Cell<Option<(i32, u64)>> = const { std::cell::Cell::new(None) };
}

/// Whether [`open_fifo_unlocked`] holds a FIFO open for this thread's
/// `openat`, which takes it.
#[cfg(target_os = "macos")]
pub(crate) fn fifo_preopened() -> bool {
    FIFO.with(|f| f.get().is_some())
}

/// This host thread starts another guest thread ([`crate::thread_reused`]).
pub(crate) fn thread_reused() {
    UNMOUNTING.with(|u| u.set(false));
    FIFO.with(|f| f.set(None));
    ahead::clear();
}

/// FIFOs [`open_fifo_unlocked`] holds open for a thread's `openat`, by
/// fwe's descriptor: a fork child closes them, as no `openat` of its takes
/// them.
pub(crate) static PREOPENED: crate::firstlock::Mutex<Vec<i32>> =
    crate::firstlock::Mutex::new(Vec::new());

/// The FIFOs opened ahead, which a fork child does not keep
/// ([`forked_child_fifos`] closes them).
pub(crate) fn own_fifo_fds(out: &mut Vec<i32>) {
    out.extend_from_slice(&PREOPENED.lock().unwrap_or_else(|e| e.into_inner()));
}

/// In a fork child: close the FIFOs other threads of the parent opened
/// ahead of their `openat` ([`open_fifo_unlocked`]).
pub(crate) fn forked_child_fifos() {
    // (A list never taken is empty.)
    if PREOPENED.taken() {
        let fds = std::mem::take(&mut *PREOPENED.lock().unwrap_or_else(|e| e.into_inner()));
        for fd in fds {
            crate::host::sys::close(fd);
        }
    }
    FIFO.with(|f| f.set(None));
}

/// Whether `r` is a FIFO whose open by `flags` [`open_fifo_unlocked`]
/// waits for: one the caller can open so, by its guest owner and mode
/// (one it cannot is the locked open's to refuse, before it counts as a
/// reader or writer). A FIFO is opened to write through a read-only mount
/// too, and in an overlay's layer as it is.
fn fifo_to_wait_for(r: &Resolved, flags: u64, host_root: bool) -> bool {
    use fwe_abi::fcntl as f;
    if r.name == b"." {
        return false;
    }
    let Some(st) = r.lstat() else { return false };
    if st.st_mode & libc::S_IFMT != libc::S_IFIFO {
        return false;
    }
    // A file of fwe's store keeps the guest's mode and owner.
    let guest = if r.store.is_some() {
        st
    } else {
        let Ok(name) = r.name_c() else { return false };
        let Some(guest) = guest_stat_at(r.dir.as_raw_fd(), &name) else { return false };
        guest
    };
    let want = if flags & f::O_ACCMODE == f::O_WRONLY { 2 } else { 4 };
    // Without a root filesystem, the host's own (root's) are left to it.
    let host_own = host_root && guest.st_uid == 0 && guest.st_gid == 0;
    host_own || crate::creds::access().permits(&guest, want)
}

/// A resolution [`open_fifo_unlocked`] made for an `openat` that waits for
/// nothing, which the locked open of the same call takes instead of
/// resolving the path again: only for the same path, followed alike, in
/// the same view (root, working directory and mount table).
pub(crate) mod ahead {
    use super::{Resolved, View};
    use std::cell::RefCell;

    pub(crate) struct Key {
        root: i32,
        root_host: Vec<u8>,
        ns: usize,
        table: std::sync::Arc<crate::mounts::Table>,
        proc_root: Vec<u8>,
        cwd: Vec<u8>,
        path: Vec<u8>,
        follow: bool,
    }

    impl Key {
        pub(super) fn of(v: &View, path: &[u8], follow: bool) -> Key {
            Key {
                root: v.root,
                root_host: v.root_host.to_vec(),
                ns: std::ptr::from_ref(v.ns) as usize,
                table: v.ns.table(),
                proc_root: v.proc_root.to_vec(),
                cwd: v.cwd.to_vec(),
                path: path.to_vec(),
                follow,
            }
        }

        fn matches(&self, v: &View, path: &[u8], follow: bool) -> bool {
            self.path == path
                && self.follow == follow
                && self.root == v.root
                && self.root_host == v.root_host
                && self.ns == std::ptr::from_ref(v.ns) as usize
                && self.proc_root == v.proc_root
                && self.cwd == v.cwd
                && std::sync::Arc::ptr_eq(&self.table, &v.ns.table())
        }
    }

    thread_local! {
        static AHEAD: RefCell<Option<(Key, Resolved)>> = const { RefCell::new(None) };
        /// A one-call lookup made ahead ([`put_direct`]).
        static DIRECT: RefCell<Option<DirectAhead>> = const { RefCell::new(None) };
    }

    /// A one-call lookup ([`super::direct_in`]) made in the published view
    /// at a generation of it, for the locked call that follows.
    struct DirectAhead {
        generation: u64,
        table: std::sync::Arc<crate::mounts::Table>,
        path: Vec<u8>,
        direct: super::Direct,
    }

    /// Keep the one-call lookup of `path` (absolute, or from the working
    /// directory) made in view `v` for the locked call that follows.
    #[cfg(target_os = "macos")]
    pub(super) fn put_direct(v: &View, path: Vec<u8>, direct: super::Direct) {
        let generation = super::VIEW_GENERATION.load(std::sync::atomic::Ordering::Acquire);
        let table = v.ns.table();
        DIRECT.with(|d| *d.borrow_mut() = Some(DirectAhead { generation, table, path, direct }));
    }

    /// The one-call lookup made ahead, if it is of this lookup and the view
    /// has not changed since.
    pub(super) fn take_direct(v: &View, dirfd: i32, path: &[u8]) -> Option<super::Direct> {
        let a = DIRECT.with(|d| d.borrow_mut().take())?;
        let placed = path.first() == Some(&b'/') || dirfd as i64 == fwe_abi::fcntl::AT_FDCWD;
        (placed
            && a.path == path
            && a.direct.dir == v.root
            && a.generation == super::VIEW_GENERATION.load(std::sync::atomic::Ordering::Acquire)
            && std::sync::Arc::ptr_eq(&a.table, &v.ns.table()))
        .then_some(a.direct)
    }

    /// Whether a one-call lookup of this lookup was made ahead and holds
    /// (left for [`take_direct`]).
    pub(super) fn has_direct(v: &View, dirfd: i32, path: &[u8]) -> bool {
        let placed = path.first() == Some(&b'/') || dirfd as i64 == fwe_abi::fcntl::AT_FDCWD;
        placed
            && DIRECT.with(|d| {
                d.borrow().as_ref().is_some_and(|a| {
                    a.path == path
                        && a.direct.dir == v.root
                        && a.generation
                            == super::VIEW_GENERATION.load(std::sync::atomic::Ordering::Acquire)
                        && std::sync::Arc::ptr_eq(&a.table, &v.ns.table())
                })
            })
    }

    pub(super) fn put(key: Key, r: Resolved) {
        AHEAD.with(|a| *a.borrow_mut() = Some((key, r)));
    }

    /// The resolution made ahead, if it is of this lookup (`path` absolute
    /// or relative to the working directory, as the one ahead was).
    pub(super) fn take(v: &View, dirfd: i32, path: &[u8], follow: bool) -> Option<Resolved> {
        let (key, r) = AHEAD.with(|a| a.borrow_mut().take())?;
        let placed = path.first() == Some(&b'/') || dirfd as i64 == fwe_abi::fcntl::AT_FDCWD;
        (placed && key.matches(v, path, follow)).then_some(r)
    }

    /// Forget any resolution made ahead: the open it was made for is done.
    pub fn clear() {
        let _ = AHEAD.try_with(|a| a.borrow_mut().take());
        let _ = DIRECT.try_with(|d| d.borrow_mut().take());
    }
}

/// Whether the file of host metadata `st` is one a read-only open takes in
/// one host call ([`Direct`]): a regular file or a directory with no mode
/// or owner kept apart and not one of fwe's device nodes (a whiteout, a
/// loop device), which the whole way maps to what they stand for.
#[cfg(target_os = "macos")]
pub(crate) fn plain_file(st: &libc::stat) -> bool {
    matches!(st.st_mode & libc::S_IFMT, libc::S_IFREG | libc::S_IFDIR)
        && !crate::modes::marked(st)
        && !crate::devnodes::marked(st)
}

/// Whether an open by `flags` only reads or names the file (`O_PATH`):
/// no making, truncating or writing, nor `O_NOATIME` (the owner's to ask
/// for), as [`Direct`]'s one-call open takes.
#[cfg(target_os = "macos")]
pub(crate) fn reads_only(flags: u64) -> bool {
    // (With `O_PATH`, the access mode and the flags that make or change
    // are ignored, as on Linux.)
    let flags = if flags & fcntl::O_PATH != 0 {
        flags & (fcntl::O_PATH | fcntl::O_CLOEXEC | fcntl::O_DIRECTORY | fcntl::O_NOFOLLOW)
    } else {
        flags
    };
    // (`O_TMPFILE` holds `O_DIRECTORY`'s bit: all of it, or not at all.)
    flags & fcntl::O_ACCMODE == fcntl::O_RDONLY
        && flags & (fcntl::O_CREAT | fcntl::O_TRUNC) == 0
        && flags & fcntl::O_TMPFILE != fcntl::O_TMPFILE
        && flags & 0o1000000 == 0
}

/// Before an `openat(dirfd, path, flags)` that runs under the kernel lock:
/// if `path` names a FIFO and the open is one that waits for the other end
/// (to read or to write, without `O_NONBLOCK`), open it here, where the
/// wait holds no lock and a signal interrupts it (`EINTR`). The locked
/// open takes the descriptor ([`take_fifo`]). Any path is looked at (from
/// a descriptor too, which the walk starts from as the locked open's
/// does), and only opens that the locked open would not refuse first: not
/// one that needs to make the file (`O_CREAT|O_EXCL`), of a directory, of a
/// link not to be followed, or of a FIFO the caller cannot open so
/// ([`fifo_to_wait_for`]).
pub(crate) fn open_fifo_unlocked(dirfd: i32, path: u64, flags: u64) -> Result<(), i32> {
    use fwe_abi::fcntl as f;
    if flags & (f::O_NONBLOCK | f::O_PATH | f::O_DIRECTORY) != 0
        || flags & f::O_ACCMODE == f::O_RDWR
        || flags & (f::O_CREAT | f::O_EXCL) == f::O_CREAT | f::O_EXCL
    {
        return Ok(());
    }
    let Ok(path) = crate::uaccess::read_cstr(path, crate::uaccess::PATH_MAX) else { return Ok(()) };
    if path.is_empty() {
        return Ok(());
    }
    // A path the one-call lookups and the resolution handed on take:
    // absolute or from the working directory (a descriptor's path is
    // resolved here only to wait for a FIFO).
    let placed = path.first() == Some(&b'/') || dirfd as i64 == fcntl::AT_FDCWD;
    let follow = flags & f::O_NOFOLLOW == 0;
    // A FIFO opened here to see what the path names stays open until the
    // FIFO's own ends are: a writer it let through never finds no reader.
    #[cfg(target_os = "macos")]
    let mut seen: Option<OwnedFd> = None;
    // The opens to write of fwe's made before this open's first end of a
    // FIFO, and what that end found as it opened ([`crate::fifo::FirstEnd`]).
    let writers = crate::fifo::writers_before();
    let mut first: Option<crate::fifo::FirstEnd> = None;
    let (resolved, key, host_root) = {
        let view = published();
        let Some(v) = view.as_ref() else { return Ok(()) };
        let v = v.view();
        // An open only to read, in one host call where it finds what the
        // walk would: opened here, without waiting (a FIFO's open would),
        // and, a regular file or a directory, handed to the locked open,
        // which neither looks it up again nor asks whether it is a FIFO
        // first, and holds it non-blocking for fwe's sake
        // ([`crate::nonblock`]).
        #[cfg(target_os = "macos")]
        if placed
            && reads_only(flags)
            && !crate::reclocks::held()
            && let Some(mut d) = direct_in(&v, fcntl::AT_FDCWD as i32, &path)
        {
            let host = crate::host::open_flags_to_host(flags) & !libc::O_NOFOLLOW
                | libc::O_NOFOLLOW_ANY
                | libc::O_NONBLOCK
                | libc::O_NOCTTY;
            // SAFETY: [ffi] the root's descriptor and a NUL-terminated name.
            let fd = unsafe { libc::openat(d.dir, d.name.as_ptr(), host) };
            if fd < 0 {
                if matches!(e(), errno::ENOENT | errno::ENOTDIR) {
                    return Ok(());
                }
            } else {
                // Where a plug put it, in the guest's range once it is gone.
                let fd = crate::fdtable::into_range(fd);
                // SAFETY: [ffi] a descriptor just opened, ours alone.
                let fd = unsafe { OwnedFd::from_raw_fd(fd) };
                let mut st: libc::stat = crate::host::sys::zeroed();
                let plain =
                    crate::host::sys::fstat(fd.as_raw_fd(), &mut st) == 0 && plain_file(&st);
                if plain {
                    d.opened = Some((fd, st));
                    ahead::put_direct(&v, path, d);
                    return Ok(());
                }
                if st.st_mode & libc::S_IFMT == libc::S_IFIFO {
                    first = crate::fifo::first_end(fd.as_raw_fd(), writers);
                }
                seen = Some(fd);
            }
        }
        // In one host call where it finds what the walk would: no FIFO is
        // there to wait for.
        #[cfg(target_os = "macos")]
        if placed
            && !reads_only(flags)
            && let Some(d) = direct_in(&v, fcntl::AT_FDCWD as i32, &path)
        {
            let mut st: libc::stat = crate::host::sys::zeroed();
            // SAFETY: [ffi] the root's descriptor and a NUL-terminated name.
            let r =
                unsafe { libc::fstatat(d.dir, d.name.as_ptr(), &mut st, AT_SYMLINK_NOFOLLOW_ANY) };
            if r == 0 && !matches!(st.st_mode & libc::S_IFMT, libc::S_IFIFO | libc::S_IFLNK) {
                // The locked open looks it up no more.
                ahead::put_direct(&v, path, d);
                return Ok(());
            }
            if r != 0 && matches!(e(), errno::ENOENT | errno::ENOTDIR) {
                return Ok(());
            }
        }
        let key = placed.then(|| ahead::Key::of(&v, &path, follow));
        (resolve_in(&v, dirfd, &path, follow), key, v.root_host == b"/")
    };
    let Ok(r) = resolved else { return Ok(()) };
    // Not a FIFO to wait for: the locked open takes this resolution (of a
    // path it can tell again: absolute or from the working directory).
    if !fifo_to_wait_for(&r, flags, host_root) {
        if let Some(key) = key {
            ahead::put(key, r);
        }
        return Ok(());
    }
    let writes = flags & f::O_ACCMODE == f::O_WRONLY;
    // Where it is: a FIFO of fwe's store opens its node
    // ([`crate::storenodes`]).
    let (at, name) = match &r.store {
        Some(d) => {
            let Ok(file) = r.store_file() else { return Ok(()) };
            let Some(Some(node)) = file
                .map(|f| crate::storenodes::path(d.fs.id, f.ino).ok().and_then(|p| cstr(&p).ok()))
            else {
                return Ok(());
            };
            (libc::AT_FDCWD, node)
        }
        None => {
            let Ok(name) = r.name_c() else { return Ok(()) };
            (r.dir.as_raw_fd(), name)
        }
    };
    let access = if writes { libc::O_WRONLY } else { libc::O_RDONLY };
    let flags_host = libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // A reader holds a non-blocking end too, opened first (a reader
    // waiting counts as one on Linux and on the host alike): Linux's open
    // succeeds once a writer has come, even if a signal is pending by then,
    // where the host's returns `EINTR`; this end shows whether one came.
    let early = if writes {
        -1
    } else {
        // SAFETY: [ffi] as above; does not wait.
        unsafe { libc::openat(at, name.as_ptr(), access | libc::O_NONBLOCK | flags_host) }
    };
    if first.is_none() && early >= 0 {
        first = crate::fifo::first_end(early, writers);
    }
    // A writer already let through by the ends opened here, the one
    // opened to look and the one above, and gone again (it opened and
    // closed at once): Linux's open has seen it come, so this one
    // succeeds. The host's would wait for a writer that is not coming.
    // What was there as the first end opened is not one
    // ([`crate::fifo::FirstEnd::came`]).
    let came_before = |fd: i32| first.as_ref().is_some_and(|f| f.came(fd));
    #[cfg(target_os = "macos")]
    let looked = seen.as_ref().is_some_and(|s| came_before(s.as_raw_fd()));
    #[cfg(not(target_os = "macos"))]
    let looked = false;
    let mut already = early >= 0 && (looked || came_before(early));
    // The reader end above stands in for the one opened to look.
    #[cfg(target_os = "macos")]
    drop(seen);
    // A writer's open, which can let a blocking reader's through.
    let _writer = writes.then(|| {
        let mut st: libc::stat = crate::host::sys::zeroed();
        // SAFETY: [ffi] a directory descriptor, a NUL-terminated name and
        // a buffer of the size the host writes.
        unsafe { libc::fstatat(at, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        crate::fifo::writer_opening(&st)
    });
    let mut fd = -1;
    if !already {
        // The end marked if no writer is there, so that a look tells.
        if early >= 0 {
            crate::fifo::put_back(early);
        }
        loop {
            // One that came and went as the end was put back, or as the
            // open waited again, is looked for as it begins to wait.
            if came_before(early) {
                already = true;
                break;
            }
            // A reader's open let through by a writer of fwe's that put back
            // the end, the writers gone again, waits again: on Linux it waits
            // on.
            let restores = (early >= 0).then(|| crate::fifo::restores_before(early)).flatten();
            // SAFETY: [ffi] as above; waits for the other end.
            fd = unsafe { libc::openat(at, name.as_ptr(), access | flags_host) };
            if fd >= 0
                && restores.as_ref().is_some_and(|b| crate::fifo::let_through_by_restore(fd, b))
            {
                crate::host::sys::close(fd);
                continue;
            }
            break;
        }
    }
    let err = if already { errno::EINTR } else { e() };
    if early >= 0 {
        let came = fd < 0 && err == errno::EINTR && (already || came_before(early));
        if came {
            // A writer came (and maybe went): the open succeeded, as Linux's.
            // SAFETY: [ffi] fwe's own descriptor, made blocking as the guest
            // asked.
            unsafe {
                let fl = libc::fcntl(early, libc::F_GETFL);
                libc::fcntl(early, libc::F_SETFL, fl & !libc::O_NONBLOCK);
            }
            fd = early;
        } else {
            crate::host::sys::close(early);
        }
    }
    if fd < 0 {
        return Err(err);
    }
    // Out of the guest's range while it waits to be taken.
    let fd = crate::fdtable::reserve(fd)?;
    PREOPENED.lock().unwrap_or_else(|e| e.into_inner()).push(fd);
    if let Some((old, _)) = FIFO.with(|f| f.replace(Some((fd, flags)))) {
        forget_preopened(old);
        crate::host::sys::close(old);
    }
    Ok(())
}

fn forget_preopened(fd: i32) {
    PREOPENED.lock().unwrap_or_else(|e| e.into_inner()).retain(|&f| f != fd);
}

/// Close a FIFO [`open_fifo_unlocked`] opened that this thread's `openat`
/// did not take (it failed first), so it holds no end of the FIFO open.
pub(crate) fn drop_fifo() {
    if let Some((fd, _)) = FIFO.with(|f| f.take()) {
        forget_preopened(fd);
        crate::host::sys::close(fd);
    }
}

/// The FIFO [`open_fifo_unlocked`] opened for this thread's `openat` with
/// `flags`, if it is the file `st` describes: the locked open uses it
/// instead of waiting under the lock. Any other is closed.
pub(crate) fn take_fifo(flags: u64, st: &libc::stat) -> Option<i32> {
    let (fd, with) = FIFO.with(|f| f.take())?;
    forget_preopened(fd);
    let mut own: libc::stat = crate::host::sys::zeroed();
    let same = crate::host::sys::fstat(fd, &mut own) == 0
        && (own.st_dev, own.st_ino) == (st.st_dev, st.st_ino)
        && with & fwe_abi::fcntl::O_ACCMODE == flags & fwe_abi::fcntl::O_ACCMODE;
    // Into the guest's range, at the lowest free number as an open's.
    let guest = if same { crate::host::sys::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) } else { -1 };
    crate::host::sys::close(fd);
    (guest >= 0).then_some(guest)
}

/// The guest path of the host path an `AF_UNIX` socket is bound to, if it
/// is in the published view.
pub(crate) fn guest_of_host(host: &[u8]) -> Option<Vec<u8>> {
    // A socket bound in fwe's store: the address it was bound by.
    if let Some(guest) = crate::storenodes::guest_of(host) {
        return Some(guest);
    }
    let view = published();
    match view.as_ref() {
        Some(v) => from_ns(&v.proc_root, &host_to_ns(&v.ns.table(), host)?),
        None => Some(host.to_vec()),
    }
}

/// `<tid>/ns` (`None`) or `<tid>/ns/<kind>` of a live thread of this
/// process, from `/proc/self/task/`.
fn task_ns(rest: &[u8]) -> Option<(i32, Option<&[u8]>)> {
    let mut parts = rest.splitn(3, |&b| b == b'/');
    let tid = std::str::from_utf8(parts.next()?).ok()?.parse::<i32>().ok()?;
    if parts.next()? != b"ns" || !crate::thread::tids().contains(&tid) {
        return None;
    }
    Some((tid, parts.next().filter(|k| !k.is_empty())))
}

impl Fs {
    /// The link `/proc/self/task/<tid>/ns/<kind>` reads, this view being
    /// the calling thread's: a thread's own namespaces if it has them
    /// ([`crate::threadfs`]), else the process's.
    fn task_ns_link(&self, tid: i32, kind: &[u8]) -> Option<Vec<u8>> {
        if tid == crate::thread::tid() {
            return self.ns.link(kind, self.mnt.id());
        }
        if let Some(link) = crate::threadfs::view_of(tid, |f| f.ns.link(kind, f.mnt.id())) {
            return link;
        }
        if crate::threadfs::current().is_none() {
            return self.ns.link(kind, self.mnt.id());
        }
        let rec = crate::procreg::read(crate::host::pid())?;
        Some(crate::procpid::ns_link_of(kind, &rec.ns)).filter(|l| !l.is_empty())
    }
}

/// What another process shares of its view ([`Fs::share`]).
pub struct OtherView {
    /// Its mount namespace's record.
    pub mnt: Vec<u8>,
    /// Its root and working directory, paths in that namespace.
    pub root: Vec<u8>,
    pub cwd: Vec<u8>,
    /// Its resource limits (soft, hard).
    pub limits: Vec<(u64, u64)>,
}

impl OtherView {
    /// What host process `host` shares, if it does.
    pub fn of(host: crate::ids::HostPid) -> Option<OtherView> {
        let b = crate::procstore::get_of(crate::procstore::Kind::View, host)?;
        let mut d = crate::snapshot::Dec::new(&b);
        let (mnt, root, cwd) = (d.bytes(), d.bytes(), d.bytes());
        let limits = (0..fwe_abi::resource::RLIM_NLIMITS).map(|_| (d.u64(), d.u64())).collect();
        d.whole().then_some(OtherView { mnt, root, cwd, limits })
    }
}

/// The link `/proc/self` or `/proc/thread-self` is, where `absolute` (a
/// path in fwe's `/proc`) is one of them and `named` (the path it was
/// asked by) names it itself, not a directory it leads to: `self` to the
/// reader's pid, `thread-self` to its thread's directory, in the reader's
/// pid namespace, as Linux's links read in any `proc` mount. (fwe keeps a
/// process's own directory as `/proc/self` internally, so `/proc/<pid>`
/// of the reader is folded into it later, and stays a directory.)
fn own_link(absolute: &[u8], named: &[u8]) -> Option<crate::procfs::Entry> {
    // A trailing slash follows the link to the directory.
    if named.ends_with(b"/") {
        return None;
    }
    let last = components(named).pop()?;
    let tgid = crate::thread::tgid();
    match (absolute, &last[..]) {
        (b"/proc/self", b"self") => {
            Some(crate::procfs::Entry::Symlink(tgid.to_string().into_bytes()))
        }
        (b"/proc/thread-self", b"thread-self") => Some(crate::procfs::Entry::Symlink(
            format!("{tgid}/task/{}", crate::thread::tid()).into_bytes(),
        )),
        _ => None,
    }
}

/// The path in `/proc/self` that `/proc/thread-self` path `p` names: the
/// calling thread's own namespaces and status files in its task directory,
/// its process's for the rest, which its threads share.
fn thread_self(p: &[u8]) -> Option<Vec<u8>> {
    let rest = p.strip_prefix(b"/proc/thread-self")?;
    if !(rest.is_empty() || rest.starts_with(b"/")) {
        return None;
    }
    let own = rest.is_empty()
        || rest == b"/ns"
        || rest.starts_with(b"/ns/")
        || TASK_FILES.iter().any(|f| rest.strip_prefix(b"/") == Some(*f));
    Some(if own {
        [format!("/proc/self/task/{}", crate::thread::tid()).as_bytes(), rest].concat()
    } else {
        [&b"/proc/self"[..], rest].concat()
    })
}

/// `p`, a path in fwe's `/proc` with the reader's own process as
/// `/proc/self`, with what a thread's directory shows of its process's
/// (`/proc/self/task/<tid>/fd`: the descriptors its threads share) as the
/// process's own path: everything there but the thread's own files
/// ([`TASK_FILES`]) and namespaces.
fn task_shared(p: Vec<u8>) -> Vec<u8> {
    let Some(rest) = p.strip_prefix(b"/proc/self/task/") else { return p };
    let Some(slash) = rest.iter().position(|&b| b == b'/') else { return p };
    let (num, sub) = (&rest[..slash], &rest[slash..]);
    let first = sub[1..].split(|&b| b == b'/').next().unwrap_or(&[]);
    let mine = std::str::from_utf8(num)
        .ok()
        .and_then(|n| n.parse::<i32>().ok())
        .is_some_and(|t| crate::thread::tids().contains(&t));
    if !mine || first.is_empty() || first == b"ns" || TASK_FILES.contains(&first) {
        return p;
    }
    [&b"/proc/self"[..], sub].concat()
}

/// The files of `/proc/self/task/<tid>`.
const TASK_FILES: &[&[u8]] = &[b"stat", b"status", b"comm"];

/// `/proc/self/task/<rest>`: a thread of this process's directory, and in
/// it the thread's `stat` (its own state and CPU time), `comm` and
/// `status` (filled in on open, see `Kernel::task_status`).
fn task_entry(rest: &[u8]) -> crate::procfs::Entry {
    use crate::procfs::Entry;
    let (num, sub) = match rest.iter().position(|&b| b == b'/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, &b""[..]),
    };
    let Some(tid) = std::str::from_utf8(num).ok().and_then(|n| n.parse::<i32>().ok()) else {
        return Entry::Missing(fwe_abi::errno::ENOENT);
    };
    if !crate::thread::tids().contains(&tid) {
        return Entry::Missing(fwe_abi::errno::ENOENT);
    }
    let host = crate::host::pid();
    let comm = || match crate::thread::name_of(tid) {
        Some(name) => name.iter().take_while(|&&b| b != 0).copied().collect(),
        None => crate::procreg::read(host).map(|r| r.comm).unwrap_or_default(),
    };
    match sub {
        b"" => Entry::Dir,
        b"/stat" => {
            let mut h = crate::procpid::host_info(host).unwrap_or_default();
            if let Some((user, system, state)) = crate::thread::host_state(tid) {
                // The main thread's state is the process's, which tells
                // fwe's own work from the guest's waits
                // ([`crate::procpid::host_info`]); another's is its host
                // thread's, in a process neither stopped nor ended.
                if tid != crate::thread::tgid() && !matches!(h.state, b'T' | b'Z') {
                    h.state = state;
                }
                (h.utime, h.stime) =
                    (crate::procpid::ns_to_ticks(user), crate::procpid::ns_to_ticks(system));
            }
            Entry::File(crate::procpid::stat_line(tid, &comm(), &h))
        }
        b"/comm" => Entry::File([&comm()[..], b"\n"].concat()),
        b"/status" => Entry::File(Vec::new()),
        _ => Entry::Missing(fwe_abi::errno::ENOENT),
    }
}

/// A `/proc` path naming a process by pid, or a thread by its id: `Ok`
/// with the reader's own as `/proc/self/...` (any other path unchanged),
/// or `Err` with another's host pid (if it is in the reader's pid
/// namespace), pid and the rest of the path.
#[allow(clippy::type_complexity)]
fn own_or_other(absolute: &[u8]) -> Result<Vec<u8>, (Option<crate::ids::HostPid>, i32, Vec<u8>)> {
    let Some(rest) = absolute.strip_prefix(b"/proc/") else { return Ok(absolute.to_vec()) };
    let (num, sub) = match rest.iter().position(|&b| b == b'/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, &b""[..]),
    };
    if num.is_empty() || !num.iter().all(u8::is_ascii_digit) {
        return Ok(absolute.to_vec());
    }
    let Some(pid) = std::str::from_utf8(num).ok().and_then(|n| n.parse::<i32>().ok()) else {
        return Err((None, 0, sub.to_vec()));
    };
    if pid == crate::thread::tgid() {
        return Ok([&b"/proc/self"[..], sub].concat());
    }
    // A thread other than its process's leader, which `/proc` does not
    // list but serves: its process's directory, the thread's own `stat`,
    // `status` and `comm` in it.
    let thread_file = matches!(sub, b"/stat" | b"/status" | b"/comm");
    if crate::thread::tids().contains(&pid) {
        let dir = if thread_file { format!("/proc/self/task/{pid}") } else { "/proc/self".into() };
        return Ok([dir.as_bytes(), sub].concat());
    }
    if let Some((_, owner)) = crate::thread::named(pid) {
        let leader = crate::pidns::to_guest(owner.get());
        let sub = if thread_file {
            [format!("/task/{pid}").as_bytes(), sub].concat()
        } else {
            sub.to_vec()
        };
        return Err((Some(owner), leader, sub));
    }
    Err((crate::pidns::to_host(pid), pid, sub.to_vec()))
}

/// The inode number of the entry of fwe's own filesystems at `fs_path`
/// ([`Fs::synthetic_fs_path`]), as `stat` and `getdents` give it: 1 for
/// a filesystem's root, as Linux numbers `/proc`'s, else one made from its
/// path, the reader's own process named by its pid (`/proc/self/fd` is
/// `/proc/<pid>/fd`; `/proc/self` itself is a link of its own). Linux's
/// are as stable while the entry lasts, and as distinct.
pub(crate) fn synthetic_ino(fs_path: &[u8]) -> u64 {
    if matches!(fs_path, b"/proc" | b"/sys") || fs_path.ends_with(b":/") {
        return 1;
    }
    let tgid = crate::thread::tgid();
    let named = |rest: &[u8], dir: String| [dir.as_bytes(), rest].concat();
    let canon =
        match (fs_path.strip_prefix(b"/proc/self/"), fs_path.strip_prefix(b"/proc/thread-self/")) {
            (Some(rest), _) => named(rest, format!("/proc/{tgid}/")),
            (_, Some(rest)) => named(rest, format!("/proc/{tgid}/task/{}/", crate::thread::tid())),
            _ => fs_path.to_vec(),
        };
    // FNV-1a, folded to 32 bits as Linux's `/proc` numbers are, past the
    // small ones.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in &canon {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    0x1000 + (h ^ (h >> 32)) % (u64::from(u32::MAX) - 0x1000)
}

/// [`Fs::proc_target`] of `p`, a path in fwe's `/proc` (`/proc/42/maps`).
pub(crate) fn proc_target_of(p: &[u8]) -> Option<(Option<Option<crate::ids::HostPid>>, Vec<u8>)> {
    if let Some(own) = thread_self(p) {
        return proc_target_of(&own);
    }
    match own_or_other(p) {
        Ok(own) => Some((None, task_shared(own).strip_prefix(b"/proc/self")?.to_vec())),
        Err((host, _, sub)) => Some((Some(host), sub)),
    }
}

/// The host path of the file `fd` is open on.
pub(crate) fn host_path_of(fd: i32) -> Option<Vec<u8>> {
    fd_path(fd)
}

/// The host path of `name` in the directory `dir` is open on (`.` for the
/// directory itself).
pub(crate) fn host_path_in(dir: i32, name: &[u8]) -> Option<Vec<u8>> {
    let d = fd_path(dir)?;
    Some(if name == b"." { d } else { mounts::join(&d, name) })
}

/// Whether `target`, what `/proc/self/fd/<fd>` links to, is a path the
/// file can be opened by again; otherwise opening the link duplicates the
/// descriptor (a pipe, a socket, a memfd, a dma-buf).
pub(crate) fn has_path(fd: i32, target: &[u8]) -> bool {
    target.starts_with(b"/") && crate::memfd::name(fd).is_none() && !crate::dmabuf::is(fd)
}

/// Whether `fd` is open on a regular file (as the guest sees it).
fn regular_fd(fd: i32) -> bool {
    crate::fsops::linux_fstat(fd)
        .is_ok_and(|st| st.st_mode & fwe_abi::stat::S_IFMT == fwe_abi::stat::S_IFREG)
}

/// Whether descriptor `fd` is one of fwe's objects that a host file stands
/// in for (`/dev/null`, a pipe's end): a directory or file of its `/proc`
/// or `/sys`, an anonymous inode, a message queue.
pub fn stands_in(fd: i32) -> bool {
    crate::synthdir::is_synth(fd)
        || crate::procfile::is(fd)
        || crate::anonfd::is(fd)
        || crate::mqueue::is_queue(fd)
}

/// The host file of the standard device node `fd` is open on, if it is
/// one of them ([`DEVICES`]): what a bind mount or a clone of it shows.
pub fn device_of_fd(fd: i32) -> Option<Vec<u8>> {
    let p = fd_path(fd)?;
    if let Some(name) = p.strip_prefix(b"/dev/") {
        return DEVICES.contains(&name).then_some(p);
    }
    // One of fwe's own nodes (`/dev/full`, a loop device, the GPU's
    // render node).
    let (dir, _) = split_host(&p);
    let devices = fwe_device_dir().ok()?;
    (devices == dir || mounts::join(&devices, b"dri") == dir).then_some(p)
}

/// The whole contents of host file `path` ([`read_all`]).
pub fn read_all_path(path: &[u8]) -> Result<Vec<u8>, i32> {
    let path = std::ffi::CString::new(path).map_err(|_| errno::EINVAL)?;
    // SAFETY: [ffi] a NUL-terminated path.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(e());
    }
    // SAFETY: [ffi] a fresh descriptor this owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    read_all(fd.as_raw_fd())
}

/// A file fwe reads for itself (a program to run), open to be read
/// ([`Fs::program_file`]).
pub enum ProgramFile {
    /// One of fwe's own, made in memory (a `/proc` file).
    Made(Vec<u8>),
    /// The file of a guest's descriptor (a `/dev/fd` name), not owned here.
    Guest(i32),
    /// A file of fwe's store, through a mount with these flags.
    Store(crate::filestore::desc::File, u64),
    /// A host file, opened here.
    Host(OwnedFd),
}

impl ProgramFile {
    /// Its descriptor, for a descriptor's or a host file.
    fn fd(&self) -> Option<i32> {
        match self {
            ProgramFile::Guest(fd) => Some(*fd),
            ProgramFile::Host(fd) => Some(fd.as_raw_fd()),
            ProgramFile::Made(_) | ProgramFile::Store(..) => None,
        }
    }

    /// Its identity, for what is kept of it ([`crate::prepcache`]): `None`
    /// for one of fwe's own.
    pub fn id(&self) -> Option<crate::prepcache::FileId> {
        self.fd().and_then(crate::prepcache::FileId::of_fd)
    }

    /// Its size.
    fn size(&self) -> Result<u64, i32> {
        match self {
            ProgramFile::Made(data) => Ok(data.len() as u64),
            ProgramFile::Store(file, _) => crate::filestore::io::size(*file),
            _ => {
                let fd = self.fd().expect("a descriptor's file");
                if let Some(st) = crate::filestore::io::stat(fd) {
                    return st.map(|st| st.st_size as u64);
                }
                let mut st: libc::stat = crate::host::sys::zeroed();
                if crate::host::sys::fstat(fd, &mut st) != 0 {
                    return Err(e());
                }
                Ok(st.st_size.max(0) as u64)
            }
        }
    }

    /// Up to `len` bytes at `off` (fewer at the file's end).
    pub fn read_at(&self, off: u64, len: u64) -> Result<Vec<u8>, i32> {
        match self {
            ProgramFile::Made(data) => {
                let from = (off as usize).min(data.len());
                Ok(data[from..from + (len as usize).min(data.len() - from)].to_vec())
            }
            ProgramFile::Store(file, flags) => {
                crate::filestore::io::read_file_at(*file, *flags, off, len)
            }
            _ => {
                let fd = self.fd().expect("a descriptor's file");
                if let Some(r) = crate::filestore::io::read_at(fd, off, len) {
                    return r;
                }
                pread_upto(fd, off, len, len.min(1 << 16) as usize)
            }
        }
    }

    /// The whole file.
    pub fn read_all(&self) -> Result<ProgramBytes, i32> {
        match self {
            ProgramFile::Made(data) => Ok(ProgramBytes::Read(data.clone())),
            ProgramFile::Store(file, flags) => {
                crate::filestore::io::read_file(*file, *flags).map(ProgramBytes::Read)
            }
            _ => ProgramBytes::of_fd(self.fd().expect("a descriptor's file")),
        }
    }

    /// Its first bytes, as many as the checks of a program before it runs
    /// read ([`fwe_elf::head_len`]), and its length: what is read of a
    /// program a fresh fwe reads itself.
    pub fn head(&self) -> Result<(Vec<u8>, u64), i32> {
        let len = self.size()?;
        // The ELF header and, in every linker's layout, the program headers
        // and the dynamic linker's path.
        let mut head = self.read_at(0, len.min(4096))?;
        loop {
            let want = fwe_elf::head_len(&head).min(len);
            let have = head.len() as u64;
            if want <= have {
                return Ok((head, len));
            }
            let more = self.read_at(have, want - have)?;
            // (A file cut short as it is read: what was read is checked.)
            if more.is_empty() {
                return Ok((head, len));
            }
            head.extend_from_slice(&more);
        }
    }
}

/// Up to `len` bytes at `off` of host file `fd` (fewer at its end), read
/// straight into memory first sized for `expect` bytes.
fn pread_upto(fd: i32, off: u64, len: u64, expect: usize) -> Result<Vec<u8>, i32> {
    let mut data: Vec<u8> = Vec::with_capacity(expect);
    loop {
        let left = len - data.len() as u64;
        if left == 0 {
            return Ok(data);
        }
        if data.len() == data.capacity() {
            data.reserve(left.min(1 << 16) as usize);
        }
        let room = data.spare_capacity_mut();
        let n = room.len().min(left as usize);
        // SAFETY: [ffi] `n` bytes of the vector's allocation past its length.
        let r = unsafe {
            libc::pread(fd, room.as_mut_ptr().cast(), n, (off + data.len() as u64) as libc::off_t)
        };
        if r < 0 {
            return Err(e());
        }
        if r == 0 {
            return Ok(data);
        }
        // SAFETY: [ptr] `pread` wrote the `r` bytes past the length.
        unsafe { data.set_len(data.len() + r as usize) };
    }
}

/// The whole of the file open on `fd`, read straight into memory sized
/// for it at once.
fn read_all(fd: i32) -> Result<Vec<u8>, i32> {
    if let Some(r) = crate::filestore::io::read_at(fd, 0, u64::MAX) {
        return r;
    }
    let mut st: libc::stat = crate::host::sys::zeroed();
    let size =
        if crate::host::sys::fstat(fd, &mut st) == 0 { st.st_size.max(0) as usize } else { 0 };
    // (A byte more: the read that finds the end needs room, and growing
    // the memory then would copy all of it.)
    pread_upto(fd, 0, u64::MAX, size + 1)
}

/// A program file's whole contents, to be parsed and loaded: a host file
/// mapped, whose pages are read only where the parse and the load look (a
/// program whose prepared image is kept, [`crate::prepcache`], needs only
/// its headers), or a copy of the bytes of one of fwe's own files.
///
/// A host file mapped is as Linux's loader has a program: one truncated
/// by another process as it is loaded ends the process that loads it (a
/// `SIGBUS`), as it would on Linux.
pub enum ProgramBytes {
    /// A regular host file, mapped privately and read-only.
    Mapped(crate::hostmap::HostMap),
    /// A copy: a file of fwe's store or made by fwe, or an empty one.
    Read(Vec<u8>),
}

impl ProgramBytes {
    /// The whole contents of the file `fd` is open on, from its start
    /// whatever its offset.
    pub fn of_fd(fd: i32) -> Result<ProgramBytes, i32> {
        if let Some(r) = crate::filestore::io::read_at(fd, 0, u64::MAX) {
            return r.map(ProgramBytes::Read);
        }
        let mut st: libc::stat = crate::host::sys::zeroed();
        if crate::host::sys::fstat(fd, &mut st) != 0 {
            return Err(e());
        }
        if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_size <= 0 {
            return read_all(fd).map(ProgramBytes::Read);
        }
        crate::hostmap::HostMap::file(fd, 0, st.st_size as usize, libc::PROT_READ, false)
            .map(ProgramBytes::Mapped)
            .map_err(crate::host::errno_to_linux)
    }
}

impl std::ops::Deref for ProgramBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            // SAFETY: [ptr] a private, read-only copy of the file's pages,
            // which nothing here writes, mapped as long as `self` lives.
            ProgramBytes::Mapped(m) => unsafe { m.bytes() },
            ProgramBytes::Read(v) => v,
        }
    }
}

/// fwe's private directory on the host (`fwe-<uid>` in the user's
/// temporary directory), which a process fwe starts in a way that leaves
/// the host's answer for the temporary directory unreliable (a VM fork
/// child, see [`adopt_host_dir`]) is handed.
pub fn host_dir() -> Option<Vec<u8>> {
    shm::user_dir().ok()
}

/// Take `dir` as fwe's private directory ([`host_dir`]): the one the
/// parent has, so that every process of a run shares it (in a VM fork
/// child the host's lookup of the user's temporary directory gives
/// another one). Before anything here uses it.
pub fn adopt_host_dir(dir: Vec<u8>) {
    let _ = shm::USER_DIR.set(dir);
}

/// `/dev/shm`: Linux mounts a tmpfs there that every process on the
/// machine shares. fwe keeps one filesystem of its store in memory for it
/// per rootfs (the host's `/` included), private to the user, shared by
/// every fwe process that runs on that root ([`shm::store`]). Unlike a
/// tmpfs it outlives the processes, while its rootfs exists or a process
/// holds a file of it ([`crate::shared::collect`]).
pub(crate) mod shm {
    use super::e;
    use fwe_abi::errno;

    /// The user's own temporary directory on the host.
    fn user_temp() -> Vec<u8> {
        #[cfg(target_os = "macos")]
        {
            // `TMPDIR` as the system sets it, when it is that directory, or
            // the one an fwe process asked the system for, kept in the
            // process store: asking costs milliseconds (a daemon answers).
            use std::os::unix::ffi::OsStringExt;
            let env = std::env::var_os("TMPDIR").map(OsStringExt::into_vec);
            if let Some(dir) = env.and_then(system_tmpdir) {
                return dir;
            }
            if let Some(dir) = crate::procstore::user_temp().and_then(system_tmpdir) {
                return dir;
            }
            let mut buf = vec![0u8; 1024];
            // SAFETY: [ffi] `buf` is valid for its length; confstr
            // NUL-terminates.
            let n = unsafe {
                libc::confstr(libc::_CS_DARWIN_USER_TEMP_DIR, buf.as_mut_ptr().cast(), buf.len())
            };
            if n > 0 && n <= buf.len() {
                buf.truncate(n - 1);
                crate::procstore::set_user_temp(&buf);
                return buf;
            }
        }
        b"/tmp".to_vec()
    }

    /// `dir`, if it names a user's temporary directory as the system makes
    /// them (`/var/folders/<xx>/<id>/T`) and that one is this user's, which
    /// makes it this user's only one.
    #[cfg(target_os = "macos")]
    fn system_tmpdir(mut dir: Vec<u8>) -> Option<Vec<u8>> {
        while dir.len() > 1 && dir.last() == Some(&b'/') {
            dir.pop();
        }
        let rest = dir
            .strip_prefix(b"/var/folders/")
            .or_else(|| dir.strip_prefix(b"/private/var/folders/"))?;
        let parts: Vec<&[u8]> = rest.split(|&b| b == b'/').collect();
        let plain =
            |p: &&[u8]| !p.is_empty() && p.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_');
        if parts.len() != 3 || parts[2] != b"T" || !parts[..2].iter().all(plain) {
            return None;
        }
        let p = c(&dir).ok()?;
        let mut st: libc::stat = crate::host::sys::zeroed();
        // SAFETY: [ffi] `p` is NUL-terminated; `st` is a valid out-parameter.
        if unsafe { libc::lstat(p.as_ptr(), &mut st) } != 0 {
            return None;
        }
        let mine = st.st_uid == crate::host::sys::getuid();
        (mine && st.st_mode & libc::S_IFMT == libc::S_IFDIR && st.st_mode & 0o077 == 0)
            .then_some(dir)
    }

    fn c(path: &[u8]) -> Result<std::ffi::CString, i32> {
        std::ffi::CString::new(path).map_err(|_| errno::EINVAL)
    }

    /// Create the directory `path` with `mode` if it is missing, and check
    /// it is a real directory of this user's (not a link someone planted).
    fn ensure_dir(path: &[u8], mode: libc::mode_t, private: bool) -> Result<(), i32> {
        let p = c(path)?;
        // SAFETY: [ffi] `p` is NUL-terminated.
        if unsafe { libc::mkdir(p.as_ptr(), mode) } == 0 {
            // The mode as given, whatever the umask.
            // SAFETY: [ffi] as above.
            unsafe { libc::chmod(p.as_ptr(), mode) };
        }
        let mut st: libc::stat = crate::host::sys::zeroed();
        // SAFETY: [ffi] `p` is NUL-terminated; `st` is a valid out-parameter.
        if unsafe { libc::lstat(p.as_ptr(), &mut st) } != 0 {
            return Err(e());
        }
        let mine = st.st_uid == crate::host::sys::getuid();
        let dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        if !mine || !dir || (private && st.st_mode & 0o077 != 0) {
            return Err(errno::EACCES);
        }
        Ok(())
    }

    /// fwe's private directory for this user (`fwe-<uid>` in the user's
    /// temporary directory), created on first use.
    pub(crate) fn user_dir() -> Result<Vec<u8>, i32> {
        if let Some(d) = USER_DIR.get() {
            return Ok(d.clone());
        }
        let uid = crate::host::sys::getuid();
        let mut base = user_temp();
        if base.last() != Some(&b'/') {
            base.push(b'/');
        }
        base.extend_from_slice(format!("fwe-{uid}").as_bytes());
        ensure_dir(&base, 0o700, true)?;
        // Its canonical path, as the host reports a descriptor's (the user's
        // temporary directory is reached through the `/var` link).
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let canonical = std::fs::canonicalize(std::ffi::OsStr::from_bytes(&base))
            .map(|p| p.into_os_string().into_vec())
            .unwrap_or(base);
        Ok(USER_DIR.get_or_init(|| canonical).clone())
    }

    /// [`user_dir`], once known.
    pub(crate) static USER_DIR: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();

    /// The filesystem of fwe's store for the root at `root_host`, made on
    /// first use: what the initial namespace mounts at `/dev/shm`, every
    /// fwe process on that root sharing it. World-writable and sticky, of
    /// a tmpfs's default size, as Linux's.
    pub(crate) fn store(root_host: &[u8]) -> Result<u64, i32> {
        let id = crate::shared::hash(&[b"shm:", root_host].concat()) & !(0xff << 56) | 0x73 << 56;
        let (size, inodes) = (crate::tmpfs::default_size(), crate::tmpfs::default_inodes());
        crate::filestore::fs::make_as(id, 0o1777, 0, 0, size, inodes)?;
        Ok(id)
    }
}

/// `readlinkat`, returning the target or a Linux errno (`EINVAL` if `name`
/// is not a symlink).
fn readlink_at(dir: i32, name: &CString) -> Result<Vec<u8>, i32> {
    let mut buf = vec![0u8; 4096];
    loop {
        // SAFETY: [ffi] `buf` is a valid buffer of its length; `name` is
        // NUL-terminated.
        let n = unsafe { libc::readlinkat(dir, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            return Err(e());
        }
        let n = n as usize;
        if n < buf.len() {
            buf.truncate(n);
            return Ok(buf);
        }
        buf.resize(buf.len() * 2, 0);
    }
}

/// Whether two descriptors name the same file (same device and inode).
#[cfg(test)]
fn same_file(a: i32, b: i32) -> bool {
    let stat = |fd: i32| {
        let mut st: libc::stat = crate::host::sys::zeroed();
        (crate::host::sys::fstat(fd, &mut st) == 0).then_some((st.st_dev, st.st_ino))
    };
    match (stat(a), stat(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// `dir`, a directory a path was resolved to, moved into fwe's reserved
/// range: held while the call that resolved it runs, it MUST NOT take a
/// number the guest's next descriptor would (a file that call opens, or
/// creates, gets the lowest free one, as on Linux). Left where it is if
/// the range is full.
fn out_of_reach(dir: Arc<OwnedFd>) -> Arc<OwnedFd> {
    let fd = dir.as_raw_fd();
    if !crate::fdtable::guest_visible(fd) {
        return dir;
    }
    match crate::fdtable::dup_transient(fd) {
        // SAFETY: [ffi] a fresh descriptor this takes ownership of; `dir`
        // closes the old one once no one else holds it.
        Ok(high) => Arc::new(unsafe { OwnedFd::from_raw_fd(high) }),
        Err(_) => dir,
    }
}

/// How fwe opens the directories it looks names up in: to search them,
/// which is cheaper than to read them (a listing opens `.` in one).
#[cfg(target_os = "macos")]
const DIR_OPEN: i32 = libc::O_SEARCH;
#[cfg(not(target_os = "macos"))]
const DIR_OPEN: i32 = libc::O_RDONLY | libc::O_DIRECTORY;

/// Open `name` in `dir` as a directory, not following a final symlink.
fn open_dir(dir: i32, name: &std::ffi::CStr) -> Result<OwnedFd, i32> {
    // SAFETY: [ffi] opening a directory relative to `dir`.
    let fd =
        unsafe { libc::openat(dir, name.as_ptr(), DIR_OPEN | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(e());
    }
    // SAFETY: [ffi] `fd` is a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The host path a descriptor refers to (for a stand-in `O_PATH`
/// descriptor, the file it names).
pub(crate) fn fd_path(fd: i32) -> Option<Vec<u8>> {
    if let Some(p) = crate::fdmarks::stand_in(fd) {
        return Some(p);
    }
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0u8; 1024]; // PATH_MAX on macOS.
        // SAFETY: [ffi] F_GETPATH fills `buf` with a NUL-terminated path.
        let r = unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) };
        if r != 0 {
            return None;
        }
        let end = buf.iter().position(|&b| b == 0)?;
        Some(buf[..end].to_vec())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let link = format!("/proc/self/fd/{fd}");
        std::fs::read_link(link).ok().map(|p| {
            use std::os::unix::ffi::OsStringExt;
            p.into_os_string().into_vec()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_entries_have_inodes_of_their_own() {
        // A filesystem's root is 1, as Linux numbers `/proc`'s.
        assert_eq!(synthetic_ino(b"/proc"), 1);
        assert_eq!(synthetic_ino(b"/sys"), 1);
        assert_eq!(synthetic_ino(b"Devpts:/"), 1);
        // The reader's own directory by its pid; its link apart.
        let tgid = crate::thread::tgid();
        let own = format!("/proc/{tgid}/fd");
        assert_eq!(synthetic_ino(b"/proc/self/fd"), synthetic_ino(own.as_bytes()));
        assert_ne!(synthetic_ino(b"/proc/self"), synthetic_ino(format!("/proc/{tgid}").as_bytes()));
        // Distinct entries, distinct numbers, past the small ones.
        let names: [&[u8]; 5] =
            [b"/proc/1", b"/proc/1/fd", b"/proc/1/fdinfo", b"/sys/kernel", b"/proc/cpuinfo"];
        let inos: std::collections::HashSet<u64> = names.iter().map(|n| synthetic_ino(n)).collect();
        assert_eq!(inos.len(), names.len());
        assert!(inos.iter().all(|&i| i >= 0x1000 && i <= u64::from(u32::MAX)));
    }

    /// `fs.protected_symlinks` judges a link by its own owner, found in the
    /// directory that holds it (an overlay's layer), against the directory
    /// the guest sees it in (the topmost layer).
    #[cfg(target_os = "macos")]
    #[test]
    fn a_link_is_followed_by_its_owner_in_a_sticky_directory() {
        let base = std::env::temp_dir().join(format!("fwe-follow-{}", std::process::id()));
        let (lower, top) = (base.join("lower"), base.join("top"));
        std::fs::create_dir_all(&lower).unwrap();
        std::fs::create_dir_all(&top).unwrap();
        std::os::unix::fs::symlink("/x", lower.join("l")).unwrap();
        let lower_fd = std::fs::File::open(&lower).unwrap();
        let top_fd = std::fs::File::open(&top).unwrap();
        let (l, t) = (lower_fd.as_raw_fd(), top_fd.as_raw_fd());
        crate::owners::keep_at(l, c"l", (1000, 1000)).unwrap();
        // The lower layer's directory is not sticky; the one seen is.
        assert_eq!(may_follow(l, c"l", t, 2000), Ok(()));
        crate::modes::keep_fd(t, 0o1777).unwrap();
        assert_eq!(may_follow(l, c"l", t, 2000), Err(errno::EACCES));
        assert_eq!(may_follow(l, c"l", t, 1000), Ok(()));
        assert_eq!(may_follow(l, c"l", l, 2000), Ok(()));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Checking a path against a joined one, unjoined, as joining does.
    #[test]
    fn at_or_under_joined_is_under_the_join() {
        let paths: [&[u8]; 9] = [
            b"/",
            b"/tmp",
            b"/tmp/x",
            b"/tmpx",
            b"/r",
            b"/r/tmp",
            b"/r/tmp/a",
            b"/r/tmpx",
            b"/rr/tmp",
        ];
        for dir in [&b"/"[..], b"/r", b"/r/"] {
            for name in [&b"tmp"[..], b"/tmp", b"private"] {
                for path in paths {
                    assert_eq!(
                        at_or_under_joined(path, dir, name),
                        mounts::under(path, &mounts::join(dir, name)).is_some(),
                        "{:?} under {:?} + {:?}",
                        String::from_utf8_lossy(path),
                        String::from_utf8_lossy(dir),
                        String::from_utf8_lossy(name)
                    );
                }
            }
        }
    }

    /// A host directory bound read-only into a process's view is there
    /// for it, read-only, at a path the root has no directory for, which a
    /// walk finds name by name; a view of the same root made afresh does
    /// not have it. A point below a directory that is not there is
    /// refused, as Linux's `mount` refuses it.
    #[test]
    fn a_host_directory_bound_read_only_is_only_this_views() {
        let base = std::env::temp_dir().join(format!("fwe-fs-hostbind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (root, host) = (base.join("root"), base.join("host"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(host.join("bin")).unwrap();
        std::fs::write(host.join("bin/tool"), b"x").unwrap();
        let root_bytes = root.to_str().unwrap().as_bytes();
        let mut fs = Fs::new(Some(root_bytes)).unwrap();
        let host = host.to_str().unwrap().as_bytes();
        assert_eq!(fs.bind_host_read_only(host, b"/.fwe/bound"), Err(errno::ENOENT));
        fs.bind_host_read_only(host, b"/.fwe-bound").unwrap();
        for path in [&b"/.fwe-bound"[..], b"/.fwe-bound/bin"] {
            let r = fs.resolve(fcntl::AT_FDCWD as i32, path, false).unwrap();
            let st = r.lstat().expect("each name on the way is there");
            assert_eq!(st.st_mode & libc::S_IFMT, libc::S_IFDIR);
        }
        let r = fs.resolve(fcntl::AT_FDCWD as i32, b"/.fwe-bound/bin/tool", true).unwrap();
        assert!(r.lstat().is_some(), "the file is there");
        assert_eq!(r.writable(), Err(errno::EROFS));
        let other = Fs::new(Some(root_bytes)).unwrap();
        let r = other.resolve(fcntl::AT_FDCWD as i32, b"/.fwe-bound/bin/tool", true);
        assert!(r.map_or(true, |r| r.lstat().is_none()), "not in a fresh view");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A link on the way of a one-call lookup is learnt once the host has
    /// refused it, and the next lookup through it is one call again, to
    /// the file the walk finds; a link replaced (another target) is not
    /// gone through, and is learnt anew.
    #[cfg(target_os = "macos")]
    #[test]
    fn lookups_go_through_links_learnt() {
        let root = std::env::temp_dir().join(format!("fwe-fs-links-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("d")).unwrap();
        std::fs::create_dir_all(root.join("tmp/w")).unwrap();
        std::fs::create_dir_all(root.join("other/w")).unwrap();
        std::fs::write(root.join("tmp/w/f"), b"tmp").unwrap();
        std::fs::write(root.join("other/w/f"), b"other").unwrap();
        std::os::unix::fs::symlink("/", root.join("d/z:")).unwrap();
        let fs = Fs::new(Some(root.to_str().unwrap().as_bytes())).unwrap();
        let path = b"/d/z:/tmp/w/f";
        let d = fs.direct(fcntl::AT_FDCWD as i32, path).unwrap();
        assert_eq!(d.name.to_bytes(), b"d/z:/tmp/w/f", "nothing learnt yet");
        fs.learn_link(fcntl::AT_FDCWD as i32, path);
        let d = fs.direct(fcntl::AT_FDCWD as i32, path).unwrap();
        assert_eq!(d.name.to_bytes(), b"tmp/w/f", "through the link learnt");
        // Replaced by a link to elsewhere (a new file): from before it again,
        // then learnt anew.
        std::fs::remove_file(root.join("d/z:")).unwrap();
        std::os::unix::fs::symlink("../other", root.join("d/z:")).unwrap();
        let d = fs.direct(fcntl::AT_FDCWD as i32, path).unwrap();
        assert_eq!(d.name.to_bytes(), b"d/z:/tmp/w/f");
        fs.learn_link(fcntl::AT_FDCWD as i32, b"/d/z:/w/f");
        let d = fs.direct(fcntl::AT_FDCWD as i32, b"/d/z:/w/f").unwrap();
        assert_eq!(d.name.to_bytes(), b"other/w/f");
        assert_eq!(links::normalized(b"a/b", b"../../../c"), b"c");
        assert_eq!(links::normalized(b"a", b"/"), b"");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn normalize_clamps_dotdot_at_root() {
        assert_eq!(normalize(b"/", b"a/b"), b"/a/b");
        assert_eq!(normalize(b"/x", b"../../a"), b"/a");
        assert_eq!(normalize(b"/x/y", b"./z/../w"), b"/x/y/w");
        assert_eq!(normalize(b"/x", b"/abs/p"), b"/abs/p");
        assert_eq!(normalize(b"/", b".."), b"/");
    }

    /// `..` relative to a directory fd ascends to the parent on the host
    /// (gnulib's fts walks trees this way), but never past the root.
    #[test]
    fn dotdot_relative_to_dirfd_ascends_but_stays_in_root() {
        let root = std::env::temp_dir().join(format!("fwe-fs-dotdot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::write(root.join("a/marker"), b"x").unwrap();
        let fs = Fs::new(Some(root.to_str().unwrap().as_bytes())).unwrap();

        let b = fs.resolve(fcntl::AT_FDCWD as i32, b"/a/b", true).unwrap();
        let b_fd = open_dir(b.dir.as_raw_fd(), &b.name_c().unwrap()).unwrap();
        // "../marker" from /a/b names /a/marker.
        let r = fs.resolve(b_fd.as_raw_fd(), b"../marker", true).unwrap();
        assert_eq!(r.name, b"marker");
        assert!(same_file(
            r.dir.as_raw_fd(),
            open_dir(fs.root.as_raw_fd(), c"a").unwrap().as_raw_fd()
        ));
        // "../../../marker" is clamped at the root: /marker, which does not exist.
        let r = fs.resolve(b_fd.as_raw_fd(), b"../../../../marker", true).unwrap();
        assert!(same_file(r.dir.as_raw_fd(), fs.root.as_raw_fd()));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A rootfs with no `/dev` still has the standard device nodes (the
    /// host's) and the links into `/proc/self/fd`; other `/dev` names are
    /// looked up in the rootfs.
    #[test]
    fn dev_has_the_standard_nodes() {
        let root = std::env::temp_dir().join(format!("fwe-fs-dev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let fs = Fs::new(Some(root.to_str().unwrap().as_bytes())).unwrap();
        // SAFETY: [ffi] opening a host directory for comparison.
        let dev = unsafe { libc::open(c"/dev".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        // SAFETY: [ffi] `dev` is a fresh descriptor.
        let dev = unsafe { OwnedFd::from_raw_fd(dev) };
        for path in [&b"/dev/null"[..], b"/dev/./zero", b"/tmp/../dev/urandom"] {
            let r = fs.resolve(fcntl::AT_FDCWD as i32, path, true).unwrap();
            assert!(same_file(r.dir.as_raw_fd(), dev.as_raw_fd()));
        }
        assert!(fs.resolve(fcntl::AT_FDCWD as i32, b"/dev/disk0", true).is_err());
        let link = |p: &[u8]| match fs.synthetic(fcntl::AT_FDCWD as i32, p) {
            Some(crate::procfs::Entry::Symlink(t)) => Some(t),
            _ => None,
        };
        assert_eq!(link(b"/dev/stdout").unwrap(), b"/proc/self/fd/1");
        assert_eq!(link(b"/dev/fd").unwrap(), b"/proc/self/fd");
        assert!(matches!(
            fs.synthetic(fcntl::AT_FDCWD as i32, b"/dev/fd/1"),
            Some(crate::procfs::Entry::Fd { fd: 1, .. })
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A program's first bytes are read as far as the checks of its
    /// `execve` read, from a host file and through a descriptor; a read of
    /// the whole file gives all of it.
    #[test]
    fn a_program_is_read_as_far_as_its_checks_need() {
        let root = std::env::temp_dir().join(format!("fwe-fs-head-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bin")).unwrap();
        // An ELF image whose dynamic linker's path lies past the 4 KiB read
        // first: a loadable segment of the whole file, then `PT_INTERP`.
        let interp = b"/lib/ld-musl-aarch64.so.1\0";
        let mut file = vec![0u8; 0x6000];
        file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        file[16..18].copy_from_slice(&fwe_elf::ET_DYN.to_le_bytes());
        file[18..20].copy_from_slice(&fwe_elf::EM_AARCH64.to_le_bytes());
        file[32..40].copy_from_slice(&64u64.to_le_bytes());
        file[54..56].copy_from_slice(&56u16.to_le_bytes());
        file[56..58].copy_from_slice(&2u16.to_le_bytes());
        let phdr = |at: usize, kind: u32, offset: u64, size: u64, file: &mut Vec<u8>| {
            file[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            file[at + 8..at + 16].copy_from_slice(&offset.to_le_bytes());
            file[at + 16..at + 24].copy_from_slice(&offset.to_le_bytes());
            file[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
            file[at + 40..at + 48].copy_from_slice(&size.to_le_bytes());
        };
        phdr(64, fwe_elf::PT_LOAD, 0, 0x6000, &mut file);
        phdr(120, fwe_elf::PT_INTERP, 0x5000, interp.len() as u64, &mut file);
        file[0x5000..0x5000 + interp.len()].copy_from_slice(interp);
        std::fs::write(root.join("bin/prog"), &file).unwrap();
        let fs = Fs::new(Some(root.to_str().unwrap().as_bytes())).unwrap();
        let want = (file[..0x5000 + interp.len()].to_vec(), file.len() as u64);
        let read = fs.read_program_head(b"/bin/prog").unwrap();
        assert_eq!(read, want);
        let head = fwe_elf::Head::parse(&read.0, read.1).unwrap();
        assert_eq!(head.interpreter(), Some(&interp[..interp.len() - 1]));
        assert_eq!(*fs.read(b"/bin/prog").unwrap(), file[..]);
        assert_eq!(fs.read_head(b"/bin/prog", 16).unwrap(), &file[..16]);
        // Through a descriptor of the test's own.
        let prog = std::fs::File::open(root.join("bin/prog")).unwrap();
        let by_fd = format!("/dev/fd/{}", prog.as_raw_fd());
        assert_eq!(fs.read_program_head(by_fd.as_bytes()).unwrap(), want);
        assert_eq!(*fs.read(by_fd.as_bytes()).unwrap(), file[..]);
        drop(prog);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `/dev/shm` is a filesystem of fwe's store, the root's own, whether
    /// or not the rootfs has a `/dev`: reached directly, through a symlink
    /// and from the working directory; its `..` is the root's `/dev`.
    #[test]
    fn dev_shm_is_a_filesystem_of_the_store() {
        let root = std::env::temp_dir().join(format!("fwe-fs-shm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        std::os::unix::fs::symlink("/dev/shm/f", root.join("tmp/link")).unwrap();
        let mut fs = Fs::new(Some(root.to_str().unwrap().as_bytes())).unwrap();
        let id = shm::store(&fs.root_host).unwrap();
        let at = fcntl::AT_FDCWD as i32;
        let top = fs.resolve(at, b"/dev/shm", true).unwrap();
        assert_eq!(top.name, b".");
        let d = top.store.clone().expect("in the store");
        assert_eq!(d.fs.id, id);
        assert!(!root.join("dev").exists());
        // A file made there is found by each way in, and not in the rootfs.
        let new = crate::filestore::tree::New {
            mode: crate::filestore::tree::S_IFREG | 0o600,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        let _ = d.fs.lock().unwrap().unlink(d.ino, b"f", false);
        let f = d.fs.lock().unwrap().create(d.ino, b"f", &new).unwrap();
        for path in [&b"/dev/shm/f"[..], b"/tmp/link", b"/dev/./shm/../shm/f", b"/../dev/shm/f"] {
            let r = fs.resolve(at, path, true).unwrap();
            let s = r.store.as_ref().expect("in the store");
            assert_eq!(
                (s.ino, &r.name[..]),
                (d.ino, &b"f"[..]),
                "{}",
                String::from_utf8_lossy(path)
            );
            assert_eq!(s.find(&r.name).unwrap().0, f);
        }
        fs.chdir(at, b"/dev/shm").unwrap();
        assert_eq!(fs.resolve(at, b"f", true).unwrap().store.unwrap().ino, d.ino);
        // `..` from it is the root's /dev, which holds nothing else while
        // the rootfs has none.
        assert_eq!(fs.resolve(at, b"../tmp", true).err(), Some(errno::ENOENT));
        assert_eq!(fs.resolve(at, b"/dev/tmp", true).err(), Some(errno::ENOENT));
        std::fs::create_dir_all(root.join("dev/marker")).unwrap();
        let dev = open_dir(fs.root.as_raw_fd(), c"dev").unwrap();
        let up = fs.resolve(at, b"../marker", true).unwrap();
        assert!(same_file(up.dir.as_raw_fd(), dev.as_raw_fd()));
        d.fs.lock().unwrap().unlink(d.ino, b"f", false).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sealed_links_are_followed_where_a_name_follows() {
        assert_eq!(through_sealed_link(b"/tmp/x").as_deref(), Some(&b"/private/tmp/x"[..]));
        assert_eq!(through_sealed_link(b"//etc/").as_deref(), Some(&b"/private/etc/"[..]));
        assert_eq!(through_sealed_link(b"/var/a/b").as_deref(), Some(&b"/private/var/a/b"[..]));
        assert_eq!(through_sealed_link(b"/tmp"), None);
        assert_eq!(through_sealed_link(b"/tmpx/y"), None);
        assert_eq!(through_sealed_link(b"tmp/x"), None);
    }

    #[test]
    fn components_drop_empties_and_dot() {
        assert_eq!(components(b"//a/./b//c"), vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);
        assert!(components(b"///").is_empty());
    }
}
