//! The GPU's DRM device: its primary node `/dev/dri/card0` and its render
//! node `/dev/dri/renderD128`, what Linux programs find a GPU by before
//! they reach it through Vulkan.
//!
//! Mesa's EGL on Wayland takes a GPU driver (Zink, over fwe's Vulkan
//! driver) only for the render node the compositor names; libdrm finds a
//! node's device through `/sys`, and groups the nodes of one device;
//! Zink matches the render node to a Vulkan device by the numbers
//! `VK_EXT_physical_device_drm` reports. The nodes are that identity and
//! the handles of the buffers the device shares: the GPU's work goes
//! through fwe's Vulkan driver ([`super::device`]), whose shared buffers
//! are dma-bufs ([`super::dmabuf`]).
//!
//! - **The nodes** are fwe's (node files in its own directory of them,
//!   [`crate::fs`]), 226:0 and 226:128, in `/dev/dri`, where the GPU is
//!   ([`present`]); anyone can open them, as the seat's user can on a Linux
//!   desktop. Linux makes every DRM device a primary node, and a render
//!   node besides for one that renders (programs, WebKit's among them, take
//!   a device without one for no device of Linux's).
//! - **Their ioctls** are those of Linux's DRM core for a driver of
//!   PRIME buffers alone, without sync objects or modesetting ([`ioctl`]),
//!   taken by the rules of its table of calls: a render node takes only
//!   the calls allowed it; the device's master is the display, the Mac's
//!   (the screen is its), so no open of the primary node is the master or
//!   becomes it, and one is authenticated only if its opener had
//!   `CAP_SYS_ADMIN`. `DRM_IOCTL_VERSION` names the driver `fwe` (which
//!   Mesa has no driver of: it takes Zink), `DRM_IOCTL_GET_CAP` gives the
//!   capabilities of a driver without modesetting, PRIME's import and
//!   export among them. An open's buffer handles are dma-bufs': a
//!   dma-buf's import (`PRIME_FD_TO_HANDLE`) gives the open's handle of it,
//!   the same each time, as Mesa's Zink and GBM take it to; the export of a
//!   handle (`PRIME_HANDLE_TO_FD`) gives a descriptor of its dma-buf;
//!   `GEM_CLOSE` and `GEM_CHANGE_HANDLE` close and renumber one, and the
//!   open's last descriptor closes them all ([`fd_closed`]). Global names
//!   (`GEM_FLINK`, `GEM_OPEN`) and sync objects fail with `EOPNOTSUPP` (a
//!   driver without them), the modesetting calls with `EOPNOTSUPP` (or
//!   `ENOSYS` for dumb buffers, `EACCES` for the master's), and the
//!   drivers' own with `EINVAL` (it has none). An open's handles are its
//!   process's: a fork child, a new program (`execve`) or a process the
//!   open is sent to (`SCM_RIGHTS`, which carries what it is,
//!   [`crate::fdmarks`]) has the open but none of them, as each process's
//!   Vulkan objects are its own.
//! - **Its device** is a platform device, as the Mac's GPU is to Linux
//!   (a device of the machine's own, on no bus that is probed):
//!   `/sys/devices/platform/fwe-gpu`, of the driver `fwe`, its uevent
//!   naming the driver and the device's modalias (as a platform device
//!   without device-tree data has), with the nodes' directories in its
//!   `drm`, linked from `/sys/dev/char/226:0` and `/sys/dev/char/226:128`,
//!   and from `/sys/class/drm` ([`sys_lookup`], [`sys_children`]). libdrm
//!   gives a platform device its information (its compatible names, here
//!   the modalias's name); a program can take a device to have some
//!   (Firefox's `gfxtest` reads it unchecked).

use crate::procfs::{DT_DIR, DT_LNK, DT_REG, Entry};
use fwe_abi::drm as abi;
use fwe_abi::errno;

/// DRM's major number.
pub const MAJOR: u32 = abi::MAJOR;

/// One of the device's nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `card0`: the primary node.
    Primary,
    /// `renderD128`: the render node.
    Render,
}

impl Kind {
    pub const ALL: [Kind; 2] = [Kind::Primary, Kind::Render];

    /// The node's minor number: the device is DRM's first.
    pub fn minor(self) -> u32 {
        match self {
            Kind::Primary => 0,
            Kind::Render => abi::RENDER_MINOR_BASE,
        }
    }

    /// The node's name in `/dev/dri` and `/sys/class/drm`.
    pub fn name(self) -> &'static [u8] {
        match self {
            Kind::Primary => b"card0",
            Kind::Render => b"renderD128",
        }
    }

    /// The node's numbers.
    pub fn node(self) -> crate::devnodes::Node {
        crate::devnodes::Node { kind: crate::devnodes::S_IFCHR, major: MAJOR, minor: self.minor() }
    }
}

/// The device's name on the platform bus, which is its unique name too.
const DEVICE: &str = "fwe-gpu";

/// The driver's name (`DRM_IOCTL_VERSION`), its version and description.
pub(crate) const DRIVER: &[u8] = b"fwe";
const DRIVER_VERSION: (i32, i32, i32) = (1, 0, 0);
const DRIVER_DATE: &[u8] = b"0";
const DRIVER_DESC: &[u8] = b"fwe's GPU: the Mac's, through its Vulkan driver";

/// Which of the device's nodes `n` is, if it is one.
pub fn kind_of(n: crate::devnodes::Node) -> Option<Kind> {
    Kind::ALL.into_iter().find(|k| k.node() == n)
}

/// Whether the nodes are there: where the GPU is.
pub fn present() -> bool {
    super::device::present()
}

/// The path under `/dev` (`dri`, `dri/card0` or `dri/renderD128`) of the
/// node or the directory that `absolute` names (a path in the view,
/// `…/dev/…`), where the nodes are.
pub fn dev_path(absolute: &[u8]) -> Option<&[u8]> {
    dev_rel(absolute).filter(|_| present())
}

/// The path under `/dev` of the node or the directory that `absolute`
/// names, wherever they are.
fn dev_rel(absolute: &[u8]) -> Option<&[u8]> {
    let at = absolute.windows(8).rposition(|w| w == b"/dev/dri")?;
    let rel = &absolute[at + b"/dev/".len()..];
    let node = rel.strip_prefix(b"dri/");
    (rel == b"dri" || Kind::ALL.iter().any(|k| node == Some(k.name()))).then_some(rel)
}

/// An open of one of the nodes, as its descriptor keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Open {
    pub kind: Kind,
    /// Whether its opener had `CAP_SYS_ADMIN` (Linux authenticates such an
    /// open at once).
    pub authenticated: bool,
    /// Its magic number (`DRM_IOCTL_GET_MAGIC`), which only the master
    /// could authenticate.
    pub magic: u32,
}

/// An open of a node: marked, so its ioctls are the node's.
pub fn opened(fd: i32, kind: Kind, creds: &crate::creds::Creds) {
    let open =
        Open { kind, authenticated: creds.has(crate::caps::CAP_SYS_ADMIN), magic: next_magic() };
    crate::fdmarks::mark(fd, crate::fdmarks::Mark::Drm(open));
}

/// A magic number for an open: Linux's are the device's, unique among its
/// opens; these are the process's (its pid above twelve bits of count), so
/// no two processes give the same one.
fn next_magic() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let n = COUNT.fetch_add(1, Ordering::Relaxed) % 0xfff + 1;
    ((crate::thread::tgid() as u32 & 0xf_ffff) << 12) | n
}

/// An ioctl on descriptor `fd`, if it is an open of a node, by a process
/// whose credentials are `creds`.
pub fn ioctl(fd: i32, req: u64, arg: u64, creds: &crate::creds::Creds) -> Option<i64> {
    let Some(crate::fdmarks::Mark::Drm(open)) =
        crate::fdmarks::marked_if(fd, |m| matches!(m, crate::fdmarks::Mark::Drm(_)))
    else {
        return None;
    };
    Some(match answer(open, req, arg, creds.has(crate::caps::CAP_SYS_ADMIN)) {
        Ok(()) => 0,
        Err(e) => -(e as i64),
    })
}

/// Descriptor `fd` is being closed: an open of a node goes with its last
/// descriptor, and its handles with it.
pub fn fd_closed(fd: i32) {
    if let Some(crate::fdmarks::Mark::Drm(open)) =
        crate::fdmarks::marked_if(fd, |m| matches!(m, crate::fdmarks::Mark::Drm(_)))
        && !crate::fdmarks::shared_elsewhere(fd)
    {
        handles::forget(open.magic);
    }
}

/// The buffer handles of each open (by its magic number, unique to it):
/// dma-bufs, each held by a descriptor of fwe's.
mod handles {
    use fwe_abi::errno;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// A handle's buffer: its dma-buf's identity and fwe's descriptor of it.
    pub(super) struct Buffer {
        id: u64,
        held: i32,
    }

    // fork: taken only under the kernel lock.
    static OPENS: Mutex<BTreeMap<u32, BTreeMap<u32, Buffer>>> = Mutex::new(BTreeMap::new());

    pub(super) fn opens() -> std::sync::MutexGuard<'static, BTreeMap<u32, BTreeMap<u32, Buffer>>> {
        OPENS.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Open `open`'s handle of dma-buf `fd`: the one it has, or a new
    /// one, the lowest free from 1, as Linux numbers them. `EBADF` for a
    /// descriptor not open, `EINVAL` for one not a dma-buf.
    pub(super) fn import(open: u32, fd: i32) -> Result<u32, i32> {
        // SAFETY: plain host call.
        if !crate::fdtable::guest_visible(fd) || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err(errno::EBADF);
        }
        let id = crate::dmabuf::identity(fd).map_err(|_| errno::EINVAL)?;
        let mut all = opens();
        let table = all.entry(open).or_default();
        if let Some((&h, _)) = table.iter().find(|(_, b)| b.id == id) {
            return Ok(h);
        }
        let handle = (1..).find(|h| !table.contains_key(h)).ok_or(errno::ENOSPC)?;
        let held = crate::fdtable::dup_reserved(fd)?;
        crate::fdmarks::duplicated(fd, held);
        table.insert(handle, Buffer { id, held });
        Ok(handle)
    }

    /// A descriptor of handle `handle`'s dma-buf (`ENOENT` for no such
    /// handle), closed on exec if `cloexec`.
    pub(super) fn export(open: u32, handle: u32, cloexec: bool) -> Result<i32, i32> {
        let held = opens().get(&open).and_then(|t| t.get(&handle)).map(|b| b.held);
        let fd = crate::dmabuf::export(held.ok_or(errno::ENOENT)?)?;
        if !cloexec {
            // SAFETY: plain host call on the descriptor just made.
            unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
        }
        Ok(fd)
    }

    /// Handle `handle` closed (`EINVAL` for no such handle).
    pub(super) fn close(open: u32, handle: u32) -> Result<(), i32> {
        let gone = opens().get_mut(&open).and_then(|t| t.remove(&handle));
        crate::dmabuf::release(gone.ok_or(errno::EINVAL)?.held);
        Ok(())
    }

    /// Handle `handle` renumbered `new` (`ENOENT` for no such handle,
    /// `EBUSY` for a number taken).
    pub(super) fn change(open: u32, handle: u32, new: u32) -> Result<(), i32> {
        let mut all = opens();
        let table = all.get_mut(&open).ok_or(errno::ENOENT)?;
        if !table.contains_key(&handle) {
            return Err(errno::ENOENT);
        }
        if handle == new {
            return Ok(());
        }
        if new == 0 || table.contains_key(&new) {
            return Err(errno::EBUSY);
        }
        let b = table.remove(&handle).ok_or(errno::ENOENT)?;
        table.insert(new, b);
        Ok(())
    }

    /// Open `open` is gone: its handles with it.
    pub(super) fn forget(open: u32) {
        let gone = opens().remove(&open);
        for b in gone.into_iter().flat_map(|t| t.into_values()) {
            crate::dmabuf::release(b.held);
        }
    }
}

/// What a core call does for this driver, once it is let through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Version,
    Unique,
    Magic,
    Client,
    Stats,
    Cap,
    SetMaster,
    DropMaster,
    ClientName,
    /// Nothing (Linux's `drm_noop`).
    Noop,
    /// Linux's `drm_invalid_op`: `EINVAL`.
    Invalid,
    /// A buffer's handle given for a dma-buf (`PRIME_FD_TO_HANDLE`).
    FdToHandle,
    /// A descriptor of a handle's dma-buf (`PRIME_HANDLE_TO_FD`).
    HandleToFd,
    /// A handle closed (`GEM_CLOSE`).
    Close,
    /// A handle renumbered (`GEM_CHANGE_HANDLE`).
    ChangeHandle,
    /// A global name's call (`GEM_FLINK`, `GEM_OPEN`): the driver has none.
    NoNames,
    /// A sync object call: the driver has none.
    NoSyncobj,
    /// A modesetting call (or a vertical blank's): the driver does none.
    NoModeset,
    /// A dumb buffer call: the driver makes none (`ENOSYS`).
    NoDumb,
}

/// A core call's flags and what it does: Linux's table (`drm_ioctl.c`), or
/// none for a number it has no call at.
fn core(nr: u64) -> Option<(u8, Call)> {
    use abi::*;
    let master = MASTER;
    Some(match nr {
        VERSION => (RENDER_ALLOW, Call::Version),
        GET_UNIQUE => (0, Call::Unique),
        GET_MAGIC => (0, Call::Magic),
        GET_CLIENT => (0, Call::Client),
        GET_STATS => (0, Call::Stats),
        GET_CAP => (RENDER_ALLOW, Call::Cap),
        // Its capabilities are all modesetting's.
        SET_CLIENT_CAP => (0, Call::NoModeset),
        SET_VERSION => (master, Call::Noop),
        SET_UNIQUE => (AUTH | master | ROOT_ONLY, Call::Invalid),
        BLOCK | UNBLOCK | ADD_DRAW | RM_DRAW | UPDATE_DRAW => {
            (AUTH | master | ROOT_ONLY, Call::Noop)
        }
        AUTH_MAGIC => (master, Call::Noop),
        SET_MASTER => (0, Call::SetMaster),
        DROP_MASTER => (0, Call::DropMaster),
        FINISH => (AUTH, Call::Noop),
        WAIT_VBLANK | CRTC_GET_SEQUENCE | CRTC_QUEUE_SEQUENCE => (0, Call::NoModeset),
        GEM_CLOSE => (RENDER_ALLOW, Call::Close),
        GEM_CHANGE_HANDLE => (RENDER_ALLOW, Call::ChangeHandle),
        PRIME_HANDLE_TO_FD => (RENDER_ALLOW, Call::HandleToFd),
        PRIME_FD_TO_HANDLE => (RENDER_ALLOW, Call::FdToHandle),
        GEM_FLINK | GEM_OPEN => (AUTH, Call::NoNames),
        SET_CLIENT_NAME => (RENDER_ALLOW, Call::ClientName),
        MODE_CREATE_DUMB | MODE_MAP_DUMB | MODE_DESTROY_DUMB => (0, Call::NoDumb),
        MODE_SETCRTC | MODE_CURSOR | MODE_SETGAMMA | MODE_ATTACHMODE | MODE_DETACHMODE
        | MODE_SETPROPERTY | MODE_PAGE_FLIP | MODE_DIRTYFB | MODE_SETPLANE
        | MODE_OBJ_SETPROPERTY | MODE_CURSOR2 | MODE_ATOMIC => (master, Call::NoModeset),
        n if (MODE_CREATE_LEASE..=MODE_REVOKE_LEASE).contains(&n) => (master, Call::NoModeset),
        n if (MODE_GETRESOURCES..=MODE_DESTROYPROPBLOB).contains(&n) => (0, Call::NoModeset),
        MODE_GETFB2 | MODE_CLOSEFB => (0, Call::NoModeset),
        n if (SYNCOBJ_CREATE..=SYNCOBJ_SIGNAL).contains(&n)
            || (SYNCOBJ_TIMELINE_WAIT..=SYNCOBJ_TIMELINE_SIGNAL).contains(&n)
            || n == SYNCOBJ_EVENTFD =>
        {
            (RENDER_ALLOW, Call::NoSyncobj)
        }
        _ => return None,
    })
}

/// Whether `open` can make a call of `flags`, as Linux's
/// `drm_ioctl_permit` decides; `admin` is the caller's `CAP_SYS_ADMIN`.
fn permit(flags: u8, open: Open, admin: bool) -> Result<(), i32> {
    let render = open.kind == Kind::Render;
    if flags & abi::ROOT_ONLY != 0 && !admin {
        return Err(errno::EACCES);
    }
    if flags & abi::AUTH != 0 && !render && !open.authenticated {
        return Err(errno::EACCES);
    }
    // The master is the display's.
    if flags & abi::MASTER != 0 {
        return Err(errno::EACCES);
    }
    if flags & abi::RENDER_ALLOW == 0 && render {
        return Err(errno::EACCES);
    }
    Ok(())
}

/// What open `open` answers to request `req` with argument `arg`, from a
/// caller with (`admin`) or without `CAP_SYS_ADMIN`.
fn answer(open: Open, req: u64, arg: u64, admin: bool) -> Result<(), i32> {
    if (req >> 8) & 0xff != abi::IOCTL_TYPE {
        return Err(errno::ENOTTY);
    }
    // The drivers' calls too: it has none.
    let (flags, call) = core(req & 0xff).ok_or(errno::EINVAL)?;
    permit(flags, open, admin)?;
    let fault = |_| errno::EFAULT;
    match call {
        Call::Version => version(arg),
        Call::Unique => copy_field(arg, DEVICE.as_bytes()),
        Call::Magic => crate::uaccess::write(arg, open.magic).map_err(fault),
        Call::Client => {
            // Only the caller's own record, whose index is 0.
            if crate::uaccess::read::<i32>(arg).map_err(fault)? != 0 {
                return Err(errno::EINVAL);
            }
            crate::uaccess::write(arg + 4, open.authenticated as i32).map_err(fault)?;
            crate::uaccess::write(arg + 8, crate::thread::tid() as u64).map_err(fault)?;
            crate::uaccess::write(arg + 16, crate::userns::OVERFLOW as u64).map_err(fault)?;
            crate::uaccess::zero(arg + 24, 16).map_err(fault)
        }
        Call::Stats => crate::uaccess::zero(arg, abi::STATS_SIZE).map_err(fault),
        Call::Cap => {
            let capability = crate::uaccess::read::<u64>(arg).map_err(fault)?;
            let value = match capability {
                abi::CAP_TIMESTAMP_MONOTONIC => 1,
                // As Linux gives every driver.
                abi::CAP_PRIME => abi::PRIME_CAP_IMPORT | abi::PRIME_CAP_EXPORT,
                abi::CAP_SYNCOBJ | abi::CAP_SYNCOBJ_TIMELINE => 0,
                // The other capabilities are modesetting's.
                _ => return Err(errno::EOPNOTSUPP),
            };
            crate::uaccess::write(arg + 8, value).map_err(fault)
        }
        // Never the master, so only one that can be (`CAP_SYS_ADMIN`)
        // learns the display is.
        Call::SetMaster => Err(if admin { errno::EBUSY } else { errno::EACCES }),
        Call::DropMaster => Err(if admin { errno::EINVAL } else { errno::EACCES }),
        Call::ClientName => client_name(arg),
        Call::Noop => Ok(()),
        Call::Invalid => Err(errno::EINVAL),
        Call::FdToHandle => {
            // `struct drm_prime_handle`: handle, flags, fd.
            let fd = crate::uaccess::read::<i32>(arg + 8).map_err(fault)?;
            let handle = handles::import(open.magic, fd)?;
            crate::uaccess::write(arg, handle).map_err(fault)
        }
        Call::HandleToFd => {
            let [handle, flags]: [u32; 2] = crate::uaccess::read(arg).map_err(fault)?;
            if flags & !(abi::CLOEXEC | abi::RDWR) != 0 {
                return Err(errno::EINVAL);
            }
            let fd = handles::export(open.magic, handle, flags & abi::CLOEXEC != 0)?;
            if let Err(e) = crate::uaccess::write(arg + 8, fd) {
                crate::syscalls::close_fd(fd, &crate::creds::Creds::default());
                return Err(fault(e));
            }
            Ok(())
        }
        Call::Close => {
            // `struct drm_gem_close`: handle, pad.
            let [handle, pad]: [u32; 2] = crate::uaccess::read(arg).map_err(fault)?;
            if pad != 0 {
                return Err(errno::EINVAL);
            }
            handles::close(open.magic, handle)
        }
        Call::ChangeHandle => {
            let [handle, new]: [u32; 2] = crate::uaccess::read(arg).map_err(fault)?;
            handles::change(open.magic, handle, new)
        }
        Call::NoNames | Call::NoSyncobj | Call::NoModeset => Err(errno::EOPNOTSUPP),
        Call::NoDumb => Err(errno::ENOSYS),
    }
}

/// `DRM_IOCTL_VERSION`: the driver's version, and its name, date and
/// description each copied into the caller's buffer as far as it holds,
/// its length set to the whole's (as Linux's `drm_copy_field`).
fn version(arg: u64) -> Result<(), i32> {
    let (major, minor, patch) = DRIVER_VERSION;
    for (at, v) in [(0, major), (4, minor), (8, patch)] {
        crate::uaccess::write(arg + at, v).map_err(|_| errno::EFAULT)?;
    }
    // `struct drm_version`: three ints, then (length, pointer) pairs of
    // the name, the date and the description.
    for (at, field) in [(16, DRIVER), (32, DRIVER_DATE), (48, DRIVER_DESC)] {
        let room = crate::uaccess::read::<u64>(arg + at).map_err(|_| errno::EFAULT)?;
        let buf = crate::uaccess::read::<u64>(arg + at + 8).map_err(|_| errno::EFAULT)?;
        let n = (room as usize).min(field.len());
        if n > 0 && buf != 0 {
            crate::uaccess::write_from(buf, &field[..n]).map_err(|_| errno::EFAULT)?;
        }
        crate::uaccess::write(arg + at, field.len() as u64).map_err(|_| errno::EFAULT)?;
    }
    Ok(())
}

/// `DRM_IOCTL_GET_UNIQUE`: the device's unique name, copied only if the
/// caller's buffer holds all of it, and its length.
fn copy_field(arg: u64, field: &[u8]) -> Result<(), i32> {
    let room = crate::uaccess::read::<u64>(arg).map_err(|_| errno::EFAULT)?;
    if room >= field.len() as u64 {
        let buf = crate::uaccess::read::<u64>(arg + 8).map_err(|_| errno::EFAULT)?;
        crate::uaccess::write_from(buf, field).map_err(|_| errno::EFAULT)?;
    }
    crate::uaccess::write(arg, field.len() as u64).map_err(|_| errno::EFAULT)
}

/// `DRM_IOCTL_SET_CLIENT_NAME`: a name of at most 64 visible ASCII
/// characters, without spaces or NULs, or none.
fn client_name(arg: u64) -> Result<(), i32> {
    let len = crate::uaccess::read::<u64>(arg).map_err(|_| errno::EFAULT)?;
    if len > abi::CLIENT_NAME_MAX_LEN {
        return Err(errno::EINVAL);
    }
    if len == 0 {
        return Ok(());
    }
    let at = crate::uaccess::read::<u64>(arg + 8).map_err(|_| errno::EFAULT)?;
    let name = crate::uaccess::read_bytes(at, len as usize).map_err(|_| errno::EFAULT)?;
    if name.iter().all(u8::is_ascii_graphic) { Ok(()) } else { Err(errno::EINVAL) }
}

/// The device's directory.
const DEVICE_DIR: &[u8] = b"/sys/devices/platform/fwe-gpu";
/// Its directory of nodes.
const DRM_DIR: &[u8] = b"/sys/devices/platform/fwe-gpu/drm";
/// Its driver's directory.
const DRIVER_DIR: &[u8] = b"/sys/bus/platform/drivers/fwe";

/// The device's modalias, as Linux gives a platform device without
/// device-tree data.
fn modalias() -> String {
    format!("platform:{DEVICE}")
}

/// A node's numbers' name in `/sys/dev/char`.
fn numbers(k: Kind) -> String {
    format!("{MAJOR}:{}", k.minor())
}

/// A node's directory, in the device's `drm`.
fn node_dir(k: Kind) -> Vec<u8> {
    [DRM_DIR, b"/", k.name()].concat()
}

fn line(v: impl std::fmt::Display) -> Entry {
    Entry::File(format!("{v}\n").into_bytes())
}

/// A `/sys` entry of the device, if `path` is one.
pub fn sys_lookup(path: &[u8]) -> Option<Entry> {
    if !path.starts_with(b"/sys/") || !present() {
        return None;
    }
    let link = |to: &[u8]| Some(Entry::Symlink(to.to_vec()));
    match path {
        b"/sys/dev/char" | b"/sys/class/drm" | b"/sys/devices/platform" | b"/sys/bus/platform" => {
            return Some(Entry::Dir);
        }
        b"/sys/bus/platform/devices" | b"/sys/bus/platform/drivers" => return Some(Entry::Dir),
        b"/sys/bus/platform/devices/fwe-gpu" => return link(b"../../../devices/platform/fwe-gpu"),
        p if p == DEVICE_DIR || p == DRM_DIR || p == DRIVER_DIR => return Some(Entry::Dir),
        b"/sys/bus/platform/drivers/fwe/fwe-gpu" => {
            return link(b"../../../../devices/platform/fwe-gpu");
        }
        b"/sys/devices/platform/fwe-gpu/subsystem" => return link(b"../../../bus/platform"),
        b"/sys/devices/platform/fwe-gpu/driver" => {
            return link(b"../../../bus/platform/drivers/fwe");
        }
        b"/sys/devices/platform/fwe-gpu/modalias" => return Some(line(modalias())),
        b"/sys/devices/platform/fwe-gpu/uevent" => {
            let driver = String::from_utf8_lossy(DRIVER);
            return Some(Entry::File(
                format!("DRIVER={driver}\nMODALIAS={}\n", modalias()).into_bytes(),
            ));
        }
        _ => {}
    }
    for k in Kind::ALL {
        // The links to a node's directory (a path through them is the
        // directory's: [`crate::procfs::through_sys_links`]).
        if path == format!("/sys/dev/char/{}", numbers(k)).as_bytes()
            || path == [b"/sys/class/drm/", k.name()].concat()
        {
            return link(&[b"../../devices/platform/fwe-gpu/drm/", k.name()].concat());
        }
        let Some(rest) = path.strip_prefix(&node_dir(k)[..]) else { continue };
        return Some(match rest {
            b"" => Entry::Dir,
            b"/dev" => line(numbers(k)),
            b"/device" => Entry::Symlink(b"../../../fwe-gpu".to_vec()),
            b"/subsystem" => Entry::Symlink(b"../../../../../class/drm".to_vec()),
            b"/uevent" => Entry::File(
                format!(
                    "MAJOR={MAJOR}\nMINOR={}\nDEVNAME=dri/{}\nDEVTYPE=drm_minor\n",
                    k.minor(),
                    String::from_utf8_lossy(k.name())
                )
                .into_bytes(),
            ),
            _ if rest.starts_with(b"/") => Entry::Missing(errno::ENOENT),
            // Another name beginning with the node's.
            _ => continue,
        });
    }
    None
}

/// The entries of a `/sys` directory of the device (without `.` and
/// `..`), if `path` is one; the directories other devices share
/// (`/sys/dev`, `/sys/class`, `/sys/devices`, `/sys/bus`) give the
/// device's entries in them.
pub fn sys_children(path: &[u8]) -> Option<Vec<(Vec<u8>, u8)>> {
    if !path.starts_with(b"/sys") || !present() {
        return None;
    }
    let entries =
        |list: &[(&str, u8)]| Some(list.iter().map(|(n, t)| (n.as_bytes().to_vec(), *t)).collect());
    let nodes = |kind: u8| Some(Kind::ALL.iter().map(|k| (k.name().to_vec(), kind)).collect());
    match path {
        b"/sys/dev" => entries(&[("char", DT_DIR)]),
        b"/sys/dev/char" => {
            Some(Kind::ALL.iter().map(|&k| (numbers(k).into_bytes(), DT_LNK)).collect())
        }
        b"/sys/class" => entries(&[("drm", DT_DIR)]),
        b"/sys/class/drm" => nodes(DT_LNK),
        b"/sys/devices" => entries(&[("platform", DT_DIR)]),
        b"/sys/devices/platform" => entries(&[("fwe-gpu", DT_DIR)]),
        b"/sys/bus" => entries(&[("platform", DT_DIR)]),
        b"/sys/bus/platform" => entries(&[("devices", DT_DIR), ("drivers", DT_DIR)]),
        b"/sys/bus/platform/devices" => entries(&[("fwe-gpu", DT_LNK)]),
        b"/sys/bus/platform/drivers" => entries(&[("fwe", DT_DIR)]),
        p if p == DRIVER_DIR => entries(&[("fwe-gpu", DT_LNK)]),
        p if p == DEVICE_DIR => entries(&[
            ("driver", DT_LNK),
            ("drm", DT_DIR),
            ("modalias", DT_REG),
            ("subsystem", DT_LNK),
            ("uevent", DT_REG),
        ]),
        p if p == DRM_DIR => nodes(DT_DIR),
        p if Kind::ALL.iter().any(|&k| node_dir(k) == p) => entries(&[
            ("dev", DT_REG),
            ("device", DT_LNK),
            ("subsystem", DT_LNK),
            ("uevent", DT_REG),
        ]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: Open = Open { kind: Kind::Primary, authenticated: false, magic: 1 };
    const ROOT: Open = Open { kind: Kind::Primary, authenticated: true, magic: 2 };
    const RENDER: Open = Open { kind: Kind::Render, authenticated: false, magic: 3 };

    /// Request `nr` as its ioctl, of no argument.
    fn call(nr: u64) -> u64 {
        (abi::IOCTL_TYPE << 8) | nr
    }

    #[test]
    fn dev_paths_are_the_nodes_and_their_directory() {
        assert_eq!(dev_rel(b"/dev/dri"), Some(&b"dri"[..]));
        assert_eq!(dev_rel(b"/dev/dri/renderD128"), Some(&b"dri/renderD128"[..]));
        assert_eq!(dev_rel(b"/dev/dri/card0"), Some(&b"dri/card0"[..]));
        assert_eq!(dev_rel(b"/old/dev/dri/renderD128"), Some(&b"dri/renderD128"[..]));
        assert_eq!(dev_rel(b"/dev/dri/card1"), None);
        assert_eq!(dev_rel(b"/dev/drix"), None);
    }

    #[test]
    fn the_nodes_are_drms_first_devices() {
        assert_eq!(kind_of(Kind::Primary.node()), Some(Kind::Primary));
        assert_eq!((Kind::Primary.node().major, Kind::Primary.node().minor), (226, 0));
        assert_eq!((Kind::Render.node().major, Kind::Render.node().minor), (226, 128));
    }

    #[test]
    fn calls_are_refused_as_linux_refuses_them() {
        // Not DRM's: a terminal's.
        assert_eq!(answer(USER, 0x5401, 0, false), Err(errno::ENOTTY));
        // Handles there are not, descriptors not dma-bufs, and sync objects
        // (a driver without them), on either node.
        for open in [USER, RENDER] {
            let close = [77u32, 0];
            let close = close.as_ptr() as u64;
            assert_eq!(answer(open, call(abi::GEM_CLOSE), close, false), Err(errno::EINVAL));
            let mut prime = [0u32, 0, u32::MAX];
            let prime = prime.as_mut_ptr() as u64;
            assert_eq!(
                answer(open, call(abi::PRIME_FD_TO_HANDLE), prime, false),
                Err(errno::EBADF)
            );
            assert_eq!(
                answer(open, call(abi::PRIME_HANDLE_TO_FD), prime, false),
                Err(errno::ENOENT)
            );
            assert_eq!(answer(open, call(abi::SYNCOBJ_CREATE), 0, false), Err(errno::EOPNOTSUPP));
            // A driver's own call, and a number with no call: none.
            assert_eq!(answer(open, call(0x40), 0, false), Err(errno::EINVAL));
            assert_eq!(answer(open, call(0x03), 0, false), Err(errno::EINVAL));
        }
        // The primary node's calls on the render node.
        for nr in [abi::GET_UNIQUE, abi::GET_MAGIC, abi::SET_CLIENT_CAP, abi::MODE_GETRESOURCES] {
            assert_eq!(answer(RENDER, call(nr), 0, false), Err(errno::EACCES));
        }
        // Modesetting on the primary node: a driver without it, and the
        // master's calls refused before that.
        assert_eq!(answer(USER, call(abi::MODE_GETRESOURCES), 0, false), Err(errno::EOPNOTSUPP));
        assert_eq!(answer(USER, call(abi::MODE_CREATE_DUMB), 0, false), Err(errno::ENOSYS));
        assert_eq!(answer(ROOT, call(abi::MODE_ATOMIC), 0, true), Err(errno::EACCES));
        assert_eq!(answer(ROOT, call(abi::MODE_CREATE_LEASE), 0, true), Err(errno::EACCES));
        assert_eq!(answer(USER, call(abi::WAIT_VBLANK), 0, false), Err(errno::EOPNOTSUPP));
    }

    /// An open's handles are of dma-bufs: one per buffer, however often it
    /// is imported; exported as a descriptor of it; renumbered, closed, and
    /// gone with the open.
    #[cfg(target_os = "macos")]
    #[test]
    fn handles_are_dma_bufs() {
        const OPEN: Open = Open { kind: Kind::Render, authenticated: false, magic: 0x7_0001 };
        let held = crate::dmabuf::create(2 * crate::filestore::data::PAGE).unwrap();
        let fd = crate::dmabuf::export(held).unwrap();
        let import = |fd: i32| {
            let mut p = [0u32, 0, fd as u32];
            answer(OPEN, call(abi::PRIME_FD_TO_HANDLE), p.as_mut_ptr() as u64, false).map(|()| p[0])
        };
        assert_eq!(import(fd), Ok(1));
        let again = crate::dmabuf::export(held).unwrap();
        assert_eq!(import(again), Ok(1));
        // Not a dma-buf.
        let (memfd, _) = crate::syncfile::create().unwrap();
        assert_eq!(import(memfd), Err(errno::EINVAL));

        let mut p = [1u32, abi::CLOEXEC | abi::RDWR, u32::MAX];
        assert_eq!(
            answer(OPEN, call(abi::PRIME_HANDLE_TO_FD), p.as_mut_ptr() as u64, false),
            Ok(())
        );
        let exported = p[2] as i32;
        assert!(crate::dmabuf::is(exported));
        assert_eq!(crate::dmabuf::identity(exported), crate::dmabuf::identity(fd));
        p[1] = 0x100;
        assert_eq!(
            answer(OPEN, call(abi::PRIME_HANDLE_TO_FD), p.as_mut_ptr() as u64, false),
            Err(errno::EINVAL)
        );

        let change = [1u32, 5];
        assert_eq!(
            answer(OPEN, call(abi::GEM_CHANGE_HANDLE), change.as_ptr() as u64, false),
            Ok(())
        );
        let close = [5u32, 0];
        assert_eq!(answer(OPEN, call(abi::GEM_CLOSE), close.as_ptr() as u64, false), Ok(()));
        assert_eq!(
            answer(OPEN, call(abi::GEM_CLOSE), close.as_ptr() as u64, false),
            Err(errno::EINVAL)
        );
        assert_eq!(import(fd), Ok(1));
        handles::forget(OPEN.magic);
        assert!(handles::opens().get(&OPEN.magic).is_none());

        let creds = crate::creds::Creds::default();
        for d in [fd, again, memfd, exported] {
            crate::syscalls::close_fd(d, &creds);
        }
        crate::dmabuf::release(held);
    }

    #[test]
    fn the_display_is_the_master() {
        assert_eq!(answer(USER, call(abi::SET_MASTER), 0, false), Err(errno::EACCES));
        assert_eq!(answer(ROOT, call(abi::SET_MASTER), 0, true), Err(errno::EBUSY));
        assert_eq!(answer(USER, call(abi::DROP_MASTER), 0, false), Err(errno::EACCES));
        assert_eq!(answer(ROOT, call(abi::DROP_MASTER), 0, true), Err(errno::EINVAL));
        assert_eq!(answer(ROOT, call(abi::AUTH_MAGIC), 0, true), Err(errno::EACCES));
        // An authenticated open's calls: root's open is, a user's is not.
        assert_eq!(answer(USER, call(abi::FINISH), 0, false), Err(errno::EACCES));
        assert_eq!(answer(ROOT, call(abi::FINISH), 0, true), Ok(()));
        assert_eq!(answer(ROOT, call(abi::GEM_FLINK), 0, true), Err(errno::EOPNOTSUPP));
        // Root's own calls, for root only.
        assert_eq!(answer(ROOT, call(abi::BLOCK), 0, true), Err(errno::EACCES));
    }

    #[test]
    fn answers_are_written_as_linux_writes_them() {
        let mut magic = 0u32;
        assert_eq!(answer(USER, call(abi::GET_MAGIC), &raw mut magic as u64, false), Ok(()));
        assert_eq!(magic, 1);
        let mut name = [0u8; 16];
        let mut unique = [3u64, name.as_mut_ptr() as u64];
        // Too small a buffer: the length only.
        assert_eq!(answer(USER, call(abi::GET_UNIQUE), unique.as_mut_ptr() as u64, false), Ok(()));
        assert_eq!((unique[0], name[0]), (7, 0));
        assert_eq!(answer(USER, call(abi::GET_UNIQUE), unique.as_mut_ptr() as u64, false), Ok(()));
        assert_eq!(&name[..7], b"fwe-gpu");
        let mut cap = [abi::CAP_TIMESTAMP_MONOTONIC, 0];
        assert_eq!(answer(RENDER, call(abi::GET_CAP), cap.as_mut_ptr() as u64, false), Ok(()));
        assert_eq!(cap[1], 1);
        let mut cap = [abi::CAP_PRIME, 9];
        assert_eq!(answer(RENDER, call(abi::GET_CAP), cap.as_mut_ptr() as u64, false), Ok(()));
        assert_eq!(cap[1], abi::PRIME_CAP_IMPORT | abi::PRIME_CAP_EXPORT);
        let good = b"fwe-test";
        let bad = b"fwe test";
        for (n, r) in [(good, Ok(())), (bad, Err(errno::EINVAL))] {
            let set = [n.len() as u64, n.as_ptr() as u64];
            assert_eq!(answer(RENDER, call(abi::SET_CLIENT_NAME), set.as_ptr() as u64, false), r);
        }
    }
}
