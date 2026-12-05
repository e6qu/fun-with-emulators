//! The GPU's DRM render node, `/dev/dri/renderD128`: what Linux programs
//! find a GPU by, before they reach it through Vulkan.
//!
//! Mesa's EGL on Wayland takes a GPU driver (Zink, over fwe's Vulkan
//! driver) only for the render node the compositor names; libdrm finds a
//! node's device through `/sys`; Zink matches the node to a Vulkan device
//! by the numbers `VK_EXT_physical_device_drm` reports. The node is that
//! identity and no more: the GPU's work goes through fwe's Vulkan driver
//! ([`super::device`]), and the node has no buffers of its own.
//!
//! - **The node** is one of fwe's (a node file in its own directory of
//!   them, [`crate::fs`]), 226:128, in `/dev/dri`, where the GPU is
//!   ([`present`]); anyone can open it, as on a Linux desktop.
//! - **Its ioctls** are a DRM driver's without buffers, as Linux answers
//!   them on a render node ([`ioctl`]): `DRM_IOCTL_VERSION` names the
//!   driver `fwe` (which Mesa has no driver of: it takes Zink), and
//!   `DRM_IOCTL_GET_CAP` gives the capabilities a render node has; the
//!   buffer, PRIME and sync object calls fail with `EOPNOTSUPP` (a driver
//!   without them), the primary node's with `EACCES`.
//! - **Its device** is on the `faux` bus, as Linux's devices of no bus
//!   are (`vgem`'s): `/sys/devices/faux/fwe-gpu`, with the node's
//!   directory in its `drm`, linked from `/sys/dev/char/226:128` and
//!   `/sys/class/drm/renderD128` ([`sys_lookup`], [`sys_children`]).

use crate::procfs::{DT_DIR, DT_LNK, DT_REG, Entry};
use fwe_abi::errno;

/// DRM's major number, and the first render node's minor.
pub const MAJOR: u32 = 226;
pub const MINOR: u32 = 128;

/// The node's name in `/dev/dri`.
pub const NAME: &[u8] = b"renderD128";

/// The device's name on the `faux` bus.
const DEVICE: &str = "fwe-gpu";

/// The driver's name (`DRM_IOCTL_VERSION`), its version and description.
pub(crate) const DRIVER: &[u8] = b"fwe";
const DRIVER_VERSION: (i32, i32, i32) = (1, 0, 0);
const DRIVER_DATE: &[u8] = b"0";
const DRIVER_DESC: &[u8] = b"fwe's GPU: the Mac's, through its Vulkan driver";

/// The node's numbers.
pub fn node() -> crate::devnodes::Node {
    crate::devnodes::Node { kind: crate::devnodes::S_IFCHR, major: MAJOR, minor: MINOR }
}

/// Whether `n` is the node's.
pub fn is_node(n: crate::devnodes::Node) -> bool {
    n == node()
}

/// Whether the node is there: where the GPU is.
pub fn present() -> bool {
    super::device::present()
}

/// The path under `/dev` (`dri`, or `dri/renderD128`) of the node or its
/// directory that `absolute` names (a path in the view, `…/dev/…`), where
/// the node is.
pub fn dev_path(absolute: &[u8]) -> Option<&[u8]> {
    dev_rel(absolute).filter(|_| present())
}

/// The path under `/dev` of the node or its directory that `absolute`
/// names, wherever it is.
fn dev_rel(absolute: &[u8]) -> Option<&[u8]> {
    let at = absolute.windows(8).rposition(|w| w == b"/dev/dri")?;
    let rel = &absolute[at + b"/dev/".len()..];
    matches!(rel, b"dri" | b"dri/renderD128").then_some(rel)
}

/// An open of the node: marked, so its ioctls are the node's.
pub fn opened(fd: i32) {
    crate::fdmarks::mark(fd, crate::fdmarks::Mark::RenderNode);
}

/// DRM's ioctls: type `d`, their numbers.
const DRM_TYPE: u64 = b'd' as u64;
const NR_VERSION: u64 = 0x00;
const NR_GET_CAP: u64 = 0x0c;
const NR_GEM_CLOSE: u64 = 0x09;
const NR_PRIME_HANDLE_TO_FD: u64 = 0x2d;
const NR_PRIME_FD_TO_HANDLE: u64 = 0x2e;
/// The sync object calls, `DRM_IOCTL_SYNCOBJ_CREATE` to the last.
const NR_SYNCOBJ: std::ops::RangeInclusive<u64> = 0xbf..=0xcf;
/// The drivers' own calls: from `DRM_COMMAND_BASE` to `DRM_COMMAND_END`.
const NR_DRIVER: std::ops::Range<u64> = 0x40..0xa0;

/// `DRM_CAP_TIMESTAMP_MONOTONIC`, `DRM_CAP_PRIME`, `DRM_CAP_SYNCOBJ` and
/// `DRM_CAP_SYNCOBJ_TIMELINE`: those a render node answers.
const CAP_TIMESTAMP_MONOTONIC: u64 = 0x6;
const CAP_PRIME: u64 = 0x5;
const CAP_SYNCOBJ: u64 = 0x13;
const CAP_SYNCOBJ_TIMELINE: u64 = 0x14;

/// An ioctl on descriptor `fd`, if it is an open of the node.
pub fn ioctl(fd: i32, req: u64, arg: u64) -> Option<i64> {
    if crate::fdmarks::marked(fd) != Some(crate::fdmarks::Mark::RenderNode) {
        return None;
    }
    Some(match answer(req, arg) {
        Ok(()) => 0,
        Err(e) => -(e as i64),
    })
}

/// What the node answers to request `req` with argument `arg`.
fn answer(req: u64, arg: u64) -> Result<(), i32> {
    if (req >> 8) & 0xff != DRM_TYPE {
        return Err(errno::ENOTTY);
    }
    let nr = req & 0xff;
    match nr {
        NR_VERSION => version(arg),
        NR_GET_CAP => {
            let capability = crate::uaccess::read::<u64>(arg).map_err(|_| errno::EFAULT)?;
            let value = match capability {
                CAP_TIMESTAMP_MONOTONIC => 1,
                // No buffers to share, nor sync objects.
                CAP_PRIME | CAP_SYNCOBJ | CAP_SYNCOBJ_TIMELINE => 0,
                // The other capabilities are a display's (KMS).
                _ => return Err(errno::EOPNOTSUPP),
            };
            crate::uaccess::write(arg + 8, value as u64).map_err(|_| errno::EFAULT)
        }
        NR_GEM_CLOSE | NR_PRIME_HANDLE_TO_FD | NR_PRIME_FD_TO_HANDLE => Err(errno::EOPNOTSUPP),
        n if NR_SYNCOBJ.contains(&n) => Err(errno::EOPNOTSUPP),
        n if NR_DRIVER.contains(&n) => Err(errno::EINVAL),
        // DRM's own calls a render node is not allowed.
        _ => Err(errno::EACCES),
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

/// The device's directory.
const DEVICE_DIR: &[u8] = b"/sys/devices/faux/fwe-gpu";
/// The node's directory in it.
const NODE_DIR: &[u8] = b"/sys/devices/faux/fwe-gpu/drm/renderD128";

/// The numbers' name in `/sys/dev/char`.
fn numbers() -> String {
    format!("{MAJOR}:{MINOR}")
}

fn line(v: impl std::fmt::Display) -> Entry {
    Entry::File(format!("{v}\n").into_bytes())
}

/// A `/sys` entry of the node's device, if `path` is one.
pub fn sys_lookup(path: &[u8]) -> Option<Entry> {
    if !path.starts_with(b"/sys/") || !present() {
        return None;
    }
    let link = |to: &str| Some(Entry::Symlink(to.as_bytes().to_vec()));
    match path {
        b"/sys/dev/char" | b"/sys/class/drm" | b"/sys/devices/faux" | b"/sys/bus/faux" => {
            return Some(Entry::Dir);
        }
        b"/sys/bus/faux/devices" | b"/sys/bus/faux/drivers" => return Some(Entry::Dir),
        b"/sys/bus/faux/devices/fwe-gpu" => return link("../../../devices/faux/fwe-gpu"),
        p if p == DEVICE_DIR => return Some(Entry::Dir),
        b"/sys/devices/faux/fwe-gpu/drm" => return Some(Entry::Dir),
        b"/sys/devices/faux/fwe-gpu/subsystem" => return link("../../../bus/faux"),
        b"/sys/devices/faux/fwe-gpu/uevent" => {
            return Some(Entry::File(format!("DEVNAME={DEVICE}\n").into_bytes()));
        }
        _ => {}
    }
    // The links to the node's directory (a path through them is the
    // directory's: [`crate::procfs::through_sys_links`]).
    if path == format!("/sys/dev/char/{}", numbers()).as_bytes()
        || path == b"/sys/class/drm/renderD128"
    {
        return link("../../devices/faux/fwe-gpu/drm/renderD128");
    }
    let rest = path.strip_prefix(NODE_DIR)?;
    Some(match rest {
        b"" => Entry::Dir,
        b"/dev" => line(numbers()),
        b"/device" => Entry::Symlink(b"../../../fwe-gpu".to_vec()),
        b"/subsystem" => Entry::Symlink(b"../../../../../class/drm".to_vec()),
        b"/uevent" => Entry::File(
            format!("MAJOR={MAJOR}\nMINOR={MINOR}\nDEVNAME=dri/renderD128\nDEVTYPE=drm_minor\n")
                .into_bytes(),
        ),
        _ if rest.starts_with(b"/") => Entry::Missing(errno::ENOENT),
        _ => return None,
    })
}

/// The entries of a `/sys` directory of the node's device (without `.`
/// and `..`), if `path` is one; the directories other devices share
/// (`/sys/dev`, `/sys/class`, `/sys/devices`, `/sys/bus`) give the node's
/// entries in them.
pub fn sys_children(path: &[u8]) -> Option<Vec<(Vec<u8>, u8)>> {
    if !path.starts_with(b"/sys") || !present() {
        return None;
    }
    let entries =
        |list: &[(&str, u8)]| Some(list.iter().map(|(n, t)| (n.as_bytes().to_vec(), *t)).collect());
    match path {
        b"/sys/dev" => entries(&[("char", DT_DIR)]),
        b"/sys/dev/char" => Some(vec![(numbers().into_bytes(), DT_LNK)]),
        b"/sys/class" => entries(&[("drm", DT_DIR)]),
        b"/sys/class/drm" => entries(&[("renderD128", DT_LNK)]),
        b"/sys/devices" => entries(&[("faux", DT_DIR)]),
        b"/sys/devices/faux" => entries(&[("fwe-gpu", DT_DIR)]),
        b"/sys/bus" => entries(&[("faux", DT_DIR)]),
        b"/sys/bus/faux" => entries(&[("devices", DT_DIR), ("drivers", DT_DIR)]),
        b"/sys/bus/faux/devices" => entries(&[("fwe-gpu", DT_LNK)]),
        b"/sys/bus/faux/drivers" => Some(Vec::new()),
        p if p == DEVICE_DIR => {
            entries(&[("drm", DT_DIR), ("subsystem", DT_LNK), ("uevent", DT_REG)])
        }
        b"/sys/devices/faux/fwe-gpu/drm" => entries(&[("renderD128", DT_DIR)]),
        p if p == NODE_DIR => entries(&[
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

    #[test]
    fn dev_paths_are_the_node_and_its_directory() {
        assert_eq!(dev_rel(b"/dev/dri"), Some(&b"dri"[..]));
        assert_eq!(dev_rel(b"/dev/dri/renderD128"), Some(&b"dri/renderD128"[..]));
        assert_eq!(dev_rel(b"/old/dev/dri/renderD128"), Some(&b"dri/renderD128"[..]));
        assert_eq!(dev_rel(b"/dev/dri/card0"), None);
        assert_eq!(dev_rel(b"/dev/drix"), None);
    }

    #[test]
    fn only_drm_requests_a_render_node_has_are_answered() {
        // Not DRM's: a terminal's.
        assert_eq!(answer(0x5401, 0), Err(errno::ENOTTY));
        // Buffers and sync objects: a driver without them.
        assert_eq!(answer(0x4008_6409, 0), Err(errno::EOPNOTSUPP));
        assert_eq!(answer(0xc00c_642d, 0), Err(errno::EOPNOTSUPP));
        assert_eq!(answer(0xc010_64bf, 0), Err(errno::EOPNOTSUPP));
        // A driver's own call: it has none.
        assert_eq!(answer(0xc010_6440, 0), Err(errno::EINVAL));
        // `DRM_IOCTL_GET_UNIQUE`, `DRM_IOCTL_SET_CLIENT_CAP`: the primary
        // node's.
        assert_eq!(answer(0xc010_6401, 0), Err(errno::EACCES));
        assert_eq!(answer(0x4010_640d, 0), Err(errno::EACCES));
    }
}
