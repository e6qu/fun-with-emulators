//! dma-bufs: memory fwe's Vulkan driver shares between processes, as a
//! Linux GPU driver's buffers are shared ([`crate::vulkan::dmabuf`]).
//!
//! A dma-buf is a file of fwe's store made as a memfd is
//! ([`crate::memfd::create_dmabuf`]), marked as a dma-buf and of a size
//! that stays: its data is one host shared memory object (it is sized
//! before it holds any), which the GPU's textures of it are made on in
//! each process that holds it, which a guest's `mmap` of the descriptor
//! maps, and which fwe's display maps for a buffer a program gives it
//! ([`crate::filestore::io::host_object`]). A descriptor passes between
//! processes as any of the store's does. `/proc/self/fd` shows Linux's
//! `/dmabuf:NAME`.
//!
//! The GPU's memory of a dma-buf holds it on a descriptor of fwe's own,
//! out of the guest's range ([`create`], [`adopt`]); each export of the
//! memory gives the guest a duplicate of it ([`export`]), as Linux's
//! `dma_buf_fd` gives another descriptor of the one file.
//!
//! Its calls are Linux's: `DMA_BUF_IOCTL_SYNC` brackets a program's own
//! reads and writes of its mapping, which wait for what the GPU has yet to
//! write first; `DMA_BUF_SET_NAME` names it;
//! `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` gives a sync file
//! ([`crate::syncfile`]) signaled once the work submitted so far that
//! writes it is done, and `DMA_BUF_IOCTL_IMPORT_SYNC_FILE` makes the work a
//! sync file stands for this process's writing it, which its readers then
//! wait for ([`crate::vulkan::dmabuf::export_sync`],
//! [`crate::vulkan::dmabuf::import_sync`]). fwe counts every access of the
//! GPU's as a write, so a read's sync file and a write's are the same.

use crate::creds::Creds;
use fwe_abi::{dmabuf as abi, err, errno};

/// A new dma-buf of `len` bytes: fwe's own descriptor of it. Its file is
/// root's, as Linux's dma-bufs (inodes of no filesystem) are.
pub fn create(len: u64) -> Result<i32, i32> {
    if len == 0 {
        return Err(errno::EINVAL);
    }
    crate::memfd::create_dmabuf(len, &Creds::default())
}

/// A new descriptor of the guest's of the dma-buf fwe holds as `held`,
/// closed on exec: the lowest free number (`EMFILE` past the limit).
pub fn export(held: i32) -> Result<i32, i32> {
    let _numbers = crate::fdtable::numbers_held();
    // SAFETY: plain host call on fwe's descriptor.
    let fd = unsafe { libc::fcntl(held, libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 {
        return Err(crate::host::errno_to_linux(crate::host::last_errno()));
    }
    if !crate::fdtable::guest_visible(fd) || crate::fdtable::over_limit(&[fd]) {
        // SAFETY: the duplicate just made, not yet the guest's.
        unsafe { libc::close(fd) };
        return Err(errno::EMFILE);
    }
    crate::fdmarks::duplicated(held, fd);
    Ok(fd)
}

/// The guest's descriptor `fd` of a dma-buf, which the GPU's memory takes
/// (an import owns the descriptor, as Linux's does): closed, and fwe's
/// own descriptor of the dma-buf in its place.
pub fn adopt(fd: i32) -> Result<i32, i32> {
    if !is(fd) {
        return Err(errno::EBADF);
    }
    let held = crate::fdtable::dup_reserved(fd)?;
    crate::fdmarks::duplicated(fd, held);
    crate::syscalls::close_fd(fd, &Creds::default());
    Ok(held)
}

/// fwe lets go of its descriptor `held` of a dma-buf ([`create`],
/// [`adopt`]).
pub fn release(held: i32) {
    crate::syscalls::close_fd(held, &Creds::default());
}

/// Whether `fd` is a dma-buf.
pub fn is(fd: i32) -> bool {
    crate::memfd::dmabuf_name(fd).is_some()
}

/// What `/proc/self/fd/<fd>` links to for dma-buf `fd`, if it is one.
pub fn link(fd: i32) -> Option<Vec<u8>> {
    crate::memfd::dmabuf_name(fd).map(|name| [&b"/dmabuf:"[..], &name].concat())
}

/// What names dma-buf `fd`'s buffer across its descriptors and processes:
/// its host object's identity.
pub fn identity(fd: i32) -> Result<u64, i32> {
    use std::os::fd::AsRawFd;
    let (object, _) = object(fd)?;
    crate::memobj::identify(object.as_raw_fd()).map(|(_, id, _)| id).ok_or(errno::EINVAL)
}

/// The host shared memory object holding all of dma-buf `fd` (the
/// guest's or fwe's), open for reading and writing, and its length.
pub fn object(fd: i32) -> Result<(std::os::fd::OwnedFd, u64), i32> {
    if !is(fd) {
        return Err(errno::EBADF);
    }
    let file = crate::filestore::desc::of(fd).ok_or(errno::EBADF)?;
    let len = crate::filestore::io::size(file)?;
    let object = crate::filestore::io::host_object(fd, false).ok_or(errno::EBADF)??;
    Ok((object, len))
}

/// Where in dma-buf object `object` (its file's first extent, as
/// [`object`] or `SCM_RIGHTS` hand it over) the record of its GPU writes
/// is ([`crate::vulkan::dmabuf`]): that extent's last page, which fwe's
/// processes and its display alike find from the object's identity alone.
/// A dma-buf is made a page longer than its pixels, so they never reach
/// it. `EINVAL` for another object.
pub fn record_offset(object: std::os::fd::BorrowedFd) -> Result<u64, i32> {
    use crate::filestore::data;
    use std::os::fd::AsRawFd;
    let (kind, named, _) = crate::memobj::identify(object.as_raw_fd()).ok_or(errno::EINVAL)?;
    let (id, k) = data::of_object(named);
    if kind != data::KIND || k != 0 {
        return Err(errno::EINVAL);
    }
    Ok(data::extent(id, 0).1 - data::PAGE)
}

/// `ioctl(fd, req, arg)` of a dma-buf (`None` for another descriptor, or a
/// request not of dma-bufs).
pub fn ioctl(fd: i32, req: u64, arg: u64) -> Option<i64> {
    if !matches!(
        req,
        abi::IOCTL_SYNC
            | abi::SET_NAME
            | abi::SET_NAME_A
            | abi::EXPORT_SYNC_FILE
            | abi::IMPORT_SYNC_FILE
    ) || !is(fd)
    {
        return None;
    }
    let r = match req {
        abi::IOCTL_SYNC => sync(fd, arg),
        abi::SET_NAME | abi::SET_NAME_A => {
            match crate::uaccess::read_cstr(arg, abi::NAME_LEN - 1) {
                Ok(name) => crate::memfd::set_dmabuf_name(fd, &name),
                Err(e) => Err(e),
            }
        }
        abi::EXPORT_SYNC_FILE => export_sync_file(fd, arg),
        abi::IMPORT_SYNC_FILE => import_sync_file(fd, arg),
        _ => Err(errno::ENOTTY),
    };
    Some(r.map_or_else(err, |()| 0))
}

/// The flags of `struct dma_buf_export_sync_file` and
/// `struct dma_buf_import_sync_file` (`{ u32 flags; s32 fd; }`) at `arg`,
/// and their descriptor: `EINVAL` unless they name reads, writes or both.
fn sync_file_arg(arg: u64) -> Result<(u32, i32), i32> {
    let [flags, fd]: [u32; 2] = crate::uaccess::read(arg)?;
    if u64::from(flags) & !abi::SYNC_RW != 0 || u64::from(flags) & abi::SYNC_RW == 0 {
        return Err(errno::EINVAL);
    }
    Ok((flags, fd as i32))
}

/// `DMA_BUF_IOCTL_EXPORT_SYNC_FILE`: a sync file of the work that writes
/// dma-buf `fd`, its descriptor written back.
fn export_sync_file(fd: i32, arg: u64) -> Result<(), i32> {
    let (flags, _) = sync_file_arg(arg)?;
    let out = crate::vulkan::dmabuf::export_sync(fd)?;
    if let Err(e) = crate::uaccess::write(arg, [flags, out as u32]) {
        crate::syscalls::close_fd(out, &Creds::default());
        return Err(e);
    }
    Ok(())
}

/// `DMA_BUF_IOCTL_IMPORT_SYNC_FILE`: the work of the sync file named
/// writes dma-buf `fd` (`EINVAL` for a descriptor that is none).
fn import_sync_file(fd: i32, arg: u64) -> Result<(), i32> {
    let (_, sync) = sync_file_arg(arg)?;
    crate::vulkan::dmabuf::import_sync(fd, sync)
        .map_err(|e| if e == errno::EBADF { errno::EINVAL } else { e })
}

/// `DMA_BUF_IOCTL_SYNC`: the start of the program's reads or writes of its
/// mapping waits for the GPU's writes; the end has nothing to wait for
/// (the memory is the GPU's and the processor's alike).
fn sync(fd: i32, arg: u64) -> Result<(), i32> {
    let flags: u64 = crate::uaccess::read(arg)?;
    if flags & !(abi::SYNC_RW | abi::SYNC_END) != 0 || flags & abi::SYNC_RW == 0 {
        return Err(errno::EINVAL);
    }
    if flags & abi::SYNC_END == 0 {
        crate::vulkan::dmabuf::wait_for_writes(fd)?;
    }
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    fn ioctl_of(fd: i32, req: u64, arg: &[u8]) -> Option<i64> {
        ioctl(fd, req, arg.as_ptr() as u64)
    }

    /// A dma-buf is made at its size, held by fwe out of the guest's range,
    /// and given to the guest by export; an import takes the guest's
    /// descriptor. Its ioctls are Linux's.
    #[test]
    fn dma_bufs_are_made_exported_and_imported() {
        let page = crate::filestore::data::PAGE;
        let held = create(3 * page).unwrap();
        assert!(!crate::fdtable::guest_visible(held));
        assert!(is(held));
        assert_eq!(object(held).unwrap().1, 3 * page);
        assert_eq!(create(0), Err(errno::EINVAL));
        // Its size stays.
        assert_eq!(crate::filestore::io::ftruncate(held, 1), Some(err(errno::EPERM)));

        let fd = export(held).unwrap();
        assert!(crate::fdtable::guest_visible(fd));
        assert_eq!(link(fd).as_deref(), Some(&b"/dmabuf:"[..]));
        assert_eq!(object(fd).unwrap().1, 3 * page);

        // Named, as `/proc/self/fd` shows it.
        assert_eq!(ioctl_of(fd, abi::SET_NAME, b"pixels\0"), Some(0));
        assert_eq!(link(held).as_deref(), Some(&b"/dmabuf:pixels"[..]));
        // A sync brackets reads and writes; nothing has written it.
        let flags = |f: u64| f.to_ne_bytes();
        assert_eq!(ioctl_of(fd, abi::IOCTL_SYNC, &flags(abi::SYNC_RW)), Some(0));
        assert_eq!(ioctl_of(fd, abi::IOCTL_SYNC, &flags(abi::SYNC_RW | abi::SYNC_END)), Some(0));
        assert_eq!(ioctl_of(fd, abi::IOCTL_SYNC, &flags(abi::SYNC_END)), Some(err(errno::EINVAL)));
        assert_eq!(ioctl_of(fd, abi::IOCTL_SYNC, &flags(8 | 1)), Some(err(errno::EINVAL)));
        // Sync files: of no work, signaled; one taken in.
        let mut exported = [abi::SYNC_RW as u32, u32::MAX];
        assert_eq!(ioctl(fd, abi::EXPORT_SYNC_FILE, exported.as_mut_ptr() as u64), Some(0));
        let sync = exported[1] as i32;
        assert_eq!(crate::syncfile::wait(sync, 0), Ok(true));
        let import = [abi::SYNC_WRITE as u32, sync as u32];
        assert_eq!(ioctl(fd, abi::IMPORT_SYNC_FILE, import.as_ptr() as u64), Some(0));
        assert_eq!(ioctl_of(fd, abi::IMPORT_SYNC_FILE, &[0; 8]), Some(err(errno::EINVAL)));
        crate::syscalls::close_fd(sync, &Creds::default());
        // Another request, or another descriptor: not a dma-buf's.
        assert_eq!(ioctl_of(fd, 0x5401, &[0; 8]), None);

        // An import takes the guest's descriptor.
        let again = adopt(fd).unwrap();
        assert!(!crate::fdtable::guest_visible(again));
        // `fd` is closed: its number names no dma-buf (another test beside
        // this one can have a descriptor of its own there by now).
        assert!(!is(fd));
        assert_eq!(object(again).unwrap().1, 3 * page);
        release(again);
        release(held);
        assert!(!is(held));
    }

    /// A memfd is not a dma-buf.
    #[test]
    fn a_memfd_is_not_one() {
        let fd = crate::memfd::create(b"x", 0, &Creds::default()) as i32;
        assert!(!is(fd) && link(fd).is_none());
        assert_eq!(adopt(fd), Err(errno::EBADF));
        assert_eq!(ioctl_of(fd, abi::IOCTL_SYNC, &abi::SYNC_RW.to_ne_bytes()), None);
        crate::syscalls::close_fd(fd, &Creds::default());
    }
}
