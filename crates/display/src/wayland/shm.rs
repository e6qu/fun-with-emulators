//! `wl_shm`: clients' pools of shared memory, and the buffers in them.

use super::{Contents, State};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use wayland_server::protocol::{wl_buffer, wl_shm, wl_shm_pool};
use wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource, WEnum,
};

pub(super) fn globals(dh: &DisplayHandle) {
    dh.create_global::<State, wl_shm::WlShm, ()>(1, ());
}

/// A pool of a client's shared memory.
enum Pool {
    /// A file of fwe's store (a guest's memfd): its data mapped here
    /// ([`fwe_kernel::filestore::data::map_for_host`]), from the first
    /// extent's object fwe handed over, the descriptor kept to map it
    /// again as the client grows it.
    Store { fd: OwnedFd, map: fwe_kernel::hostmap::HostMap },
    /// Another file (a host file the client passed): read where a frame
    /// is, so that a client that shortens it gets no frame, not this
    /// process's end (a mapping read past a file's end faults).
    File { fd: OwnedFd, len: usize },
}

/// The data of the file of fwe's store whose first extent's object `fd`
/// is, mapped (`EINVAL` for another descriptor).
#[cfg(target_os = "macos")]
fn store_map(fd: i32, len: usize) -> Result<fwe_kernel::hostmap::HostMap, i32> {
    fwe_kernel::filestore::data::map_for_host(fd, len as u64)
}

/// On Linux a guest's memfd is the host's own: no file of fwe's store.
#[cfg(not(target_os = "macos"))]
fn store_map(_fd: i32, _len: usize) -> Result<fwe_kernel::hostmap::HostMap, i32> {
    Err(fwe_abi::errno::EINVAL)
}

impl Pool {
    fn new(fd: OwnedFd, len: usize) -> Option<Pool> {
        match store_map(fd.as_raw_fd(), len) {
            Ok(map) => Some(Pool::Store { fd, map }),
            Err(e) if e == fwe_abi::errno::EINVAL => Some(Pool::File { fd, len }),
            Err(_) => None,
        }
    }

    fn len(&self) -> usize {
        match self {
            Pool::Store { map, .. } => map.len(),
            Pool::File { len, .. } => *len,
        }
    }

    /// The client's larger pool.
    fn grow(&mut self, len: usize) -> bool {
        match self {
            Pool::Store { fd, map } => match store_map(fd.as_raw_fd(), len) {
                Ok(m) => {
                    *map = m;
                    true
                }
                Err(_) => false,
            },
            Pool::File { len: l, .. } => {
                *l = len;
                true
            }
        }
    }

    /// Bytes `[offset, offset + len)`, if the pool holds them.
    fn read(&self, offset: usize, len: usize) -> Option<Vec<u8>> {
        let end = offset.checked_add(len)?;
        if end > self.len() {
            return None;
        }
        match self {
            Pool::Store { map, .. } => {
                // SAFETY: the mapping is readable; the client writes it as
                // it likes, which tears a frame at worst (bytes are bytes).
                let bytes = unsafe { map.bytes() };
                Some(bytes[offset..end].to_vec())
            }
            Pool::File { fd, .. } => {
                let mut out = vec![0u8; len];
                let mut at = 0;
                while at < len {
                    // SAFETY: a read into the rest of a buffer of its length.
                    let n = unsafe {
                        libc::pread(
                            fd.as_raw_fd(),
                            out[at..].as_mut_ptr().cast(),
                            len - at,
                            (offset + at) as libc::off_t,
                        )
                    };
                    if n <= 0 {
                        return None;
                    }
                    at += n as usize;
                }
                Some(out)
            }
        }
    }
}

/// A buffer: where its pixels are in a pool.
pub(super) struct Buffer {
    pool: Arc<Mutex<Pool>>,
    offset: usize,
    pub(super) width: u32,
    pub(super) height: u32,
    stride: u32,
    opaque: bool,
}

impl Buffer {
    /// Its pixels, copied, if the pool holds them.
    pub(super) fn contents(&self) -> Option<Contents> {
        let pool = self.pool.lock().ok()?;
        let len = (self.stride as usize).checked_mul(self.height as usize)?;
        let pixels = pool.read(self.offset, len)?;
        Some(Contents {
            width: self.width,
            height: self.height,
            stride: self.stride,
            pixels: pixels.into(),
            opaque: self.opaque,
        })
    }
}

impl GlobalDispatch<wl_shm::WlShm, ()> for State {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<wl_shm::WlShm>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        let shm = data_init.init(resource, ());
        shm.format(wl_shm::Format::Argb8888);
        shm.format(wl_shm::Format::Xrgb8888);
    }
}

impl Dispatch<wl_shm::WlShm, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        shm: &wl_shm::WlShm,
        request: wl_shm::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        if let wl_shm::Request::CreatePool { id, fd, size } = request {
            match usize::try_from(size).ok().filter(|&n| n > 0).and_then(|n| Pool::new(fd, n)) {
                Some(pool) => {
                    data_init.init(id, Arc::new(Mutex::new(pool)));
                }
                None => shm.post_error(wl_shm::Error::InvalidFd, "the pool cannot be mapped"),
            }
        }
    }
}

impl Dispatch<wl_shm_pool::WlShmPool, Arc<Mutex<Pool>>> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        pool_resource: &wl_shm_pool::WlShmPool,
        request: wl_shm_pool::Request,
        pool: &Arc<Mutex<Pool>>,
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            wl_shm_pool::Request::CreateBuffer { id, offset, width, height, stride, format } => {
                let opaque = match format {
                    WEnum::Value(wl_shm::Format::Argb8888) => Some(false),
                    WEnum::Value(wl_shm::Format::Xrgb8888) => Some(true),
                    _ => None,
                };
                let Some(opaque) = opaque else {
                    pool_resource.post_error(wl_shm::Error::InvalidFormat, "a format not offered");
                    return;
                };
                let sizes = (u32::try_from(width), u32::try_from(height), u32::try_from(stride));
                match (usize::try_from(offset), sizes) {
                    (Ok(offset), (Ok(width), Ok(height), Ok(stride)))
                        if width > 0 && height > 0 && stride >= width * 4 =>
                    {
                        let buffer =
                            Buffer { pool: pool.clone(), offset, width, height, stride, opaque };
                        data_init.init(id, buffer);
                    }
                    _ => pool_resource.post_error(
                        wl_shm::Error::InvalidStride,
                        "a buffer outside the pool's terms",
                    ),
                }
            }
            wl_shm_pool::Request::Resize { size } => {
                let grown = pool.lock().is_ok_and(|mut p| {
                    usize::try_from(size).is_ok_and(|len| len <= p.len() || p.grow(len))
                });
                if !grown {
                    pool_resource.post_error(wl_shm::Error::InvalidFd, "the pool cannot grow");
                }
            }
            _ => {}
        }
    }
}

impl Dispatch<wl_buffer::WlBuffer, Buffer> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &wl_buffer::WlBuffer,
        _: wl_buffer::Request,
        _: &Buffer,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
    }
}

/// A buffer's contents, if it is one of shared memory.
pub(super) fn contents_of(buffer: &wl_buffer::WlBuffer) -> Option<Contents> {
    buffer.data::<Buffer>()?.contents()
}
