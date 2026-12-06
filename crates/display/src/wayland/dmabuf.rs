//! dma-bufs (`linux-dmabuf`, version 4): the GPU programs find, and the
//! buffers they draw on it. A program's default feedback names the GPU's
//! render node (`/dev/dri/renderD128`, [`fwe_kernel::vulkan::drm`]) as
//! the device the display takes buffers of, and its formats: Mesa's EGL
//! takes its GPU driver (Zink, over fwe's Vulkan driver) for that node.
//!
//! A buffer is one plane of a dma-buf of fwe's Vulkan driver
//! ([`fwe_kernel::vulkan::dmabuf`]), of linear layout: a file of fwe's
//! store, whose first extent's object reaches the display as a memfd's
//! does and is mapped as a pool of shared memory is ([`shm::Pool`]). Its
//! pixels are read once the GPU's writes of them are done (the dma-buf's
//! record of writes, [`fwe_kernel::vulkan::dmabuf::Writes`]), as a Linux
//! display waits for a dma-buf's implicit fences. Another descriptor, a
//! modifier other than linear, more than one plane or flags fail the
//! buffer (`failed`, or the protocol's error for one made at once). The
//! display is offered only where the GPU is.

use super::{State, shm};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, Mutex};
use wayland_protocols::wp::linux_dmabuf::zv1::server::{
    zwp_linux_buffer_params_v1, zwp_linux_dmabuf_feedback_v1, zwp_linux_dmabuf_v1,
};
use wayland_server::protocol::wl_buffer;
use wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource, WEnum,
};

pub(super) fn globals(dh: &DisplayHandle) {
    if fwe_kernel::vulkan::driver::installed() {
        dh.create_global::<State, zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1, ()>(4, ());
    }
}

/// The formats, `DRM_FORMAT_*`: ARGB8888, XRGB8888, ABGR8888, XBGR8888,
/// each of linear layout (`DRM_FORMAT_MOD_LINEAR`).
const FORMATS: [u32; 4] = [0x3432_5241, 0x3432_5258, 0x3432_4241, 0x3432_4258];
const LINEAR: u64 = 0;

/// The format table: each format and modifier, 16 bytes (the format, 4
/// bytes of padding, the modifier).
fn format_table() -> Vec<u8> {
    let mut t = Vec::new();
    for f in FORMATS {
        t.extend(f.to_ne_bytes());
        t.extend([0; 4]);
        t.extend(LINEAR.to_ne_bytes());
    }
    t
}

/// The render node's `dev_t`, as Linux encodes it.
fn render_node() -> Vec<u8> {
    use fwe_kernel::vulkan::drm::{Kind, MAJOR};
    fwe_kernel::devnodes::makedev(MAJOR, Kind::Render.minor()).to_ne_bytes().to_vec()
}

/// Feedback `f`, sent in full: the format table, the render node as the
/// main device, and one tranche of every format on it.
fn send_feedback(f: &zwp_linux_dmabuf_feedback_v1::ZwpLinuxDmabufFeedbackV1) {
    let table = format_table();
    let Ok(file) = super::seat::client_file(&table) else {
        // No table, no formats: the feedback says none.
        f.done();
        return;
    };
    f.format_table(file.as_fd(), table.len() as u32);
    f.main_device(render_node());
    f.tranche_target_device(render_node());
    let indices: Vec<u8> = (0..FORMATS.len() as u16).flat_map(u16::to_ne_bytes).collect();
    f.tranche_formats(indices);
    f.tranche_flags(zwp_linux_dmabuf_feedback_v1::TrancheFlags::empty());
    f.tranche_done();
    f.done();
}

impl GlobalDispatch<zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1, ()> for State {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        let dmabuf = data_init.init(resource, ());
        // Before version 4, the formats are told at once.
        if dmabuf.version() < 4 {
            for f in FORMATS {
                dmabuf.format(f);
                if dmabuf.version() >= 3 {
                    dmabuf.modifier(f, (LINEAR >> 32) as u32, LINEAR as u32);
                }
            }
        }
    }
}

impl Dispatch<zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1,
        request: zwp_linux_dmabuf_v1::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            zwp_linux_dmabuf_v1::Request::CreateParams { params_id } => {
                data_init.init(params_id, Mutex::new(Params::default()));
            }
            zwp_linux_dmabuf_v1::Request::GetDefaultFeedback { id }
            | zwp_linux_dmabuf_v1::Request::GetSurfaceFeedback { id, .. } => {
                send_feedback(&data_init.init(id, ()));
            }
            _ => {}
        }
    }
}

impl Dispatch<zwp_linux_dmabuf_feedback_v1::ZwpLinuxDmabufFeedbackV1, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &zwp_linux_dmabuf_feedback_v1::ZwpLinuxDmabufFeedbackV1,
        _: zwp_linux_dmabuf_feedback_v1::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
    }
}

/// A buffer's plane: its dma-buf, where its pixels start, its rows' length
/// and its modifier.
struct Plane {
    fd: OwnedFd,
    offset: u32,
    stride: u32,
    modifier: u64,
}

/// A buffer's parameters, as a client adds them; used once.
#[derive(Default)]
pub(super) struct Params {
    plane: Option<Plane>,
    used: bool,
}

type ParamsError = zwp_linux_buffer_params_v1::Error;

/// The buffer `params` describe, `width`×`height` pixels of `format`
/// with `flags`: what the protocol makes of a failure else (the error and
/// its message, or none where the dma-buf cannot be imported).
fn buffer_of(
    params: &mut Params,
    width: i32,
    height: i32,
    format: u32,
    flags: WEnum<zwp_linux_buffer_params_v1::Flags>,
) -> Result<shm::Buffer, Option<(ParamsError, &'static str)>> {
    if std::mem::replace(&mut params.used, true) {
        return Err(Some((ParamsError::AlreadyUsed, "the parameters were used")));
    }
    let Some(plane) = params.plane.take() else {
        return Err(Some((ParamsError::Incomplete, "no plane")));
    };
    let (opaque, red_first) = match format {
        0x3432_5241 => (false, false),
        0x3432_5258 => (true, false),
        0x3432_4241 => (false, true),
        0x3432_4258 => (true, true),
        _ => return Err(Some((ParamsError::InvalidFormat, "a format not offered"))),
    };
    let (Ok(width), Ok(height)) = (u32::try_from(width), u32::try_from(height)) else {
        return Err(Some((ParamsError::InvalidDimensions, "a negative size")));
    };
    if width == 0 || height == 0 {
        return Err(Some((ParamsError::InvalidDimensions, "an empty buffer")));
    }
    if plane.stride < width.saturating_mul(4) {
        return Err(Some((ParamsError::OutOfBounds, "rows shorter than the buffer")));
    }
    let no_flags = matches!(flags, WEnum::Value(f) if f.is_empty());
    if plane.modifier != LINEAR || !no_flags {
        return Err(None);
    }
    let len = u64::from(plane.offset) + u64::from(plane.stride) * u64::from(height);
    let writes = fwe_kernel::vulkan::dmabuf::Writes::of(plane.fd.as_fd(), false).ok();
    let pool = shm::Pool::store(plane.fd, len as usize).map_err(|_| None)?;
    Ok(shm::Buffer {
        pool: Arc::new(Mutex::new(pool)),
        offset: plane.offset as usize,
        width,
        height,
        stride: plane.stride,
        opaque,
        red_first,
        writes,
    })
}

impl Dispatch<zwp_linux_buffer_params_v1::ZwpLinuxBufferParamsV1, Mutex<Params>> for State {
    fn request(
        _: &mut Self,
        client: &Client,
        params: &zwp_linux_buffer_params_v1::ZwpLinuxBufferParamsV1,
        request: zwp_linux_buffer_params_v1::Request,
        data: &Mutex<Params>,
        dh: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        let mut data = data.lock().unwrap_or_else(|e| e.into_inner());
        match request {
            zwp_linux_buffer_params_v1::Request::Add {
                fd,
                plane_idx,
                offset,
                stride,
                modifier_hi,
                modifier_lo,
            } => {
                if data.used {
                    params.post_error(ParamsError::AlreadyUsed, "the parameters were used");
                } else if plane_idx != 0 {
                    params.post_error(ParamsError::PlaneIdx, "one plane only");
                } else if data.plane.is_some() {
                    params.post_error(ParamsError::PlaneSet, "the plane was set");
                } else {
                    let modifier = u64::from(modifier_hi) << 32 | u64::from(modifier_lo);
                    data.plane = Some(Plane { fd, offset, stride, modifier });
                }
            }
            zwp_linux_buffer_params_v1::Request::Create { width, height, format, flags } => {
                match buffer_of(&mut data, width, height, format, flags) {
                    Ok(buffer) => {
                        match client.create_resource::<wl_buffer::WlBuffer, shm::Buffer, State>(
                            dh, 1, buffer,
                        ) {
                            Ok(b) => params.created(&b),
                            Err(_) => params.failed(),
                        }
                    }
                    Err(Some((e, message))) => params.post_error(e, message),
                    Err(None) => params.failed(),
                }
            }
            zwp_linux_buffer_params_v1::Request::CreateImmed {
                buffer_id,
                width,
                height,
                format,
                flags,
            } => match buffer_of(&mut data, width, height, format, flags) {
                Ok(buffer) => {
                    data_init.init(buffer_id, buffer);
                }
                Err(Some((e, message))) => params.post_error(e, message),
                Err(None) => params.post_error(
                    ParamsError::InvalidWlBuffer,
                    "not a linear dma-buf of fwe's Vulkan driver",
                ),
            },
            _ => {}
        }
    }
}
