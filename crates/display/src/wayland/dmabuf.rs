//! dma-bufs (`linux-dmabuf`, version 4): the GPU programs find. A
//! program's default feedback names the GPU's render node
//! (`/dev/dri/renderD128`, [`fwe_kernel::vulkan::drm`]) as the device the
//! display takes buffers of, and its formats: Mesa's EGL takes its GPU
//! driver (Zink, over fwe's Vulkan driver) for that node, and draws into
//! windows through Vulkan's window system.
//!
//! No dma-buf is imported: the GPU's memory is the Mac's, which a
//! descriptor does not hold, so a buffer of dma-bufs fails (`failed`, and
//! the `invalid_wl_buffer` error for one made at once), as a display fails
//! a buffer it cannot import. The display is offered only where the GPU
//! is.

use super::State;
use std::os::fd::AsFd;
use wayland_protocols::wp::linux_dmabuf::zv1::server::{
    zwp_linux_buffer_params_v1, zwp_linux_dmabuf_feedback_v1, zwp_linux_dmabuf_v1,
};
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource};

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
                data_init.init(params_id, ());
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

impl Dispatch<zwp_linux_buffer_params_v1::ZwpLinuxBufferParamsV1, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        params: &zwp_linux_buffer_params_v1::ZwpLinuxBufferParamsV1,
        request: zwp_linux_buffer_params_v1::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        match request {
            // The planes' descriptors are closed as the request is dropped.
            zwp_linux_buffer_params_v1::Request::Add { .. } => {}
            zwp_linux_buffer_params_v1::Request::Create { .. } => params.failed(),
            zwp_linux_buffer_params_v1::Request::CreateImmed { .. } => params.post_error(
                zwp_linux_buffer_params_v1::Error::InvalidWlBuffer,
                "fwe's display imports no dma-buf: the GPU's memory is the Mac's",
            ),
            _ => {}
        }
    }
}
