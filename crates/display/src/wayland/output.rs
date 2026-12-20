//! The screen: `wl_output` and `xdg-output`, as the Mac's main display is.

use super::State;
use wayland_protocols::xdg::xdg_output::zv1::server::{zxdg_output_manager_v1, zxdg_output_v1};
use wayland_server::backend::{ClientId, ObjectId};
use wayland_server::protocol::wl_output;
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource};

pub(super) fn globals(dh: &DisplayHandle) {
    dh.create_global::<State, wl_output::WlOutput, ()>(4, ());
    dh.create_global::<State, zxdg_output_manager_v1::ZxdgOutputManagerV1, ()>(3, ());
}

/// The screen: its size in points, its pixels a point, and how long a
/// refresh takes.
#[derive(Debug, Clone, Copy)]
pub(super) struct Screen {
    pub(super) width: i32,
    pub(super) height: i32,
    pub(super) scale: i32,
    pub(super) period: std::time::Duration,
}

#[cfg(target_os = "macos")]
mod cg {
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Rect {
        pub x: f64,
        pub y: f64,
        pub width: f64,
        pub height: f64,
    }
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        pub fn CGMainDisplayID() -> u32;
        pub fn CGDisplayBounds(display: u32) -> Rect;
        pub fn CGDisplayCopyDisplayMode(display: u32) -> *mut std::ffi::c_void;
        pub fn CGDisplayModeGetPixelWidth(mode: *mut std::ffi::c_void) -> usize;
        pub fn CGDisplayModeGetWidth(mode: *mut std::ffi::c_void) -> usize;
        pub fn CGDisplayModeGetRefreshRate(mode: *mut std::ffi::c_void) -> f64;
        pub fn CGDisplayModeRelease(mode: *mut std::ffi::c_void);
    }
}

impl Screen {
    /// The Mac's main display, as it is now.
    #[cfg(target_os = "macos")]
    pub(super) fn main() -> Screen {
        // SAFETY: [ffi] plain CoreGraphics queries; the mode copied is
        // released.
        unsafe {
            let display = cg::CGMainDisplayID();
            let bounds = cg::CGDisplayBounds(display);
            let mode = cg::CGDisplayCopyDisplayMode(display);
            let (mut scale, mut hz) = (1, 60.0);
            if !mode.is_null() {
                let (pixels, points) =
                    (cg::CGDisplayModeGetPixelWidth(mode), cg::CGDisplayModeGetWidth(mode));
                if points > 0 && pixels >= points {
                    scale = (pixels / points).max(1) as i32;
                }
                let rate = cg::CGDisplayModeGetRefreshRate(mode);
                // (A built-in display reports 0: its rate is 60 Hz, or
                // ProMotion's, which paces to the program anyway.)
                if rate > 0.0 {
                    hz = rate;
                }
                cg::CGDisplayModeRelease(mode);
            }
            Screen {
                width: bounds.width.max(1.0) as i32,
                height: bounds.height.max(1.0) as i32,
                scale,
                period: std::time::Duration::from_secs_f64(1.0 / hz),
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub(super) fn main() -> Screen {
        Screen {
            width: 1920,
            height: 1080,
            scale: 1,
            period: std::time::Duration::from_micros(16_667),
        }
    }
}

impl State {
    /// Surfaces `ids`, in a window on the screen: each told so once, for
    /// each of its client's outputs.
    pub(super) fn enter(&mut self, ids: &[ObjectId]) {
        for id in ids {
            let Some(s) = self.surfaces.get_mut(id) else { continue };
            if s.entered {
                continue;
            }
            s.entered = true;
            let owner = s.resource.client().map(|c| c.id());
            for o in self.outputs.iter().filter(|o| o.client().map(|c| c.id()) == owner) {
                s.resource.enter(o);
            }
        }
    }
}

impl GlobalDispatch<wl_output::WlOutput, ()> for State {
    fn bind(
        state: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<wl_output::WlOutput>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        let output = data_init.init(resource, ());
        let s = state.screen;
        output.geometry(
            0,
            0,
            0,
            0,
            wl_output::Subpixel::Unknown,
            "Apple".into(),
            "Mac display".into(),
            wl_output::Transform::Normal,
        );
        let hz = (1000.0 / s.period.as_secs_f64()).round() as i32;
        output.mode(
            wl_output::Mode::Current | wl_output::Mode::Preferred,
            s.width * s.scale,
            s.height * s.scale,
            hz,
        );
        if output.version() >= 2 {
            output.scale(s.scale);
        }
        if output.version() >= 4 {
            output.name("fwe-0".into());
            output.description("The Mac's main display".into());
        }
        if output.version() >= 2 {
            output.done();
        }
        // The client's surfaces on the screen already are on it.
        let owner = output.client().map(|c| c.id());
        for s in state.surfaces.values().filter(|s| s.entered) {
            if s.resource.client().map(|c| c.id()) == owner {
                s.resource.enter(&output);
            }
        }
        state.outputs.push(output);
    }
}

impl Dispatch<wl_output::WlOutput, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &wl_output::WlOutput,
        _: wl_output::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
    }

    fn destroyed(state: &mut Self, _: ClientId, output: &wl_output::WlOutput, _: &()) {
        state.outputs.retain(|o| o != output);
    }
}

impl GlobalDispatch<zxdg_output_manager_v1::ZxdgOutputManagerV1, ()> for State {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<zxdg_output_manager_v1::ZxdgOutputManagerV1>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl Dispatch<zxdg_output_manager_v1::ZxdgOutputManagerV1, ()> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &zxdg_output_manager_v1::ZxdgOutputManagerV1,
        request: zxdg_output_manager_v1::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        if let zxdg_output_manager_v1::Request::GetXdgOutput { id, output } = request {
            let xdg = data_init.init(id, ());
            let s = state.screen;
            xdg.logical_position(0, 0);
            xdg.logical_size(s.width, s.height);
            if xdg.version() >= 2 {
                xdg.name("fwe-0".into());
                xdg.description("The Mac's main display".into());
            }
            if xdg.version() >= 3 {
                // `wl_output.done` ends the batch.
                if output.version() >= 2 {
                    output.done();
                }
            } else {
                xdg.done();
            }
        }
    }
}

impl Dispatch<zxdg_output_v1::ZxdgOutputV1, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &zxdg_output_v1::ZxdgOutputV1,
        _: zxdg_output_v1::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
    }
}
