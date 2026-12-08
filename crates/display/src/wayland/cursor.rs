//! The pointer's cursor: a program's cursor surface (`wl_pointer`'s
//! `set_cursor`) or a shape it names (`cursor-shape`), set by the program
//! whose surface the pointer is over, and shown by the window side as the
//! Mac's cursor ([`ToUi::Cursor`]). As the pointer enters a surface the
//! cursor is the default one until its program sets one.

use super::{Contents, State, ToUi, surface::Role};
use wayland_protocols::wp::cursor_shape::v1::server::{
    wp_cursor_shape_device_v1, wp_cursor_shape_manager_v1,
};
use wayland_server::backend::{ClientId, ObjectId};
use wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource, WEnum,
};

pub(super) fn globals(dh: &DisplayHandle) {
    dh.create_global::<State, wp_cursor_shape_manager_v1::WpCursorShapeManagerV1, ()>(2, ());
}

/// The pointer's cursor.
#[derive(Debug, Clone)]
pub enum Cursor {
    Hidden,
    /// A cursor by its CSS name (`default`, `text`, `pointer`, ...).
    Named(&'static str),
    /// An image: `scale` pixels a point, its hotspot in points.
    Image {
        contents: Contents,
        scale: i32,
        hotspot: (f64, f64),
    },
}

/// `cursor-shape`'s shapes, from 1, by their CSS names.
const SHAPES: [&str; 36] = [
    "default",
    "context-menu",
    "help",
    "pointer",
    "progress",
    "wait",
    "cell",
    "crosshair",
    "text",
    "vertical-text",
    "alias",
    "copy",
    "move",
    "no-drop",
    "not-allowed",
    "grab",
    "grabbing",
    "e-resize",
    "n-resize",
    "ne-resize",
    "nw-resize",
    "s-resize",
    "se-resize",
    "sw-resize",
    "w-resize",
    "ew-resize",
    "ns-resize",
    "nesw-resize",
    "nwse-resize",
    "col-resize",
    "row-resize",
    "all-scroll",
    "zoom-in",
    "zoom-out",
    "dnd-ask",
    "all-resize",
];

impl State {
    /// Whether `client`'s surface is the one the pointer is over.
    fn has_pointer(&self, client: Option<ClientId>) -> bool {
        let over = self.pointer_in.as_ref().and_then(|(id, _)| self.surfaces.get(id));
        client.is_some() && over.and_then(|s| s.resource.client()).map(|c| c.id()) == client
    }

    /// The pointer entered a surface: the default cursor, until its program
    /// sets one.
    pub(super) fn cursor_reset(&mut self) {
        self.cursor = None;
        self.send(ToUi::Cursor { cursor: Cursor::Named("default") });
    }

    /// `client` sets the cursor to `surface` with its hotspot, or hides it.
    pub(super) fn set_cursor(
        &mut self,
        client: Option<ClientId>,
        surface: Option<(ObjectId, (i32, i32))>,
    ) {
        if !self.has_pointer(client) {
            return;
        }
        let Some((id, hotspot)) = surface else {
            self.cursor = None;
            self.send(ToUi::Cursor { cursor: Cursor::Hidden });
            return;
        };
        let Some(s) = self.surfaces.get_mut(&id) else { return };
        if !matches!(s.role, Role::None | Role::Cursor) {
            s.resource.post_error(
                wayland_server::protocol::wl_pointer::Error::Role as u32,
                "the surface has another role",
            );
            return;
        }
        s.role = Role::Cursor;
        self.cursor = Some((id.clone(), hotspot));
        self.cursor_committed(&id);
    }

    /// Cursor surface `id` committed: its image, if it is the cursor.
    pub(super) fn cursor_committed(&mut self, id: &ObjectId) {
        let Some((cursor, (hx, hy))) = &self.cursor else { return };
        if cursor != id {
            return;
        }
        let Some(s) = self.surfaces.get(id) else { return };
        let Some(contents) = s.contents.clone() else { return };
        let cursor = Cursor::Image {
            contents,
            scale: s.scale.max(1),
            hotspot: (f64::from(*hx), f64::from(*hy)),
        };
        self.send(ToUi::Cursor { cursor });
    }

    /// The cursor surface `id` is gone.
    pub(super) fn cursor_gone(&mut self, id: &ObjectId) {
        if self.cursor.as_ref().is_some_and(|(c, _)| c == id) {
            self.cursor = None;
            self.send(ToUi::Cursor { cursor: Cursor::Hidden });
        }
    }
}

impl GlobalDispatch<wp_cursor_shape_manager_v1::WpCursorShapeManagerV1, ()> for State {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<wp_cursor_shape_manager_v1::WpCursorShapeManagerV1>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl Dispatch<wp_cursor_shape_manager_v1::WpCursorShapeManagerV1, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &wp_cursor_shape_manager_v1::WpCursorShapeManagerV1,
        request: wp_cursor_shape_manager_v1::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            wp_cursor_shape_manager_v1::Request::GetPointer { cursor_shape_device, .. }
            | wp_cursor_shape_manager_v1::Request::GetTabletToolV2 {
                cursor_shape_device, ..
            } => {
                data_init.init(cursor_shape_device, ());
            }
            _ => {}
        }
    }
}

impl Dispatch<wp_cursor_shape_device_v1::WpCursorShapeDeviceV1, ()> for State {
    fn request(
        state: &mut Self,
        client: &Client,
        device: &wp_cursor_shape_device_v1::WpCursorShapeDeviceV1,
        request: wp_cursor_shape_device_v1::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if let wp_cursor_shape_device_v1::Request::SetShape { shape, .. } = request {
            let n = match shape {
                WEnum::Value(s) => u32::from(s),
                WEnum::Unknown(n) => n,
            };
            let Some(name) = n.checked_sub(1).and_then(|i| SHAPES.get(i as usize)) else {
                device.post_error(wp_cursor_shape_device_v1::Error::InvalidShape, "no such shape");
                return;
            };
            if state.has_pointer(Some(client.id())) {
                state.cursor = None;
                state.send(ToUi::Cursor { cursor: Cursor::Named(name) });
            }
        }
    }
}
