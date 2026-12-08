//! Surfaces: `wl_compositor`, `wl_surface`, `wl_region`, `wl_callback`,
//! `wl_subcompositor` and `wp_viewporter`.
//!
//! A surface's requests change its pending state, which its commit makes
//! current: a synchronized subsurface's (one that is, or whose parent is,
//! in synchronized mode) goes to its cache instead, made current with its
//! parent's commit. Subsurfaces' positions change with their parent's
//! commit. A window's layers are its root surface and its subsurfaces,
//! under and over their parents in their order ([`State::layers`]).

use super::{Contents, Layer, State, SurfaceId, ToUi, WindowId, shm};
use std::sync::Mutex;
use wayland_protocols::wp::viewporter::server::{wp_viewport, wp_viewporter};
use wayland_server::backend::{ClientId, ObjectId};
use wayland_server::protocol::{
    wl_buffer, wl_callback, wl_compositor, wl_region, wl_subcompositor, wl_subsurface, wl_surface,
};
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource};

pub(super) fn globals(dh: &DisplayHandle) {
    dh.create_global::<State, wl_compositor::WlCompositor, ()>(6, ());
    dh.create_global::<State, wl_subcompositor::WlSubcompositor, ()>(1, ());
    dh.create_global::<State, wp_viewporter::WpViewporter, ()>(1, ());
}

/// What a surface is.
pub(super) enum Role {
    None,
    /// A window's root: a toplevel's or a popup's.
    Window(WindowId),
    Subsurface(Sub),
    /// The pointer's image.
    Cursor,
}

/// A subsurface: its parent, and its place in it.
pub(super) struct Sub {
    pub(super) parent: ObjectId,
    x: i32,
    y: i32,
    /// A place set, taken as the parent commits.
    moved: Option<(i32, i32)>,
    sync: bool,
}

/// A region: rectangles added and taken away, in order.
#[derive(Default, Clone, Debug)]
pub(super) struct Region(Vec<(bool, [i32; 4])>);

impl Region {
    fn contains(&self, x: f64, y: f64) -> bool {
        let mut inside = false;
        for (add, [rx, ry, rw, rh]) in &self.0 {
            let within = x >= f64::from(*rx)
                && y >= f64::from(*ry)
                && x < f64::from(*rx) + f64::from(*rw)
                && y < f64::from(*ry) + f64::from(*rh);
            if within {
                inside = *add;
            }
        }
        inside
    }
}

/// A surface's state to be made current: each part set since the last
/// commit.
#[derive(Default)]
struct Pending {
    buffer: Option<Option<wl_buffer::WlBuffer>>,
    scale: Option<i32>,
    frames: Vec<wl_callback::WlCallback>,
    input: Option<Option<Region>>,
    source: Option<Option<[f64; 4]>>,
    destination: Option<Option<(i32, i32)>>,
}

impl Pending {
    /// `newer` over this.
    fn merge(&mut self, newer: Pending) {
        if let Some(b) = newer.buffer
            && let Some(Some(old)) = self.buffer.replace(b)
        {
            // Replaced before it was ever shown: the client's again.
            old.release();
        }
        self.scale = newer.scale.or(self.scale);
        self.frames.extend(newer.frames);
        if newer.input.is_some() {
            self.input = newer.input;
        }
        if newer.source.is_some() {
            self.source = newer.source;
        }
        if newer.destination.is_some() {
            self.destination = newer.destination;
        }
    }
}

/// A surface.
pub(super) struct Surface {
    pub(super) id: SurfaceId,
    pub(super) resource: wl_surface::WlSurface,
    pending: Pending,
    cached: Option<Pending>,
    pub(super) role: Role,
    /// Its subsurfaces under it and over it, bottom first.
    below: Vec<ObjectId>,
    above: Vec<ObjectId>,
    /// Frame callbacks committed, done at the next refresh, each with
    /// when it was committed ([`super::Pacing`]).
    pub(super) frames: Vec<(wl_callback::WlCallback, std::time::Instant)>,
    /// What it shows (copied from the buffer last committed).
    pub(super) contents: Option<Contents>,
    pub(super) scale: i32,
    input: Option<Region>,
    source: Option<[f64; 4]>,
    destination: Option<(i32, i32)>,
    /// Told it is on the screen (`wl_surface.enter`).
    pub(super) entered: bool,
}

impl Surface {
    /// Its size in points (logical units), if it shows anything.
    pub(super) fn size(&self) -> Option<(f64, f64)> {
        let c = self.contents.as_ref()?;
        Some(match (self.destination, self.source) {
            (Some((w, h)), _) => (f64::from(w), f64::from(h)),
            (None, Some([_, _, w, h])) => (w, h),
            (None, None) => {
                let scale = f64::from(self.scale.max(1));
                (f64::from(c.width) / scale, f64::from(c.height) / scale)
            }
        })
    }

    /// Whether point (`x`, `y`) of it takes input.
    pub(super) fn takes_input(&self, x: f64, y: f64) -> bool {
        let Some((w, h)) = self.size() else { return false };
        x >= 0.0
            && y >= 0.0
            && x < w
            && y < h
            && self.input.as_ref().is_none_or(|r| r.contains(x, y))
    }

    /// The crop of its contents to show, in their pixels.
    fn crop(&self) -> Option<[f64; 4]> {
        let scale = f64::from(self.scale.max(1));
        self.source.map(|[x, y, w, h]| [x * scale, y * scale, w * scale, h * scale])
    }
}

impl State {
    /// A new surface for `resource`.
    fn surface_made(&mut self, resource: wl_surface::WlSurface) {
        let id = self.next_surface;
        self.next_surface += 1;
        if resource.version() >= 6 {
            resource.preferred_buffer_scale(self.screen.scale);
        }
        self.surfaces.insert(
            resource.id(),
            Surface {
                id,
                resource,
                pending: Pending::default(),
                cached: None,
                role: Role::None,
                below: Vec::new(),
                above: Vec::new(),
                frames: Vec::new(),
                contents: None,
                scale: 1,
                input: None,
                source: None,
                destination: None,
                entered: false,
            },
        );
    }

    /// Whether surface `id` is a synchronized subsurface: it, or a parent
    /// of it, is in synchronized mode.
    fn synced(&self, id: &ObjectId) -> bool {
        let mut at = id.clone();
        for _ in 0..64 {
            match self.surfaces.get(&at).map(|s| &s.role) {
                Some(Role::Subsurface(sub)) if sub.sync => return true,
                Some(Role::Subsurface(sub)) => at = sub.parent.clone(),
                _ => return false,
            }
        }
        false
    }

    /// Surface `id`'s commit.
    fn commit(&mut self, id: &ObjectId) {
        let synced = self.synced(id);
        let Some(s) = self.surfaces.get_mut(id) else { return };
        let pending = std::mem::take(&mut s.pending);
        if synced {
            s.cached.get_or_insert_with(Pending::default).merge(pending);
            return;
        }
        let mut state = s.cached.take().unwrap_or_default();
        state.merge(pending);
        self.apply(id, state);
        self.apply_children(id);
        if let Some(window) = self.window_of(id.clone()) {
            self.relayout(window);
        }
    }

    /// Make `state` surface `id`'s current state.
    fn apply(&mut self, id: &ObjectId, state: Pending) {
        let Some(s) = self.surfaces.get_mut(id) else { return };
        if let Some(buffer) = state.buffer {
            s.contents = buffer.as_ref().and_then(shm::contents_of);
            if let Some(b) = buffer {
                // Copied: the client's again.
                b.release();
            }
            if let Some(contents) = s.contents.clone() {
                let surface = s.id;
                let _ = self.to_ui.send(ToUi::Contents { surface, contents });
            }
        }
        let Some(s) = self.surfaces.get_mut(id) else { return };
        if let Some(scale) = state.scale {
            s.scale = scale;
        }
        if let Some(input) = state.input {
            s.input = input;
        }
        if let Some(source) = state.source {
            s.source = source;
        }
        if let Some(destination) = state.destination {
            s.destination = destination;
        }
        let cursor = matches!(s.role, Role::Cursor);
        if !state.frames.is_empty() {
            let now = std::time::Instant::now();
            s.frames.extend(state.frames.into_iter().map(|f| (f, now)));
            self.frames_wait();
        }
        if cursor {
            self.cursor_committed(id);
        }
    }

    /// As surface `id` commits: its subsurfaces take the places set, and
    /// the synchronized ones their cached state, theirs in turn.
    fn apply_children(&mut self, id: &ObjectId) {
        let Some(s) = self.surfaces.get(id) else { return };
        let children: Vec<ObjectId> = s.below.iter().chain(&s.above).cloned().collect();
        for child in children {
            let Some(c) = self.surfaces.get_mut(&child) else { continue };
            let Role::Subsurface(sub) = &mut c.role else { continue };
            if let Some((x, y)) = sub.moved.take() {
                (sub.x, sub.y) = (x, y);
            }
            if let Some(cached) = c.cached.take() {
                self.apply(&child, cached);
                self.apply_children(&child);
            }
        }
    }

    /// The layers of surface `id` and its subsurfaces, with `id` at
    /// (`x`, `y`) in the window, bottom first, each with its surface.
    pub(super) fn layers(&self, id: &ObjectId, x: f64, y: f64, out: &mut Vec<(ObjectId, Layer)>) {
        let Some(s) = self.surfaces.get(id) else { return };
        let Some((width, height)) = s.size() else { return };
        let child_at = |child: &ObjectId| -> Option<(f64, f64)> {
            match &self.surfaces.get(child)?.role {
                Role::Subsurface(sub) => Some((x + f64::from(sub.x), y + f64::from(sub.y))),
                _ => None,
            }
        };
        for child in &s.below {
            if let Some((cx, cy)) = child_at(child) {
                self.layers(child, cx, cy, out);
            }
        }
        let layer = Layer { surface: s.id, x, y, width, height, source: s.crop() };
        out.push((id.clone(), layer));
        for child in &s.above {
            if let Some((cx, cy)) = child_at(child) {
                self.layers(child, cx, cy, out);
            }
        }
    }

    /// Surface `id` is gone.
    fn surface_gone(&mut self, id: &ObjectId) {
        let Some(s) = self.surfaces.remove(id) else { return };
        if let Role::Subsurface(sub) = &s.role
            && let Some(p) = self.surfaces.get_mut(&sub.parent)
        {
            p.below.retain(|c| c != id);
            p.above.retain(|c| c != id);
        }
        if self.pointer_in.as_ref().is_some_and(|(p, _)| p == id) {
            self.pointer_in = None;
        }
        self.cursor_gone(id);
        self.send(ToUi::Forget { surface: s.id });
        if let Role::Subsurface(sub) = &s.role
            && let Some(window) = self.window_of(sub.parent.clone())
        {
            self.relayout(window);
        }
    }
}

// --- wl_compositor, wl_surface, wl_region, wl_callback

impl GlobalDispatch<wl_compositor::WlCompositor, ()> for State {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<wl_compositor::WlCompositor>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl Dispatch<wl_compositor::WlCompositor, ()> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &wl_compositor::WlCompositor,
        request: wl_compositor::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            wl_compositor::Request::CreateSurface { id } => {
                let surface = data_init.init(id, ());
                state.surface_made(surface);
            }
            wl_compositor::Request::CreateRegion { id } => {
                data_init.init(id, Mutex::new(Region::default()));
            }
            _ => {}
        }
    }
}

impl Dispatch<wl_surface::WlSurface, ()> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        surface: &wl_surface::WlSurface,
        request: wl_surface::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        let id = surface.id();
        match request {
            wl_surface::Request::Commit => {
                state.commit(&id);
                return;
            }
            wl_surface::Request::Frame { callback } => {
                let cb = data_init.init(callback, ());
                if let Some(s) = state.surfaces.get_mut(&id) {
                    s.pending.frames.push(cb);
                }
                return;
            }
            _ => {}
        }
        let Some(s) = state.surfaces.get_mut(&id) else { return };
        match request {
            wl_surface::Request::Attach { buffer, .. } => {
                if let Some(Some(old)) = s.pending.buffer.replace(buffer) {
                    old.release();
                }
            }
            wl_surface::Request::SetBufferScale { scale } if scale >= 1 => {
                s.pending.scale = Some(scale);
            }
            wl_surface::Request::SetBufferScale { .. } => {
                surface.post_error(wl_surface::Error::InvalidScale, "a scale under 1");
            }
            wl_surface::Request::SetInputRegion { region } => {
                let region =
                    region.and_then(|r| r.data::<Mutex<Region>>()?.lock().ok()?.clone().into());
                s.pending.input = Some(region);
            }
            _ => {}
        }
    }

    fn destroyed(state: &mut Self, _: ClientId, surface: &wl_surface::WlSurface, _: &()) {
        state.surface_gone(&surface.id());
    }
}

impl Dispatch<wl_region::WlRegion, Mutex<Region>> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &wl_region::WlRegion,
        request: wl_region::Request,
        region: &Mutex<Region>,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        let Ok(mut r) = region.lock() else { return };
        match request {
            wl_region::Request::Add { x, y, width, height } => {
                r.0.push((true, [x, y, width, height]))
            }
            wl_region::Request::Subtract { x, y, width, height } => {
                r.0.push((false, [x, y, width, height]))
            }
            _ => {}
        }
    }
}

impl Dispatch<wl_callback::WlCallback, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &wl_callback::WlCallback,
        _: wl_callback::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
    }
}

// --- wl_subcompositor, wl_subsurface

impl GlobalDispatch<wl_subcompositor::WlSubcompositor, ()> for State {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<wl_subcompositor::WlSubcompositor>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl Dispatch<wl_subcompositor::WlSubcompositor, ()> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        resource: &wl_subcompositor::WlSubcompositor,
        request: wl_subcompositor::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        if let wl_subcompositor::Request::GetSubsurface { id, surface, parent } = request {
            let (child, parent) = (surface.id(), parent.id());
            let free = state.surfaces.get(&child).is_some_and(|s| matches!(s.role, Role::None));
            if !free || child == parent || !state.surfaces.contains_key(&parent) {
                resource
                    .post_error(wl_subcompositor::Error::BadSurface, "not a surface to subsurface");
                return;
            }
            data_init.init(id, child.clone());
            if let Some(s) = state.surfaces.get_mut(&child) {
                s.role = Role::Subsurface(Sub {
                    parent: parent.clone(),
                    x: 0,
                    y: 0,
                    moved: None,
                    sync: true,
                });
            }
            if let Some(p) = state.surfaces.get_mut(&parent) {
                p.above.push(child);
            }
        }
    }
}

impl Dispatch<wl_subsurface::WlSubsurface, ObjectId> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &wl_subsurface::WlSubsurface,
        request: wl_subsurface::Request,
        child: &ObjectId,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        let Some(Role::Subsurface(sub)) = state.surfaces.get_mut(child).map(|s| &mut s.role) else {
            return;
        };
        let parent = sub.parent.clone();
        match request {
            wl_subsurface::Request::SetPosition { x, y } => sub.moved = Some((x, y)),
            wl_subsurface::Request::SetSync => sub.sync = true,
            wl_subsurface::Request::SetDesync => {
                sub.sync = false;
                // Its cache, if it is no longer synchronized, is applied now.
                if !state.synced(child)
                    && let Some(cached) =
                        state.surfaces.get_mut(child).and_then(|s| s.cached.take())
                {
                    state.apply(child, cached);
                    if let Some(window) = state.window_of(child.clone()) {
                        state.relayout(window);
                    }
                }
            }
            wl_subsurface::Request::PlaceAbove { sibling } => {
                state.restack(&parent, child, &sibling.id(), true)
            }
            wl_subsurface::Request::PlaceBelow { sibling } => {
                state.restack(&parent, child, &sibling.id(), false)
            }
            _ => {}
        }
    }

    fn destroyed(state: &mut Self, _: ClientId, _: &wl_subsurface::WlSubsurface, child: &ObjectId) {
        let Some(s) = state.surfaces.get_mut(child) else { return };
        let Role::Subsurface(sub) = std::mem::replace(&mut s.role, Role::None) else { return };
        if let Some(p) = state.surfaces.get_mut(&sub.parent) {
            p.below.retain(|c| c != child);
            p.above.retain(|c| c != child);
        }
        if let Some(window) = state.window_of(sub.parent) {
            state.relayout(window);
        }
    }
}

impl State {
    /// Place subsurface `child` of `parent` just above (`above`) or below
    /// `sibling`: another subsurface of `parent`'s, or `parent` itself.
    fn restack(&mut self, parent: &ObjectId, child: &ObjectId, sibling: &ObjectId, above: bool) {
        let Some(p) = self.surfaces.get_mut(parent) else { return };
        p.below.retain(|c| c != child);
        p.above.retain(|c| c != child);
        if sibling == parent {
            if above {
                p.above.insert(0, child.clone());
            } else {
                p.below.push(child.clone());
            }
            return;
        }
        for list in [&mut p.below, &mut p.above] {
            if let Some(i) = list.iter().position(|c| c == sibling) {
                list.insert(if above { i + 1 } else { i }, child.clone());
                return;
            }
        }
        // Not a sibling: on top, as it was made.
        p.above.push(child.clone());
    }
}

// --- wp_viewporter, wp_viewport

impl GlobalDispatch<wp_viewporter::WpViewporter, ()> for State {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<wp_viewporter::WpViewporter>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl Dispatch<wp_viewporter::WpViewporter, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &wp_viewporter::WpViewporter,
        request: wp_viewporter::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        if let wp_viewporter::Request::GetViewport { id, surface } = request {
            data_init.init(id, surface.id());
        }
    }
}

impl Dispatch<wp_viewport::WpViewport, ObjectId> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        viewport: &wp_viewport::WpViewport,
        request: wp_viewport::Request,
        surface: &ObjectId,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        let Some(s) = state.surfaces.get_mut(surface) else { return };
        match request {
            wp_viewport::Request::SetSource { x, y, width, height } => {
                if [x, y, width, height] == [-1.0; 4] {
                    s.pending.source = Some(None);
                } else if x < 0.0 || y < 0.0 || width <= 0.0 || height <= 0.0 {
                    viewport.post_error(wp_viewport::Error::BadValue, "a source rectangle outside");
                } else {
                    s.pending.source = Some(Some([x, y, width, height]));
                }
            }
            wp_viewport::Request::SetDestination { width, height } => {
                if (width, height) == (-1, -1) {
                    s.pending.destination = Some(None);
                } else if width <= 0 || height <= 0 {
                    viewport.post_error(wp_viewport::Error::BadValue, "a destination of no size");
                } else {
                    s.pending.destination = Some(Some((width, height)));
                }
            }
            _ => {}
        }
    }

    fn destroyed(state: &mut Self, _: ClientId, _: &wp_viewport::WpViewport, surface: &ObjectId) {
        if let Some(s) = state.surfaces.get_mut(surface) {
            s.pending.source = Some(None);
            s.pending.destination = Some(None);
        }
    }
}
