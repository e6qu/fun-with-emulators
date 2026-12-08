//! The shell: `xdg_wm_base`, `xdg_surface`, `xdg_toplevel`, `xdg_popup`
//! and `xdg_positioner`, and `xdg-decoration`.
//!
//! A window shows once its program has acknowledged a configure and its
//! root surface has contents. Its size is its window geometry's, which the
//! program sets (a toolkit that draws its own decorations draws shadows
//! outside it) or else its root surface's. A toplevel is decorated by the
//! Mac where the program asks for `xdg-decoration`'s server-side mode
//! (the compositor's preference), and draws its own otherwise. A popup's
//! place in its parent's window geometry is its positioner's: the anchor
//! rectangle's point the anchor names, moved by the offset, with the popup
//! on the side the gravity names.

use super::{Layer, Limits, State, ToUi, WindowId, surface::Role, xwm::Request as XRequest};
use std::sync::Mutex;
use wayland_protocols::xdg::decoration::zv1::server::{
    zxdg_decoration_manager_v1, zxdg_toplevel_decoration_v1,
};
use wayland_protocols::xdg::shell::server::{
    xdg_popup, xdg_positioner, xdg_surface, xdg_toplevel, xdg_wm_base,
};
use wayland_server::backend::{ClientId, ObjectId};
use wayland_server::protocol::wl_surface;
use wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource, WEnum,
};

pub(super) fn globals(dh: &DisplayHandle) {
    dh.create_global::<State, xdg_wm_base::XdgWmBase, ()>(6, ());
    dh.create_global::<State, zxdg_decoration_manager_v1::ZxdgDecorationManagerV1, ()>(1, ());
}

/// What kind of window.
enum Kind {
    Toplevel {
        toplevel: xdg_toplevel::XdgToplevel,
        decoration: Option<zxdg_toplevel_decoration_v1::ZxdgToplevelDecorationV1>,
    },
    Popup {
        popup: xdg_popup::XdgPopup,
        parent: WindowId,
        /// Its place in its parent's window geometry.
        x: f64,
        y: f64,
        grab: bool,
    },
    /// An X window of Xwayland's ([`super::xwm`]): a toplevel, or one over
    /// another (a menu, a tooltip: an override-redirect window) at (x, y)
    /// in it.
    X { xid: u32, over: Option<(WindowId, f64, f64)> },
}

/// A window: a toplevel, a popup, or an X window.
pub(super) struct Window {
    root: ObjectId,
    xdg_surface: Option<xdg_surface::XdgSurface>,
    kind: Kind,
    pub(super) title: String,
    /// What names its program: a toplevel's app id, an X window's class.
    pub(super) class: String,
    geometry: Option<[i32; 4]>,
    pending_geometry: Option<[i32; 4]>,
    limits: Limits,
    pending_limits: Option<Limits>,
    /// Shown by the window side (made), and on the screen.
    pub(super) opened: bool,
    pub(super) shown: bool,
    /// A configure acknowledged.
    acked: bool,
    /// Its size in points, and its layers.
    pub(super) size: (f64, f64),
    pub(super) layers: Vec<(ObjectId, Layer)>,
    decorated: bool,
    activated: bool,
    maximized: bool,
    fullscreen: bool,
    /// The size asked of the program (0: its own choice).
    asked: (i32, i32),
}

impl Window {
    pub(super) fn toplevel(&self) -> Option<&xdg_toplevel::XdgToplevel> {
        match &self.kind {
            Kind::Toplevel { toplevel, .. } => Some(toplevel),
            Kind::Popup { .. } | Kind::X { .. } => None,
        }
    }

    /// Its X window, for one of Xwayland's.
    pub(super) fn xid(&self) -> Option<u32> {
        match &self.kind {
            Kind::X { xid, .. } => Some(*xid),
            Kind::Toplevel { .. } | Kind::Popup { .. } => None,
        }
    }

    fn parent(&self) -> Option<WindowId> {
        match &self.kind {
            Kind::Popup { parent, .. } => Some(*parent),
            Kind::X { over, .. } => over.map(|(p, _, _)| p),
            Kind::Toplevel { .. } => None,
        }
    }
}

/// A positioner's terms.
#[derive(Default, Clone, Copy)]
struct Positioner {
    size: (i32, i32),
    anchor_rect: [i32; 4],
    anchor: u32,
    gravity: u32,
    offset: (i32, i32),
}

impl Positioner {
    /// The popup's place (its top left) in its parent's window geometry.
    fn place(&self) -> (i32, i32) {
        use xdg_positioner::{Anchor, Gravity};
        let [ax, ay, aw, ah] = self.anchor_rect;
        let (w, h) = self.size;
        let anchor = Anchor::try_from(self.anchor).unwrap_or(Anchor::None);
        let (x, y) = match anchor {
            Anchor::Top => (ax + aw / 2, ay),
            Anchor::Bottom => (ax + aw / 2, ay + ah),
            Anchor::Left => (ax, ay + ah / 2),
            Anchor::Right => (ax + aw, ay + ah / 2),
            Anchor::TopLeft => (ax, ay),
            Anchor::BottomLeft => (ax, ay + ah),
            Anchor::TopRight => (ax + aw, ay),
            Anchor::BottomRight => (ax + aw, ay + ah),
            _ => (ax + aw / 2, ay + ah / 2),
        };
        let gravity = Gravity::try_from(self.gravity).unwrap_or(Gravity::None);
        let (dx, dy) = match gravity {
            Gravity::Top => (-w / 2, -h),
            Gravity::Bottom => (-w / 2, 0),
            Gravity::Left => (-w, -h / 2),
            Gravity::Right => (0, -h / 2),
            Gravity::TopLeft => (-w, -h),
            Gravity::BottomLeft => (-w, 0),
            Gravity::TopRight => (0, -h),
            Gravity::BottomRight => (0, 0),
            _ => (-w / 2, -h / 2),
        };
        (x + dx + self.offset.0, y + dy + self.offset.1)
    }
}

impl State {
    /// Window `window`'s layers and size, as its surfaces now are: shown
    /// once it can be, and its window told what changed.
    pub(super) fn relayout(&mut self, window: WindowId) {
        let Some(w) = self.windows.get_mut(&window) else { return };
        if let Some(g) = w.pending_geometry.take() {
            w.geometry = Some(g);
        }
        if let Some(l) = w.pending_limits.take()
            && l != w.limits
        {
            w.limits = l;
            if w.opened {
                let _ = self.to_ui.send(ToUi::Limits { window, limits: l });
            }
        }
        let root = w.root.clone();
        let Some(root_size) = self.surfaces.get(&root).and_then(|s| s.size()) else {
            // Unmapped (its contents taken away): no window until it has
            // contents again.
            if let Some(w) = self.windows.get_mut(&window)
                && w.opened
            {
                w.opened = false;
                w.layers.clear();
                let _ = self.to_ui.send(ToUi::Close { window });
            }
            return;
        };
        let Some(w) = self.windows.get(&window) else { return };
        let [gx, gy, gw, gh] = w.geometry.unwrap_or([0, 0, root_size.0 as i32, root_size.1 as i32]);
        let mut layers = Vec::new();
        self.layers(&root, -f64::from(gx), -f64::from(gy), &mut layers);
        let size = (f64::from(gw), f64::from(gh));
        let parent_ready =
            w.parent().is_none_or(|p| self.windows.get(&p).is_some_and(|p| p.opened));
        let Some(w) = self.windows.get_mut(&window) else { return };
        if !w.acked || !parent_ready {
            return;
        }
        let changed = !w.opened || w.size != size || w.layers != layers;
        if !w.opened {
            w.opened = true;
            let popup = match &w.kind {
                Kind::Popup { parent, x, y, .. } => Some((*parent, *x, *y)),
                Kind::X { over, .. } => *over,
                Kind::Toplevel { .. } => None,
            };
            let _ = self.to_ui.send(ToUi::Open {
                window,
                title: w.title.clone(),
                decorated: w.decorated,
                popup,
                width: size.0,
                height: size.1,
                limits: w.limits,
            });
        }
        let ids: Vec<ObjectId> = layers.iter().map(|(id, _)| id.clone()).collect();
        if changed {
            w.size = size;
            w.layers = layers;
            let plain = w.layers.iter().map(|(_, l)| l.clone()).collect();
            let _ = self.to_ui.send(ToUi::Layers {
                window,
                width: size.0,
                height: size.1,
                layers: plain,
            });
        }
        self.enter(&ids);
    }

    /// Send toplevel `window` a configure of its states and the size asked.
    pub(super) fn configure(&mut self, window: WindowId) {
        let serial = self.next_serial();
        let Some(w) = self.windows.get(&window) else { return };
        let Some(toplevel) = w.toplevel() else { return };
        let mut states = Vec::new();
        for (on, s) in [
            (w.activated, xdg_toplevel::State::Activated),
            (w.maximized, xdg_toplevel::State::Maximized),
            (w.fullscreen, xdg_toplevel::State::Fullscreen),
        ] {
            if on {
                states.extend((s as u32).to_ne_bytes());
            }
        }
        toplevel.configure(w.asked.0, w.asked.1, states);
        if let Some(x) = &w.xdg_surface {
            x.configure(serial);
        }
    }

    /// The user resized window `window`, to `width`×`height` points.
    pub(super) fn resized(&mut self, window: WindowId, width: f64, height: f64) {
        let Some(w) = self.windows.get_mut(&window) else { return };
        let (width, height) = (width.round() as i32, height.round() as i32);
        if let Some(xid) = w.xid() {
            self.x_requests.push(XRequest::Size { xid, width, height });
            return;
        }
        if w.toplevel().is_none() {
            return;
        }
        w.asked = (width, height);
        self.configure(window);
    }

    /// Window `window`'s maximized and full-screen states, as the Mac has
    /// them.
    pub(super) fn states(&mut self, window: WindowId, maximized: bool, fullscreen: bool) {
        let Some(w) = self.windows.get_mut(&window) else { return };
        (w.maximized, w.fullscreen) = (maximized, fullscreen);
        if let Some(xid) = w.xid() {
            self.x_requests.push(XRequest::States { xid, maximized, fullscreen });
        }
        self.configure(window);
    }

    /// Window `window` has the keyboard, or no longer: its program's
    /// surface for keys (its root, or the topmost popup over it that took
    /// the keyboard) is told. One window has it, as the Mac has one key
    /// window: the one that had it is no longer active (an X window's
    /// input focus leaves it), so one made active again asks for X's focus
    /// anew.
    pub(super) fn focus(&mut self, window: WindowId, focused: bool) {
        let top = self.toplevel_of(window);
        if focused {
            // A window the Mac made key as its program closed it has none.
            let Some(target) = self.keyboard_target(top) else { return };
            if let Some((had, _)) = self.keyboard_in.clone()
                && had != top
            {
                self.focus(had, false);
            }
            self.keyboard_to(Some((top, target)));
        } else if self.keyboard_in.as_ref().is_some_and(|(w, _)| *w == top) {
            self.keyboard_to(None);
        }
        let x_focus = self.x_focus;
        let Some(w) = self.windows.get_mut(&top) else { return };
        let changed = w.activated != focused;
        w.activated = focused;
        // An X window made active asks for X's focus unless it has it.
        if let Some(xid) = w.xid()
            && (changed || focused && x_focus != Some(xid))
        {
            self.x_requests.push(XRequest::Focus { xid, focused });
        }
        if changed {
            self.configure(top);
        }
    }

    /// X window `xid` of Xwayland's, whose surface is `root`, as a window:
    /// a toplevel (decorated by the Mac or not) or one over window `over`
    /// at a place in it. Shown once its surface has contents.
    pub(super) fn x_window_made(
        &mut self,
        root: &ObjectId,
        xid: u32,
        over: Option<(WindowId, f64, f64)>,
        title: String,
        class: String,
        decorated: bool,
    ) -> Option<WindowId> {
        let window = self.window_made(root, None, Kind::X { xid, over })?;
        if let Some(w) = self.windows.get_mut(&window) {
            (w.title, w.class, w.decorated) = (title, class, decorated);
        }
        self.relayout(window);
        Some(window)
    }

    /// X window `window`'s new title.
    pub(super) fn x_title(&mut self, window: WindowId, title: String) {
        let Some(w) = self.windows.get_mut(&window) else { return };
        w.title = title.clone();
        if w.opened {
            self.send(ToUi::Title { window, title });
        }
    }

    /// Override-redirect X window `window` is now at (`x`, `y`) in window
    /// `parent`.
    pub(super) fn x_over_moved(&mut self, window: WindowId, parent: WindowId, x: f64, y: f64) {
        let Some(w) = self.windows.get_mut(&window) else { return };
        let Kind::X { over, .. } = &mut w.kind else { return };
        if *over == Some((parent, x, y)) {
            return;
        }
        *over = Some((parent, x, y));
        if w.opened {
            self.send(ToUi::Moved { window, x, y });
        }
    }

    /// Whether window `window` is full screen, as the Mac has it.
    pub(super) fn x_fullscreen(&self, window: WindowId) -> bool {
        self.windows.get(&window).is_some_and(|w| w.fullscreen)
    }

    /// X window `window` is gone (unmapped or destroyed).
    pub(super) fn x_window_gone(&mut self, window: WindowId) {
        self.window_gone(window);
    }

    /// The window popup `window` is over.
    pub(super) fn window_parent(&self, window: WindowId) -> Option<WindowId> {
        self.windows.get(&window).and_then(Window::parent)
    }

    /// Whether window `window` is a popup that grabbed input.
    pub(super) fn grabs(&self, window: WindowId) -> bool {
        matches!(
            self.windows.get(&window),
            Some(Window { kind: Kind::Popup { grab: true, .. }, .. })
        )
    }

    /// The toplevel window `window` is, or the popups of which it is in.
    fn toplevel_of(&self, mut window: WindowId) -> WindowId {
        for _ in 0..64 {
            match self.windows.get(&window).and_then(Window::parent) {
                Some(p) => window = p,
                None => break,
            }
        }
        window
    }

    /// The surface of toplevel `top`'s program that takes keys: the topmost
    /// popup over it that grabbed the keyboard, or its root (none where
    /// `top` is gone).
    fn keyboard_target(&self, top: WindowId) -> Option<ObjectId> {
        let mut target = top;
        loop {
            let child = self.windows.iter().find(|(_, w)| {
                matches!(w.kind, Kind::Popup { parent, grab: true, .. } if parent == target)
            });
            match child {
                Some((id, _)) => target = *id,
                None => break,
            }
        }
        self.windows.get(&target).or_else(|| self.windows.get(&top)).map(|w| w.root.clone())
    }

    /// The user pressed outside popup `window`: it goes, with the popups
    /// over it.
    pub(super) fn dismiss(&mut self, window: WindowId) {
        let children: Vec<WindowId> = self
            .windows
            .iter()
            .filter(|(_, w)| w.parent() == Some(window))
            .map(|(id, _)| *id)
            .collect();
        for child in children {
            self.dismiss(child);
        }
        if let Some(Window { kind: Kind::Popup { popup, .. }, .. }) = self.windows.get(&window) {
            popup.popup_done();
        }
    }

    /// Window `window` is gone (its toplevel or popup destroyed).
    fn window_gone(&mut self, window: WindowId) {
        let Some(w) = self.windows.remove(&window) else { return };
        if let Some(s) = self.surfaces.get_mut(&w.root) {
            s.role = Role::None;
        }
        if w.opened {
            self.send(ToUi::Close { window });
        }
        if self.keyboard_in.as_ref().is_some_and(|(_, s)| *s == w.root) {
            // The keyboard goes back to the toplevel the popup was over.
            let top = self.keyboard_in.as_ref().map(|(t, _)| *t);
            match top.and_then(|t| Some((t, self.keyboard_target(t)?))) {
                Some(to) => self.keyboard_to(Some(to)),
                None => self.keyboard_to(None),
            }
        }
        if self.pointer_in.as_ref().is_some_and(|(_, w)| *w == window) {
            self.pointer_in = None;
        }
    }

    /// A new window of root surface `root`, an xdg surface's (`xdg`) or an
    /// X window's.
    fn window_made(
        &mut self,
        root: &ObjectId,
        xdg: Option<&xdg_surface::XdgSurface>,
        kind: Kind,
    ) -> Option<WindowId> {
        let s = self.surfaces.get_mut(root)?;
        if !matches!(s.role, Role::None) {
            let error = "the surface has a role already";
            match xdg {
                Some(xdg) => xdg.post_error(xdg_wm_base::Error::Role as u32, error),
                None => s.resource.post_error(wl_surface::Error::DefunctRoleObject as u32, error),
            }
            return None;
        }
        let window = self.next_window;
        self.next_window += 1;
        s.role = Role::Window(window);
        self.windows.insert(
            window,
            Window {
                root: root.clone(),
                xdg_surface: xdg.cloned(),
                // (An X window's program has no configure to acknowledge.)
                acked: xdg.is_none(),
                kind,
                title: String::new(),
                class: String::new(),
                geometry: None,
                pending_geometry: None,
                limits: Limits::default(),
                pending_limits: None,
                opened: false,
                shown: false,
                size: (0.0, 0.0),
                layers: Vec::new(),
                decorated: false,
                activated: false,
                maximized: false,
                fullscreen: false,
                asked: (0, 0),
            },
        );
        Some(window)
    }

    /// The window `xdg`'s root surface is.
    fn window_of_xdg(&self, root: &ObjectId) -> Option<WindowId> {
        match self.surfaces.get(root)?.role {
            Role::Window(w) => Some(w),
            _ => None,
        }
    }
}

// --- xdg_wm_base

impl GlobalDispatch<xdg_wm_base::XdgWmBase, ()> for State {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<xdg_wm_base::XdgWmBase>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl Dispatch<xdg_wm_base::XdgWmBase, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &xdg_wm_base::XdgWmBase,
        request: xdg_wm_base::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            xdg_wm_base::Request::GetXdgSurface { id, surface } => {
                data_init.init(id, surface.id());
            }
            xdg_wm_base::Request::CreatePositioner { id } => {
                data_init.init(id, Mutex::new(Positioner::default()));
            }
            _ => {}
        }
    }
}

// --- xdg_surface

impl Dispatch<xdg_surface::XdgSurface, ObjectId> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        xdg: &xdg_surface::XdgSurface,
        request: xdg_surface::Request,
        root: &ObjectId,
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            xdg_surface::Request::GetToplevel { id } => {
                // (The window's id is the toplevel's data, set below.)
                let toplevel = data_init.init(id, Mutex::new(None));
                let kind = Kind::Toplevel { toplevel: toplevel.clone(), decoration: None };
                if let Some(window) = state.window_made(root, Some(xdg), kind) {
                    if let Some(slot) = toplevel.data::<Mutex<Option<WindowId>>>()
                        && let Ok(mut slot) = slot.lock()
                    {
                        *slot = Some(window);
                    }
                    state.configure(window);
                }
            }
            xdg_surface::Request::GetPopup { id, parent, positioner } => {
                let popup = data_init.init(id, Mutex::new(None));
                let parent = parent
                    .and_then(|p| p.data::<ObjectId>().cloned())
                    .and_then(|p| state.window_of_xdg(&p));
                let terms = positioner
                    .data::<Mutex<Positioner>>()
                    .and_then(|p| p.lock().ok().map(|p| *p))
                    .unwrap_or_default();
                let Some(parent) = parent else {
                    popup
                        .post_error(xdg_popup::Error::InvalidGrab as u32, "a popup with no parent");
                    return;
                };
                let (x, y) = terms.place();
                let kind = Kind::Popup {
                    popup: popup.clone(),
                    parent,
                    x: f64::from(x),
                    y: f64::from(y),
                    grab: false,
                };
                if let Some(window) = state.window_made(root, Some(xdg), kind) {
                    if let Some(slot) = popup.data::<Mutex<Option<WindowId>>>()
                        && let Ok(mut slot) = slot.lock()
                    {
                        *slot = Some(window);
                    }
                    popup.configure(x, y, terms.size.0, terms.size.1);
                    let serial = state.next_serial();
                    xdg.configure(serial);
                }
            }
            xdg_surface::Request::SetWindowGeometry { x, y, width, height } => {
                if let Some(window) = state.window_of_xdg(root)
                    && let Some(w) = state.windows.get_mut(&window)
                {
                    if width > 0 && height > 0 {
                        w.pending_geometry = Some([x, y, width, height]);
                    } else {
                        xdg.post_error(
                            xdg_surface::Error::InvalidSize as u32,
                            "a window geometry of no size",
                        );
                    }
                }
            }
            xdg_surface::Request::AckConfigure { .. } => {
                if let Some(window) = state.window_of_xdg(root)
                    && let Some(w) = state.windows.get_mut(&window)
                {
                    w.acked = true;
                }
            }
            _ => {}
        }
    }
}

/// A toplevel's or popup's window, once made.
fn window_in(slot: &Mutex<Option<WindowId>>) -> Option<WindowId> {
    *slot.lock().ok()?
}

// --- xdg_toplevel

impl Dispatch<xdg_toplevel::XdgToplevel, Mutex<Option<WindowId>>> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &xdg_toplevel::XdgToplevel,
        request: xdg_toplevel::Request,
        slot: &Mutex<Option<WindowId>>,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        let Some(window) = window_in(slot) else { return };
        let Some(w) = state.windows.get_mut(&window) else { return };
        let msg = match request {
            xdg_toplevel::Request::SetAppId { app_id } => {
                w.class = app_id;
                None
            }
            xdg_toplevel::Request::SetTitle { title } => {
                w.title = title.clone();
                w.opened.then_some(ToUi::Title { window, title })
            }
            xdg_toplevel::Request::SetMinSize { width, height } => {
                let mut l = w.pending_limits.unwrap_or(w.limits);
                l.min = (f64::from(width.max(0)), f64::from(height.max(0)));
                w.pending_limits = Some(l);
                None
            }
            xdg_toplevel::Request::SetMaxSize { width, height } => {
                let mut l = w.pending_limits.unwrap_or(w.limits);
                l.max = (f64::from(width.max(0)), f64::from(height.max(0)));
                w.pending_limits = Some(l);
                None
            }
            xdg_toplevel::Request::Move { .. } => Some(ToUi::Drag { window }),
            xdg_toplevel::Request::SetMaximized => Some(ToUi::Maximize { window, on: true }),
            xdg_toplevel::Request::UnsetMaximized => Some(ToUi::Maximize { window, on: false }),
            xdg_toplevel::Request::SetFullscreen { .. } => {
                Some(ToUi::Fullscreen { window, on: true })
            }
            xdg_toplevel::Request::UnsetFullscreen => Some(ToUi::Fullscreen { window, on: false }),
            xdg_toplevel::Request::SetMinimized => Some(ToUi::Minimize { window }),
            _ => None,
        };
        if let Some(msg) = msg {
            state.send(msg);
        }
    }

    fn destroyed(
        state: &mut Self,
        _: ClientId,
        _: &xdg_toplevel::XdgToplevel,
        slot: &Mutex<Option<WindowId>>,
    ) {
        if let Some(window) = window_in(slot) {
            state.window_gone(window);
        }
    }
}

// --- xdg_positioner, xdg_popup

impl Dispatch<xdg_positioner::XdgPositioner, Mutex<Positioner>> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        positioner: &xdg_positioner::XdgPositioner,
        request: xdg_positioner::Request,
        terms: &Mutex<Positioner>,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        let Ok(mut p) = terms.lock() else { return };

        match request {
            xdg_positioner::Request::SetSize { width, height } if width > 0 && height > 0 => {
                p.size = (width, height)
            }
            xdg_positioner::Request::SetAnchorRect { x, y, width, height }
                if width >= 0 && height >= 0 =>
            {
                p.anchor_rect = [x, y, width, height]
            }
            xdg_positioner::Request::SetSize { .. }
            | xdg_positioner::Request::SetAnchorRect { .. } => {
                positioner.post_error(xdg_positioner::Error::InvalidInput, "a size under 1")
            }
            xdg_positioner::Request::SetAnchor { anchor } => {
                p.anchor = match anchor {
                    WEnum::Value(a) => a.into(),
                    WEnum::Unknown(v) => v,
                }
            }
            xdg_positioner::Request::SetGravity { gravity } => {
                p.gravity = match gravity {
                    WEnum::Value(g) => g.into(),
                    WEnum::Unknown(v) => v,
                }
            }
            xdg_positioner::Request::SetOffset { x, y } => p.offset = (x, y),
            _ => {}
        }
    }
}

impl Dispatch<xdg_popup::XdgPopup, Mutex<Option<WindowId>>> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        popup: &xdg_popup::XdgPopup,
        request: xdg_popup::Request,
        slot: &Mutex<Option<WindowId>>,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        let Some(window) = window_in(slot) else { return };
        match request {
            xdg_popup::Request::Grab { .. } => {
                if let Some(Window { kind: Kind::Popup { grab, .. }, .. }) =
                    state.windows.get_mut(&window)
                {
                    *grab = true;
                }
                let top = state.toplevel_of(window);
                if state.keyboard_in.as_ref().is_some_and(|(w, _)| *w == top)
                    && let Some(target) = state.keyboard_target(top)
                {
                    state.keyboard_to(Some((top, target)));
                }
            }
            xdg_popup::Request::Reposition { positioner, token } => {
                let terms = positioner
                    .data::<Mutex<Positioner>>()
                    .and_then(|p| p.lock().ok().map(|p| *p))
                    .unwrap_or_default();
                let (x, y) = terms.place();
                let serial = state.next_serial();
                if let Some(w) = state.windows.get_mut(&window) {
                    if let Kind::Popup { x: px, y: py, .. } = &mut w.kind {
                        (*px, *py) = (f64::from(x), f64::from(y));
                    }
                    popup.repositioned(token);
                    popup.configure(x, y, terms.size.0, terms.size.1);
                    if let Some(x) = &w.xdg_surface {
                        x.configure(serial);
                    }
                    if w.opened {
                        let moved = ToUi::Moved { window, x: f64::from(x), y: f64::from(y) };
                        state.send(moved);
                    }
                }
            }
            _ => {}
        }
    }

    fn destroyed(
        state: &mut Self,
        _: ClientId,
        _: &xdg_popup::XdgPopup,
        slot: &Mutex<Option<WindowId>>,
    ) {
        if let Some(window) = window_in(slot) {
            state.window_gone(window);
        }
    }
}

// --- xdg-decoration

impl GlobalDispatch<zxdg_decoration_manager_v1::ZxdgDecorationManagerV1, ()> for State {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<zxdg_decoration_manager_v1::ZxdgDecorationManagerV1>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl Dispatch<zxdg_decoration_manager_v1::ZxdgDecorationManagerV1, ()> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &zxdg_decoration_manager_v1::ZxdgDecorationManagerV1,
        request: zxdg_decoration_manager_v1::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        if let zxdg_decoration_manager_v1::Request::GetToplevelDecoration { id, toplevel } = request
        {
            let window = toplevel.data::<Mutex<Option<WindowId>>>().and_then(window_in);
            let decoration = data_init.init(id, window);
            if let Some(window) = window
                && let Some(w) = state.windows.get_mut(&window)
                && let Kind::Toplevel { decoration: slot, .. } = &mut w.kind
            {
                *slot = Some(decoration);
                state.decorate(window, true);
            }
        }
    }
}

impl Dispatch<zxdg_toplevel_decoration_v1::ZxdgToplevelDecorationV1, Option<WindowId>> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &zxdg_toplevel_decoration_v1::ZxdgToplevelDecorationV1,
        request: zxdg_toplevel_decoration_v1::Request,
        window: &Option<WindowId>,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        use zxdg_toplevel_decoration_v1::Mode;
        let Some(window) = *window else { return };
        match request {
            zxdg_toplevel_decoration_v1::Request::SetMode { mode } => {
                state.decorate(window, mode != WEnum::Value(Mode::ClientSide));
            }
            zxdg_toplevel_decoration_v1::Request::UnsetMode => state.decorate(window, true),
            _ => {}
        }
    }

    fn destroyed(
        state: &mut Self,
        _: ClientId,
        _: &zxdg_toplevel_decoration_v1::ZxdgToplevelDecorationV1,
        window: &Option<WindowId>,
    ) {
        if let Some(window) = *window
            && let Some(w) = state.windows.get_mut(&window)
            && let Kind::Toplevel { decoration, .. } = &mut w.kind
        {
            *decoration = None;
            state.decorate(window, false);
        }
    }
}

impl State {
    /// Toplevel `window` is decorated by the Mac (`on`) or by itself: told
    /// to it (where it asked through `xdg-decoration`) and to the window.
    fn decorate(&mut self, window: WindowId, on: bool) {
        use zxdg_toplevel_decoration_v1::Mode;
        let Some(w) = self.windows.get_mut(&window) else { return };
        if let Kind::Toplevel { decoration: Some(d), .. } = &w.kind {
            d.configure(if on { Mode::ServerSide } else { Mode::ClientSide });
        }
        let changed = w.decorated != on;
        w.decorated = on;
        if changed && w.opened {
            self.send(ToUi::Decorated { window, decorated: on });
        }
        self.configure(window);
    }
}
