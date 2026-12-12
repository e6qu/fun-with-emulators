//! The seat: `wl_seat`, `wl_pointer` and `wl_keyboard`, and the input the
//! windowing side gives.
//!
//! The pointer is over the topmost layer of the window under it whose
//! surface takes input there; buttons and scrolling go to that surface's
//! program. A press in a window dismisses the popups that grabbed input
//! and are not over it. Keys go to the surface that has the keyboard
//! ([`State::focus`]). Clients are given fwe's keymap (`us.xkb`).

use super::{State, WindowId};
use std::os::fd::{AsFd, OwnedFd};
use wayland_server::backend::{ClientId, ObjectId};
use wayland_server::protocol::{wl_keyboard, wl_pointer, wl_seat, wl_surface};
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource};

pub(super) fn globals(dh: &DisplayHandle) {
    dh.create_global::<State, wl_seat::WlSeat, ()>(7, ());
}

/// The keymap clients are given (an XKB keymap, text), with its NUL.
fn keymap() -> &'static [u8] {
    concat!(include_str!("../us.xkb"), "\0").as_bytes()
}

/// A file holding `data`, for a client to map (a keymap, a dma-buf format
/// table).
pub(super) fn client_file(data: &[u8]) -> std::io::Result<OwnedFd> {
    use std::io::Write;
    let path = std::env::temp_dir().join(format!(
        "fwe-display-file-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)?;
    std::fs::remove_file(&path)?;
    f.write_all(data)?;
    Ok(f.into())
}

impl State {
    /// The pointers of the client of `surface`.
    fn pointers_of(&self, surface: &wl_surface::WlSurface) -> Vec<wl_pointer::WlPointer> {
        let owner = surface.client().map(|c| c.id());
        self.pointers.iter().filter(|p| p.client().map(|c| c.id()) == owner).cloned().collect()
    }

    fn keyboards_of(&self, surface: &wl_surface::WlSurface) -> Vec<wl_keyboard::WlKeyboard> {
        let owner = surface.client().map(|c| c.id());
        self.keyboards.iter().filter(|k| k.client().map(|c| c.id()) == owner).cloned().collect()
    }

    fn resource(&self, id: &ObjectId) -> Option<wl_surface::WlSurface> {
        self.surfaces.get(id).map(|s| s.resource.clone())
    }

    /// The topmost surface of window `window` taking input at (`x`, `y`)
    /// points in the window, and the point in the surface.
    fn surface_at(&self, window: WindowId, x: f64, y: f64) -> Option<(ObjectId, f64, f64)> {
        let w = self.windows.get(&window)?;
        w.layers.iter().rev().find_map(|(id, layer)| {
            let (lx, ly) = (x - layer.x, y - layer.y);
            let s = self.surfaces.get(id)?;
            s.takes_input(lx, ly).then(|| (id.clone(), lx, ly))
        })
    }

    pub(super) fn pointer_at(&mut self, window: WindowId, x: f64, y: f64) {
        let Some((id, lx, ly)) = self.surface_at(window, x, y) else {
            self.pointer_leave();
            return;
        };
        let Some(surface) = self.resource(&id) else { return };
        if self.pointer_in.as_ref().is_some_and(|(p, _)| *p == id) {
            let now = self.now_ms();
            for p in self.pointers_of(&surface) {
                p.motion(now, lx, ly);
                p.frame();
            }
            return;
        }
        self.pointer_leave();
        self.cursor_reset();
        let serial = self.next_serial();
        for p in self.pointers_of(&surface) {
            p.enter(serial, &surface, lx, ly);
            p.frame();
        }
        self.pointer_in = Some((id, window));
    }

    pub(super) fn pointer_leave(&mut self) {
        let Some((id, _)) = self.pointer_in.take() else { return };
        let Some(surface) = self.resource(&id) else { return };
        let serial = self.next_serial();
        for p in self.pointers_of(&surface) {
            p.leave(serial, &surface);
            p.frame();
        }
    }

    pub(super) fn button(&mut self, window: WindowId, button: u32, pressed: bool) {
        if pressed {
            self.dismiss_outside(window);
        }
        let Some((id, _)) = self.pointer_in.clone() else { return };
        let Some(surface) = self.resource(&id) else { return };
        let (serial, now) = (self.next_serial(), self.now_ms());
        let state = if pressed {
            wl_pointer::ButtonState::Pressed
        } else {
            wl_pointer::ButtonState::Released
        };
        for p in self.pointers_of(&surface) {
            p.button(serial, now, button, state);
            p.frame();
        }
    }

    pub(super) fn scroll(&mut self, _window: WindowId, dx: f64, dy: f64) {
        let Some((id, _)) = self.pointer_in.clone() else { return };
        let Some(surface) = self.resource(&id) else { return };
        let now = self.now_ms();
        for p in self.pointers_of(&surface) {
            if dy != 0.0 {
                p.axis(now, wl_pointer::Axis::VerticalScroll, dy);
            }
            if dx != 0.0 {
                p.axis(now, wl_pointer::Axis::HorizontalScroll, dx);
            }
            p.frame();
        }
    }

    /// A press in window `window`: the popups that grabbed input and are
    /// not it or under it are dismissed.
    fn dismiss_outside(&mut self, window: WindowId) {
        let mut over = vec![window];
        let mut at = window;
        while let Some(p) = self.window_parent(at) {
            over.push(p);
            at = p;
        }
        let grabbing: Vec<WindowId> = self
            .windows
            .keys()
            .copied()
            .filter(|id| !over.contains(id) && self.grabs(*id))
            .collect();
        for id in grabbing {
            self.dismiss(id);
        }
    }

    /// Key `code` pressed or released with the keyboard where it is: held
    /// while an X window's input focus is still to come, else sent to the
    /// surface that has the keyboard. The log says which, and why a key
    /// goes nowhere. `aimed`: typed into the window with the keyboard by
    /// the test interface, which takes the keyboard back should the Mac
    /// move it before X's focus comes ([`Self::x_focused`]).
    pub(super) fn key(&mut self, _window: WindowId, aimed: bool, code: u32, pressed: bool) {
        if let Some(window) = self.x_focus_pending() {
            eprintln!(
                "fwe-display: key {code} {} held for window {window}'s X focus",
                u8::from(pressed)
            );
            self.held_keys.push((window, HeldKey::Key { code, pressed, aimed }));
            return;
        }
        let Some((window, id)) = self.keyboard_in.clone() else {
            eprintln!(
                "fwe-display: key {code} {} dropped: no window has the keyboard",
                u8::from(pressed)
            );
            return;
        };
        let Some(surface) = self.resource(&id) else {
            eprintln!(
                "fwe-display: key {code} {} dropped: window {window}'s surface for keys is gone",
                u8::from(pressed)
            );
            return;
        };
        let (serial, now) = (self.next_serial(), self.now_ms());
        let state =
            if pressed { wl_keyboard::KeyState::Pressed } else { wl_keyboard::KeyState::Released };
        let keyboards = self.keyboards_of(&surface);
        eprintln!(
            "fwe-display: key {code} {} to window {window}, {} keyboard(s) of its program",
            u8::from(pressed),
            keyboards.len()
        );
        for k in keyboards {
            k.key(serial, now, code, state);
        }
    }

    /// The modifiers held and locked, as [`Self::key`] sends a key.
    pub(super) fn modifiers(
        &mut self,
        _window: WindowId,
        aimed: bool,
        depressed: u32,
        locked: u32,
    ) {
        if let Some(window) = self.x_focus_pending() {
            self.held_keys.push((window, HeldKey::Modifiers { depressed, locked, aimed }));
            return;
        }
        let Some((_, id)) = self.keyboard_in.clone() else { return };
        let Some(surface) = self.resource(&id) else { return };
        let serial = self.next_serial();
        for k in self.keyboards_of(&surface) {
            k.modifiers(serial, depressed, 0, locked, 0);
        }
    }

    /// The window with the keyboard, if it is an X window X's input focus
    /// is not yet on (the window manager's request not yet answered).
    fn x_focus_pending(&self) -> Option<WindowId> {
        let (window, _) = self.keyboard_in.as_ref()?;
        let xid = self.windows.get(window)?.xid()?;
        (self.x_focus != Some(xid)).then_some(*window)
    }

    /// X's input focus is on X window `xid` now: the keys held for the
    /// window with the keyboard go (those for a window that no longer has
    /// it are dropped, as the keyboard's leaving drops a key in flight).
    /// Keys the test interface typed into a window are typed into that
    /// window, whatever the Mac made key meanwhile (a window of another
    /// program it brought forward): the window takes the keyboard back,
    /// and they wait for its X focus again.
    pub(super) fn x_focused(&mut self, xid: Option<u32>) {
        self.x_focus = xid;
        let held = std::mem::take(&mut self.held_keys);
        let had = self.keyboard_in.as_ref().map(|(w, _)| *w);
        if let Some(back) = held
            .iter()
            .find(|(w, k)| k.aimed() && Some(*w) != had && self.windows.contains_key(w))
            .map(|(w, _)| *w)
        {
            eprintln!(
                "fwe-display: window {back} takes the keyboard back for the keys typed into it"
            );
            self.focus(back, true);
        }
        let window = self.keyboard_in.as_ref().map(|(w, _)| *w);
        for (held_for, held) in held {
            let Some(window) = window.filter(|&w| w == held_for) else {
                eprintln!(
                    "fwe-display: a key held for window {held_for} dropped: the keyboard left it"
                );
                continue;
            };
            match held {
                HeldKey::Key { code, pressed, aimed } => self.key(window, aimed, code, pressed),
                HeldKey::Modifiers { depressed, locked, aimed } => {
                    self.modifiers(window, aimed, depressed, locked)
                }
            }
        }
    }

    /// The keyboard goes to `to` (a toplevel window, and its program's
    /// surface for keys), or to none.
    pub(super) fn keyboard_to(&mut self, to: Option<(WindowId, ObjectId)>) {
        if self.keyboard_in == to {
            return;
        }
        let program_changed = self.keyboard_in.as_ref().map(|(_, s)| self.owner(s))
            != to.as_ref().map(|(_, s)| self.owner(s));
        if let Some((_, old)) = self.keyboard_in.take()
            && let Some(surface) = self.resource(&old)
        {
            let serial = self.next_serial();
            for k in self.keyboards_of(&surface) {
                k.leave(serial, &surface);
            }
        }
        if let Some((_, new)) = &to
            && let Some(surface) = self.resource(new)
        {
            let serial = self.next_serial();
            for k in self.keyboards_of(&surface) {
                k.enter(serial, &surface, Vec::new());
            }
        }
        self.keyboard_in = to;
        // The program that takes the keyboard is offered the selection.
        if program_changed {
            self.offer_selection();
        }
    }

    /// The client surface `id` is of.
    fn owner(&self, id: &ObjectId) -> Option<ClientId> {
        self.surfaces.get(id).and_then(|s| s.resource.client()).map(|c| c.id())
    }
}

impl GlobalDispatch<wl_seat::WlSeat, ()> for State {
    fn bind(
        state: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<wl_seat::WlSeat>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        let seat = data_init.init(resource, ());
        seat.capabilities(wl_seat::Capability::Pointer | wl_seat::Capability::Keyboard);
        if seat.version() >= 2 {
            seat.name("seat0".into());
        }
        state.seats.push(seat);
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &wl_seat::WlSeat,
        request: wl_seat::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            wl_seat::Request::GetPointer { id } => {
                let p = data_init.init(id, ());
                state.pointers.push(p);
            }
            wl_seat::Request::GetKeyboard { id } => {
                let k = data_init.init(id, ());
                if let Ok(fd) = client_file(keymap()) {
                    k.keymap(wl_keyboard::KeymapFormat::XkbV1, fd.as_fd(), keymap().len() as u32);
                }
                if k.version() >= 4 {
                    k.repeat_info(30, 500);
                }
                // A keyboard made while its program's surface has the
                // keyboard is told so.
                if let Some((_, id)) = &state.keyboard_in
                    && let Some(surface) = state.resource(id)
                    && surface.client().map(|c| c.id()) == k.client().map(|c| c.id())
                {
                    let serial = state.next_serial();
                    k.enter(serial, &surface, Vec::new());
                }
                state.keyboards.push(k);
            }
            _ => {}
        }
    }

    fn destroyed(state: &mut Self, _: ClientId, seat: &wl_seat::WlSeat, _: &()) {
        state.seats.retain(|s| s != seat);
    }
}

impl Dispatch<wl_pointer::WlPointer, ()> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        pointer: &wl_pointer::WlPointer,
        request: wl_pointer::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if let wl_pointer::Request::SetCursor { surface, hotspot_x, hotspot_y, .. } = request {
            let client = pointer.client().map(|c| c.id());
            state.set_cursor(client, surface.map(|s| (s.id(), (hotspot_x, hotspot_y))));
        }
    }

    fn destroyed(state: &mut Self, _: ClientId, pointer: &wl_pointer::WlPointer, _: &()) {
        state.pointers.retain(|p| p != pointer);
    }
}

impl Dispatch<wl_keyboard::WlKeyboard, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &wl_keyboard::WlKeyboard,
        _: wl_keyboard::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
    }

    fn destroyed(state: &mut Self, _: ClientId, keyboard: &wl_keyboard::WlKeyboard, _: &()) {
        state.keyboards.retain(|k| k != keyboard);
    }
}

/// A key, or the modifiers, held for an X window until X's input focus is
/// on it; `aimed` at it by the test interface (as `State::key` takes one).
pub(super) enum HeldKey {
    Key { code: u32, pressed: bool, aimed: bool },
    Modifiers { depressed: u32, locked: u32, aimed: bool },
}

impl HeldKey {
    fn aimed(&self) -> bool {
        match *self {
            HeldKey::Key { aimed, .. } | HeldKey::Modifiers { aimed, .. } => aimed,
        }
    }
}
