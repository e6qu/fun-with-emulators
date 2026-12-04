//! The X window manager of the display's Xwayland ([`super::xwayland`]):
//! an X client of Xwayland's over the socket Xwayland is given for it
//! (`-wm`), which manages the X windows as Weston's and other compositors'
//! window managers do.
//!
//! - **Windows.** A window the program maps is mapped, its `WM_STATE`
//!   normal; a configure request is done as asked. Each mapped window's
//!   surface is the one Xwayland gave the serial in its `WL_SURFACE_SERIAL`
//!   property (`xwayland_surface_v1.set_serial`): once both are known, the
//!   window is the compositor's ([`State::x_window_made`]). A managed
//!   window is a toplevel, which the Mac decorates unless its Motif hints
//!   ask for none; an override-redirect one (a menu, a tooltip) is shown
//!   over the toplevel it is transient for, or the one last focused, at
//!   its place in the root window less that toplevel's.
//! - **Places.** A toplevel's place in the root window is its Mac
//!   window's on the screen ([`Request::Place`]), so that the menus its
//!   program places by it are where the program means them.
//! - **Requests** ([`Request`]): the user's close is `WM_DELETE_WINDOW`
//!   (or the client is killed, if it takes none); focus is the input
//!   focus, with `WM_TAKE_FOCUS` where the window takes it; the user's
//!   resize, a configure; the Mac's full screen and zoom,
//!   `_NET_WM_STATE`. A program's own `_NET_WM_STATE` request for full
//!   screen is the Mac's full screen.

use super::{State, ToUi, WindowId};
use std::collections::HashMap;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    AtomEnum, ChangeWindowAttributesAux, ClientMessageEvent, ConfigureWindowAux,
    ConnectionExt as _, CreateWindowAux, EventMask, InputFocus, PropMode, WindowClass,
};
use x11rb::rust_connection::{DefaultStream, RustConnection};
use x11rb::wrapper::ConnectionExt as _;

/// What the compositor asks of an X window.
#[derive(Debug)]
pub enum Request {
    /// The user resized it, to `width`×`height` points.
    Size { xid: u32, width: i32, height: i32 },
    /// Its Mac window's content is at (`x`, `y`) on the screen.
    Place { xid: u32, x: i32, y: i32 },
    /// The user asked it to close.
    Close { xid: u32 },
    /// It has the keyboard (`Some`), or no X window has.
    Focus { xid: Option<u32> },
    /// Its states, as the Mac has them.
    States { xid: u32, maximized: bool, fullscreen: bool },
}

x11rb::atom_manager! {
    Atoms: AtomsCookie {
        WM_PROTOCOLS,
        WM_DELETE_WINDOW,
        WM_TAKE_FOCUS,
        WM_STATE,
        UTF8_STRING,
        _NET_WM_NAME,
        _NET_WM_STATE,
        _NET_WM_STATE_FULLSCREEN,
        _NET_WM_STATE_MAXIMIZED_VERT,
        _NET_WM_STATE_MAXIMIZED_HORZ,
        _NET_ACTIVE_WINDOW,
        _NET_SUPPORTED,
        _NET_SUPPORTING_WM_CHECK,
        _MOTIF_WM_HINTS,
        WL_SURFACE_SERIAL,
    }
}

/// An X window.
#[derive(Default)]
struct XWindow {
    override_redirect: bool,
    mapped: bool,
    /// Its place in the root window, and its size.
    x: i16,
    y: i16,
    /// Its surface's serial.
    serial: Option<u64>,
    /// The compositor's window it is.
    window: Option<WindowId>,
    takes_delete: bool,
    takes_focus: bool,
}

/// The window manager.
pub struct Xwm {
    conn: RustConnection,
    root: u32,
    atoms: Atoms,
    windows: HashMap<u32, XWindow>,
    /// The toplevel focused last: the one an override-redirect window that
    /// names none is over.
    focused: Option<u32>,
}

fn x_error(e: impl std::fmt::Display) -> String {
    format!("Xwayland's window manager: {e}")
}

impl Xwm {
    /// The window manager, on `stream` (the window manager's socket of a
    /// running Xwayland).
    pub fn new(stream: UnixStream) -> Result<Xwm, String> {
        let (stream, _) = DefaultStream::from_unix_stream(stream).map_err(x_error)?;
        let conn = RustConnection::connect_to_stream(stream, 0).map_err(x_error)?;
        let root = conn.setup().roots[0].root;
        let atoms = Atoms::new(&conn).map_err(x_error)?.reply().map_err(x_error)?;
        let mask = EventMask::SUBSTRUCTURE_REDIRECT
            | EventMask::SUBSTRUCTURE_NOTIFY
            | EventMask::PROPERTY_CHANGE;
        conn.change_window_attributes(root, &ChangeWindowAttributesAux::new().event_mask(mask))
            .map_err(x_error)?
            .check()
            .map_err(x_error)?;
        // The window that says a window manager runs, and which.
        let check = conn.generate_id().map_err(x_error)?;
        conn.create_window(
            0,
            check,
            root,
            -1,
            -1,
            1,
            1,
            0,
            WindowClass::INPUT_ONLY,
            0,
            &CreateWindowAux::new(),
        )
        .map_err(x_error)?;
        for w in [root, check] {
            conn.change_property32(
                PropMode::REPLACE,
                w,
                atoms._NET_SUPPORTING_WM_CHECK,
                AtomEnum::WINDOW,
                &[check],
            )
            .map_err(x_error)?;
        }
        conn.change_property8(
            PropMode::REPLACE,
            check,
            atoms._NET_WM_NAME,
            atoms.UTF8_STRING,
            b"fwe",
        )
        .map_err(x_error)?;
        let supported = [
            atoms._NET_WM_NAME,
            atoms._NET_WM_STATE,
            atoms._NET_WM_STATE_FULLSCREEN,
            atoms._NET_WM_STATE_MAXIMIZED_VERT,
            atoms._NET_WM_STATE_MAXIMIZED_HORZ,
            atoms._NET_ACTIVE_WINDOW,
            atoms._NET_SUPPORTING_WM_CHECK,
        ];
        conn.change_property32(
            PropMode::REPLACE,
            root,
            atoms._NET_SUPPORTED,
            AtomEnum::ATOM,
            &supported,
        )
        .map_err(x_error)?;
        conn.flush().map_err(x_error)?;
        Ok(Xwm { conn, root, atoms, windows: HashMap::new(), focused: None })
    }

    /// The connection's descriptor, to wait on.
    pub fn fd(&self) -> RawFd {
        self.conn.stream().as_raw_fd()
    }

    /// Act on Xwayland's events, then on the compositor's requests, and
    /// make the windows whose surfaces are known the compositor's. An
    /// error is the connection's: Xwayland ended.
    pub fn serve(&mut self, state: &mut State) -> Result<(), String> {
        while let Some(event) = self.conn.poll_for_event().map_err(x_error)? {
            self.event(state, event)?;
        }
        for request in std::mem::take(&mut state.x_requests) {
            self.request(request)?;
        }
        self.associate(state);
        self.conn.flush().map_err(x_error)
    }

    fn event(&mut self, state: &mut State, event: Event) -> Result<(), String> {
        match event {
            Event::CreateNotify(e) => {
                let w = XWindow {
                    override_redirect: e.override_redirect,
                    x: e.x,
                    y: e.y,
                    ..XWindow::default()
                };
                self.windows.insert(e.window, w);
                self.conn
                    .change_window_attributes(
                        e.window,
                        &ChangeWindowAttributesAux::new().event_mask(EventMask::PROPERTY_CHANGE),
                    )
                    .map_err(x_error)?;
                self.read_serial(e.window)?;
            }
            Event::MapRequest(e) => {
                self.read_protocols(e.window)?;
                // Normal: shown.
                self.conn
                    .change_property32(
                        PropMode::REPLACE,
                        e.window,
                        self.atoms.WM_STATE,
                        self.atoms.WM_STATE,
                        &[1, 0],
                    )
                    .map_err(x_error)?;
                self.conn.map_window(e.window).map_err(x_error)?;
            }
            Event::MapNotify(e) => {
                if let Some(w) = self.windows.get_mut(&e.window) {
                    w.mapped = true;
                }
            }
            Event::UnmapNotify(e) => self.unmapped(state, e.window),
            Event::DestroyNotify(e) => {
                self.unmapped(state, e.window);
                self.windows.remove(&e.window);
                if self.focused == Some(e.window) {
                    self.focused = None;
                }
            }
            Event::ConfigureRequest(e) => {
                self.conn
                    .configure_window(e.window, &ConfigureWindowAux::from_configure_request(&e))
                    .map_err(x_error)?;
            }
            Event::ConfigureNotify(e) => {
                let Some(w) = self.windows.get_mut(&e.window) else { return Ok(()) };
                (w.x, w.y) = (e.x, e.y);
                if w.override_redirect
                    && let Some(window) = w.window
                    && let Some((parent, x, y)) = self.over(e.window)
                {
                    state.x_over_moved(window, parent, x, y);
                }
            }
            Event::PropertyNotify(e) => {
                if e.atom == self.atoms.WL_SURFACE_SERIAL {
                    self.read_serial(e.window)?;
                } else if e.atom == self.atoms._NET_WM_NAME
                    || e.atom == u32::from(AtomEnum::WM_NAME)
                {
                    if let Some(window) = self.windows.get(&e.window).and_then(|w| w.window) {
                        let title = self.title(e.window)?;
                        state.x_title(window, title);
                    }
                } else if e.atom == self.atoms.WM_PROTOCOLS {
                    self.read_protocols(e.window)?;
                }
            }
            Event::ClientMessage(e) => self.client_message(state, &e),
            _ => {}
        }
        Ok(())
    }

    /// A program's `_NET_WM_STATE` request: its full screen is the Mac's.
    fn client_message(&mut self, state: &mut State, e: &ClientMessageEvent) {
        if e.type_ != self.atoms._NET_WM_STATE {
            return;
        }
        let Some(window) = self.windows.get(&e.window).and_then(|w| w.window) else { return };
        let [action, first, second, ..] = e.data.as_data32();
        if first != self.atoms._NET_WM_STATE_FULLSCREEN
            && second != self.atoms._NET_WM_STATE_FULLSCREEN
        {
            return;
        }
        let on = match action {
            0 => false,
            1 => true,
            _ => !state.x_fullscreen(window),
        };
        state.send(ToUi::Fullscreen { window, on });
    }

    /// Window `xid` is unmapped (or destroyed): no longer the compositor's.
    fn unmapped(&mut self, state: &mut State, xid: u32) {
        let Some(w) = self.windows.get_mut(&xid) else { return };
        w.mapped = false;
        // (Mapped again, it is given a new surface, by a new serial.)
        w.serial = None;
        if let Some(window) = w.window.take() {
            state.x_window_gone(window);
        }
    }

    fn read_serial(&mut self, xid: u32) -> Result<(), String> {
        let reply = self
            .conn
            .get_property(false, xid, self.atoms.WL_SURFACE_SERIAL, AtomEnum::CARDINAL, 0, 2)
            .map_err(x_error)?
            .reply();
        let Ok(reply) = reply else { return Ok(()) };
        let words: Vec<u32> = reply.value32().map(Iterator::collect).unwrap_or_default();
        if let (Some(w), [lo, hi]) = (self.windows.get_mut(&xid), words.as_slice()) {
            w.serial = Some(u64::from(*lo) | u64::from(*hi) << 32);
        }
        Ok(())
    }

    fn read_protocols(&mut self, xid: u32) -> Result<(), String> {
        let reply = self
            .conn
            .get_property(false, xid, self.atoms.WM_PROTOCOLS, AtomEnum::ATOM, 0, 64)
            .map_err(x_error)?
            .reply();
        let atoms: Vec<u32> =
            reply.ok().and_then(|r| r.value32().map(Iterator::collect)).unwrap_or_default();
        if let Some(w) = self.windows.get_mut(&xid) {
            w.takes_delete = atoms.contains(&self.atoms.WM_DELETE_WINDOW);
            w.takes_focus = atoms.contains(&self.atoms.WM_TAKE_FOCUS);
        }
        Ok(())
    }

    /// A text property of `xid`'s.
    fn text(
        &self,
        xid: u32,
        property: u32,
        kind: impl Into<u32>,
    ) -> Result<Option<Vec<u8>>, String> {
        let reply =
            self.conn.get_property(false, xid, property, kind, 0, 4096).map_err(x_error)?.reply();
        Ok(reply.ok().filter(|r| r.format == 8 && !r.value.is_empty()).map(|r| r.value))
    }

    /// `xid`'s title: `_NET_WM_NAME` (UTF-8), or `WM_NAME` (Latin-1).
    fn title(&self, xid: u32) -> Result<String, String> {
        if let Some(t) = self.text(xid, self.atoms._NET_WM_NAME, self.atoms.UTF8_STRING)? {
            return Ok(String::from_utf8_lossy(&t).into_owned());
        }
        let t = self.text(xid, AtomEnum::WM_NAME.into(), AtomEnum::ANY)?.unwrap_or_default();
        Ok(t.iter().map(|&b| char::from(b)).collect())
    }

    /// `xid`'s class: `WM_CLASS`'s second string.
    fn class(&self, xid: u32) -> Result<String, String> {
        let t = self.text(xid, AtomEnum::WM_CLASS.into(), AtomEnum::STRING)?.unwrap_or_default();
        let class = t.split(|&b| b == 0).nth(1).unwrap_or_default();
        Ok(String::from_utf8_lossy(class).into_owned())
    }

    /// Whether `xid` is to be decorated by the Mac: unless its Motif hints
    /// ask for no decorations.
    fn decorated(&self, xid: u32) -> Result<bool, String> {
        let hints = self.atoms._MOTIF_WM_HINTS;
        let reply =
            self.conn.get_property(false, xid, hints, hints, 0, 5).map_err(x_error)?.reply();
        let words: Vec<u32> =
            reply.ok().and_then(|r| r.value32().map(Iterator::collect)).unwrap_or_default();
        // flags (bit 1: the decorations are given), functions, decorations.
        Ok(!matches!(words.as_slice(), [flags, _, 0, ..] if flags & 2 != 0))
    }

    /// The toplevel `xid` (an override-redirect window) is over, and its
    /// place in it: the toplevel it is transient for, else the one
    /// focused last.
    fn over(&self, xid: u32) -> Option<(WindowId, f64, f64)> {
        let transient = self
            .conn
            .get_property(false, xid, AtomEnum::WM_TRANSIENT_FOR, AtomEnum::WINDOW, 0, 1)
            .ok()
            .and_then(|c| c.reply().ok())
            .and_then(|r| r.value32().and_then(|mut v| v.next()));
        let parent = transient.filter(|p| self.windows.contains_key(p)).or(self.focused)?;
        let (p, w) = (self.windows.get(&parent)?, self.windows.get(&xid)?);
        let window = p.window?;
        Some((window, f64::from(w.x - p.x), f64::from(w.y - p.y)))
    }

    /// The mapped windows whose surfaces are known, made the compositor's.
    fn associate(&mut self, state: &mut State) {
        let ready: Vec<u32> = self
            .windows
            .iter()
            .filter(|(_, w)| w.mapped && w.window.is_none())
            .filter(|(_, w)| w.serial.is_some_and(|s| state.x_serials.contains_key(&s)))
            .map(|(id, _)| *id)
            .collect();
        for xid in ready {
            let Some(w) = self.windows.get(&xid) else { continue };
            let Some(root) = w.serial.and_then(|s| state.x_serials.get(&s)).cloned() else {
                continue;
            };
            let over = if w.override_redirect { self.over(xid) } else { None };
            let (title, class, decorated) = (
                self.title(xid).unwrap_or_default(),
                self.class(xid).unwrap_or_default(),
                !w.override_redirect && self.decorated(xid).unwrap_or(true),
            );
            let window = state.x_window_made(&root, xid, over, title, class, decorated);
            if let Some(w) = self.windows.get_mut(&xid) {
                w.window = window;
            }
        }
    }

    fn request(&mut self, request: Request) -> Result<(), String> {
        match request {
            Request::Size { xid, width, height } => {
                let aux = ConfigureWindowAux::new()
                    .width(width.max(1) as u32)
                    .height(height.max(1) as u32);
                self.conn.configure_window(xid, &aux).map_err(x_error)?;
            }
            Request::Place { xid, x, y } => {
                self.conn
                    .configure_window(xid, &ConfigureWindowAux::new().x(x).y(y))
                    .map_err(x_error)?;
            }
            Request::Close { xid } => {
                let Some(w) = self.windows.get(&xid) else { return Ok(()) };
                if w.takes_delete {
                    self.protocol_message(xid, self.atoms.WM_DELETE_WINDOW)?;
                } else {
                    self.conn.kill_client(xid).map_err(x_error)?;
                }
            }
            Request::Focus { xid: Some(xid) } => {
                self.focused = Some(xid);
                self.conn
                    .set_input_focus(InputFocus::POINTER_ROOT, xid, x11rb::CURRENT_TIME)
                    .map_err(x_error)?;
                if self.windows.get(&xid).is_some_and(|w| w.takes_focus) {
                    self.protocol_message(xid, self.atoms.WM_TAKE_FOCUS)?;
                }
                self.conn
                    .change_property32(
                        PropMode::REPLACE,
                        self.root,
                        self.atoms._NET_ACTIVE_WINDOW,
                        AtomEnum::WINDOW,
                        &[xid],
                    )
                    .map_err(x_error)?;
            }
            Request::Focus { xid: None } => {
                self.conn
                    .set_input_focus(InputFocus::POINTER_ROOT, x11rb::NONE, x11rb::CURRENT_TIME)
                    .map_err(x_error)?;
                self.conn
                    .change_property32(
                        PropMode::REPLACE,
                        self.root,
                        self.atoms._NET_ACTIVE_WINDOW,
                        AtomEnum::WINDOW,
                        &[x11rb::NONE],
                    )
                    .map_err(x_error)?;
            }
            Request::States { xid, maximized, fullscreen } => {
                let mut atoms = Vec::new();
                if maximized {
                    atoms.extend([
                        self.atoms._NET_WM_STATE_MAXIMIZED_VERT,
                        self.atoms._NET_WM_STATE_MAXIMIZED_HORZ,
                    ]);
                }
                if fullscreen {
                    atoms.push(self.atoms._NET_WM_STATE_FULLSCREEN);
                }
                self.conn
                    .change_property32(
                        PropMode::REPLACE,
                        xid,
                        self.atoms._NET_WM_STATE,
                        AtomEnum::ATOM,
                        &atoms,
                    )
                    .map_err(x_error)?;
            }
        }
        Ok(())
    }

    /// A `WM_PROTOCOLS` message to `xid`: `protocol`.
    fn protocol_message(&self, xid: u32, protocol: u32) -> Result<(), String> {
        let event = ClientMessageEvent::new(
            32,
            xid,
            self.atoms.WM_PROTOCOLS,
            [protocol, x11rb::CURRENT_TIME, 0, 0, 0],
        );
        self.conn.send_event(false, xid, EventMask::NO_EVENT, event).map_err(x_error)?;
        Ok(())
    }
}
