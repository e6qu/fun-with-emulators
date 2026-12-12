//! The X window manager of the display's Xwayland ([`super::xwayland`]):
//! an X client of Xwayland's over the socket Xwayland is given for it
//! (`-wm`), which manages the X windows as Weston's and other compositors'
//! window managers do.
//!
//! - **Running.** The window manager owns `WM_S0`, the selection whose
//!   owner is screen 0's window manager (ICCCM 2.8), on its
//!   `_NET_SUPPORTING_WM_CHECK` window. Xwayland, given its listening
//!   socket (`-listenfd`) and the window manager's (`-wm`), takes X
//!   clients only once `WM_S0` has an owner. It redirects the root's
//!   children (Composite's manual redirection), as rootless Xwayland
//!   makes a surface only for a top-level window drawn off screen.
//! - **Windows.** A window the program maps is mapped, its `WM_STATE`
//!   normal; a configure request is done as asked. Each mapped window's
//!   surface is the one Xwayland gave the serial it sends the window
//!   manager for that window in a `WL_SURFACE_SERIAL` client message
//!   (`xwayland_surface_v1.set_serial`): once both are known, the window
//!   is the compositor's ([`State::x_window_made`]). A managed
//!   window is a toplevel, which the Mac decorates unless its Motif hints
//!   ask for none; an override-redirect one (a menu, a tooltip) is shown
//!   over the toplevel it is transient for, or the one last focused, at
//!   its place in the root window less that toplevel's. The display's log
//!   names each X window mapped, the window it became, each unmapped, and
//!   where X's input focus goes.
//! - **Places.** A toplevel's place in the root window is its Mac
//!   window's on the screen ([`Request::Place`]), so that the menus its
//!   program places by it are where the program means them.
//! - **Requests** ([`Request`]): the user's close is `WM_DELETE_WINDOW`
//!   (or the client is killed, if it takes none); focus is the input
//!   focus, with `WM_TAKE_FOCUS` where the window takes it; the user's
//!   resize, a configure; the Mac's full screen and zoom,
//!   `_NET_WM_STATE`. A program's own `_NET_WM_STATE` request for full
//!   screen is the Mac's full screen.
//! - **The clipboard.** An X program's `CLIPBOARD` is the display's
//!   selection ([`State::x_selection`]): the window manager learns of its
//!   owner by XFixes, asks it for its `TARGETS`, which are the selection's
//!   forms (`UTF8_STRING` as `text/plain;charset=utf-8`, `STRING` and
//!   `TEXT` as `text/plain`, a target named as a MIME type as it is), and
//!   reads a form by converting the selection to it ([`Request::Read`]),
//!   large data in parts (`INCR`). A selection of another's (a Wayland
//!   program's, the Mac's) is the window manager's `CLIPBOARD`
//!   ([`Request::Selection`]), which it converts for an X program from the
//!   form the target names, large data in parts too. (`PRIMARY`, which
//!   the Mac has none of, stays the X programs' own.)

use super::{State, ToUi, WindowId, data::Selection};
use std::collections::{HashMap, VecDeque};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use x11rb::connection::{Connection, RequestConnection as _};
use x11rb::protocol::Event;
use x11rb::protocol::composite::{ConnectionExt as _, Redirect};
use x11rb::protocol::xfixes::{ConnectionExt as _, SelectionEventMask};
use x11rb::protocol::xproto::{
    AtomEnum, ChangeWindowAttributesAux, ClientMessageEvent, ConfigureWindowAux,
    ConnectionExt as _, CreateWindowAux, EventMask, InputFocus, PropMode, Property,
    SELECTION_NOTIFY_EVENT, SelectionNotifyEvent, SelectionRequestEvent, WindowClass,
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
    /// It has the keyboard (`focused`), or no longer has it: X's input
    /// focus leaves it only if it is still there (the window the
    /// keyboard went to can have been given it already).
    Focus { xid: u32, focused: bool },
    /// Its states, as the Mac has them.
    States { xid: u32, maximized: bool, fullscreen: bool },
    /// The display's selection changed: `CLIPBOARD` is the window
    /// manager's if the selection is not an X program's.
    Selection,
    /// The X program's `CLIPBOARD` in form `form`, written to `fd`.
    Read { form: String, fd: OwnedFd },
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
        WM_S0,
        _MOTIF_WM_HINTS,
        WL_SURFACE_SERIAL,
        CLIPBOARD,
        TARGETS,
        INCR,
        TEXT,
        _FWE_SELECTION,
        _FWE_TARGETS,
    }
}

/// A form of the X program's selection being read: where it goes, what
/// has come, and whether it comes in parts.
struct Incoming {
    fd: OwnedFd,
    data: Vec<u8>,
    incr: bool,
}

/// A conversion of the display's selection for an X program: the pipe its
/// form's data comes by (until it is all read), and where it goes.
struct Outgoing {
    pipe: Option<OwnedFd>,
    data: Vec<u8>,
    /// Sent so far, when it goes in parts.
    sent: Option<usize>,
    /// Whether it is converted from UTF-8 to Latin-1 (`STRING`).
    latin1: bool,
    request: SelectionRequestEvent,
}

/// The most of one form taken: as the Mac's pasteboard takes
/// ([`super::data`]).
const MOST: usize = 64 << 20;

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
    /// Whether X took the focus [`focused`](Self::focused) asked for: a
    /// window not yet viewable refuses it, and it is asked for again as the
    /// window is mapped.
    focus_taken: bool,
    /// The window the window manager's selection conversions are made on.
    selection_window: u32,
    /// Whether `CLIPBOARD` is the window manager's.
    owns: bool,
    /// The X program's selection's forms, each by its target.
    targets: HashMap<String, u32>,
    /// Forms of it to read, in turn, and the one being read.
    reads: VecDeque<(String, OwnedFd)>,
    reading: Option<Incoming>,
    /// Conversions of the display's selection for X programs.
    outgoing: Vec<Outgoing>,
    /// Atoms' names, as asked.
    names: HashMap<u32, String>,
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
        // The root's children redirected: rootless Xwayland makes a
        // surface only for a top-level window drawn off screen
        // (`RedirectDrawManual`), and leaves that to the window manager.
        conn.composite_query_version(0, 4).map_err(x_error)?.reply().map_err(x_error)?;
        conn.composite_redirect_subwindows(root, Redirect::MANUAL)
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
        // Screen 0's window manager: Xwayland lets X clients in from here.
        conn.set_selection_owner(check, atoms.WM_S0, x11rb::CURRENT_TIME).map_err(x_error)?;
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
        // The window the selection's conversions are made on, and the
        // owners of `CLIPBOARD` told of.
        let selection_window = conn.generate_id().map_err(x_error)?;
        conn.create_window(
            0,
            selection_window,
            root,
            -1,
            -1,
            1,
            1,
            0,
            WindowClass::INPUT_ONLY,
            0,
            &CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE),
        )
        .map_err(x_error)?;
        conn.xfixes_query_version(5, 0).map_err(x_error)?.reply().map_err(x_error)?;
        let told = SelectionEventMask::SET_SELECTION_OWNER
            | SelectionEventMask::SELECTION_WINDOW_DESTROY
            | SelectionEventMask::SELECTION_CLIENT_CLOSE;
        conn.xfixes_select_selection_input(selection_window, atoms.CLIPBOARD, told)
            .map_err(x_error)?;
        conn.flush().map_err(x_error)?;
        Ok(Xwm {
            conn,
            root,
            atoms,
            windows: HashMap::new(),
            focused: None,
            focus_taken: false,
            selection_window,
            owns: false,
            targets: HashMap::new(),
            reads: VecDeque::new(),
            reading: None,
            outgoing: Vec::new(),
            names: HashMap::new(),
        })
    }

    /// The descriptors to wait on: the connection's, and the pipes the
    /// display's selection comes by for X programs.
    pub fn fds(&self) -> Vec<RawFd> {
        let pipes = self.outgoing.iter().filter_map(|o| o.pipe.as_ref().map(|p| p.as_raw_fd()));
        std::iter::once(self.conn.stream().as_raw_fd()).chain(pipes).collect()
    }

    /// Act on Xwayland's events, then on the compositor's requests, and
    /// make the windows whose surfaces are known the compositor's. An
    /// error is the connection's: Xwayland ended.
    ///
    /// A reply waited for reads the events that came before it into the
    /// connection's queue, where its descriptor no longer tells of them, and
    /// so does a flush the socket cannot take whole at once (x11rb reads
    /// while it waits to write): the turn ends only once the queue is found
    /// empty after the last flush.
    pub fn serve(&mut self, state: &mut State) -> Result<(), String> {
        let mut next = self.conn.poll_for_event().map_err(x_error)?;
        loop {
            while let Some(event) = next {
                self.event(state, event)?;
                next = self.conn.poll_for_event().map_err(x_error)?;
            }
            for request in std::mem::take(&mut state.x_requests) {
                self.request(state, request)?;
            }
            self.converted()?;
            self.associate(state);
            self.conn.flush().map_err(x_error)?;
            next = self.conn.poll_for_event().map_err(x_error)?;
            if next.is_none() {
                return Ok(());
            }
        }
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
                if self.focused == Some(e.window) && !self.focus_taken {
                    state.x_requests.push(Request::Focus { xid: e.window, focused: true });
                }
            }
            Event::UnmapNotify(e) => self.unmapped(state, e.window),
            Event::DestroyNotify(e) => {
                self.unmapped(state, e.window);
                self.windows.remove(&e.window);
                if self.focused == Some(e.window) {
                    self.focused = None;
                    self.focus_taken = false;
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
            Event::XfixesSelectionNotify(e) if e.selection == self.atoms.CLIPBOARD => {
                if e.owner == self.selection_window {
                    return Ok(());
                }
                self.owns = false;
                self.targets.clear();
                if e.owner == x11rb::NONE {
                    state.x_selection(None);
                } else {
                    self.conn
                        .convert_selection(
                            self.selection_window,
                            self.atoms.CLIPBOARD,
                            self.atoms.TARGETS,
                            self.atoms._FWE_TARGETS,
                            e.timestamp,
                        )
                        .map_err(x_error)?;
                }
            }
            Event::SelectionNotify(e) if e.requestor == self.selection_window => {
                if e.target == self.atoms.TARGETS {
                    self.read_targets(state, e.property)?;
                } else {
                    self.read_part(e.property != x11rb::NONE)?;
                }
            }
            Event::SelectionRequest(e) => self.convert(state, e)?,
            Event::SelectionClear(e) if e.selection == self.atoms.CLIPBOARD => self.owns = false,
            Event::PropertyNotify(e)
                if e.window == self.selection_window
                    && e.atom == self.atoms._FWE_SELECTION
                    && e.state == Property::NEW_VALUE =>
            {
                if self.reading.as_ref().is_some_and(|r| r.incr) {
                    self.read_part(true)?;
                }
            }
            Event::PropertyNotify(e) if e.state == Property::DELETE => {
                let next = self.outgoing.iter().position(|o| {
                    o.sent.is_some()
                        && o.request.requestor == e.window
                        && o.request.property == e.atom
                });
                if let Some(i) = next {
                    self.send_part(i)?;
                }
            }
            Event::PropertyNotify(e) => {
                if e.atom == self.atoms._NET_WM_NAME || e.atom == u32::from(AtomEnum::WM_NAME) {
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
        if e.type_ == self.atoms.WL_SURFACE_SERIAL {
            // Xwayland's, to the root's redirecting client: the serial of
            // the surface it made for the window, low half first.
            let [lo, hi, ..] = e.data.as_data32();
            if let Some(w) = self.windows.get_mut(&e.window) {
                w.serial = Some(u64::from(lo) | u64::from(hi) << 32);
            }
            return;
        }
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
            eprintln!("fwe-display: X window {xid:#x} (window {window}) is unmapped");
            state.x_window_gone(window);
        }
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
            eprintln!(
                "fwe-display: X window {xid:#x}{} is mapped: [{class}] {title}",
                if w.override_redirect { " (override-redirect)" } else { "" }
            );
            let window = state.x_window_made(&root, xid, over, title, class, decorated);
            if let Some(made) = window {
                eprintln!("fwe-display: X window {xid:#x} is window {made}");
            }
            if let Some(w) = self.windows.get_mut(&xid) {
                w.window = window;
            }
        }
    }

    fn request(&mut self, state: &mut State, request: Request) -> Result<(), String> {
        match request {
            Request::Selection => {
                let own = match state.selection {
                    Selection::X(_) => return Ok(()),
                    Selection::None => x11rb::NONE,
                    Selection::Program(_) | Selection::Mac(_) => self.selection_window,
                };
                if own != x11rb::NONE || self.owns {
                    self.conn
                        .set_selection_owner(own, self.atoms.CLIPBOARD, x11rb::CURRENT_TIME)
                        .map_err(x_error)?;
                    self.owns = own != x11rb::NONE;
                }
            }
            Request::Read { form, fd } => {
                self.reads.push_back((form, fd));
                if self.reading.is_none() {
                    self.read_next()?;
                }
            }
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
            Request::Focus { xid, focused: true } => {
                eprintln!("fwe-display: X's input focus to X window {xid:#x}");
                self.focused = Some(xid);
                self.conn
                    .set_input_focus(InputFocus::POINTER_ROOT, xid, x11rb::CURRENT_TIME)
                    .map_err(x_error)?;
                if self.windows.get(&xid).is_some_and(|w| w.takes_focus) {
                    self.protocol_message(xid, self.atoms.WM_TAKE_FOCUS)?;
                }
                // Xwayland's answer to a request after the focus's: the
                // focus is set, and keys sent from here reach the window.
                // Unless X refused it (a window not yet viewable): the keys
                // for it wait until it is mapped and the focus asked again.
                let now =
                    self.conn.get_input_focus().map_err(x_error)?.reply().map_err(x_error)?.focus;
                self.focus_taken = now == xid;
                if !self.focus_taken {
                    eprintln!(
                        "fwe-display: X window {xid:#x} refused the input focus (X's is {now:#x}): asked again as it is mapped"
                    );
                    return Ok(());
                }
                state.x_focused(Some(xid));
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
            Request::Focus { xid, focused: false } => {
                if self.focused != Some(xid) {
                    return Ok(());
                }
                eprintln!("fwe-display: X's input focus leaves X window {xid:#x}");
                self.focused = None;
                self.focus_taken = false;
                self.conn
                    .set_input_focus(InputFocus::POINTER_ROOT, x11rb::NONE, x11rb::CURRENT_TIME)
                    .map_err(x_error)?;
                state.x_focused(None);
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

    /// Atom `atom`'s name.
    fn name(&mut self, atom: u32) -> Option<String> {
        if let Some(n) = self.names.get(&atom) {
            return Some(n.clone());
        }
        let reply = self.conn.get_atom_name(atom).ok()?.reply().ok()?;
        let name = String::from_utf8_lossy(&reply.name).into_owned();
        self.names.insert(atom, name.clone());
        Some(name)
    }

    /// The atom named `name`.
    fn atom(&self, name: &str) -> Result<u32, String> {
        let reply = self.conn.intern_atom(false, name.as_bytes()).map_err(x_error)?.reply();
        Ok(reply.map_err(x_error)?.atom)
    }

    /// The X program's `TARGETS`, in `property` of the selection window
    /// (`NONE`: it gave none): the display's selection is its, in the
    /// forms they are.
    fn read_targets(&mut self, state: &mut State, property: u32) -> Result<(), String> {
        let mut atoms = Vec::new();
        if property != x11rb::NONE {
            let reply = self
                .conn
                .get_property(true, self.selection_window, property, AtomEnum::ATOM, 0, 4096)
                .map_err(x_error)?
                .reply();
            if let Ok(r) = reply {
                atoms = r.value32().map(Iterator::collect).unwrap_or_default();
            }
        }
        let mut targets = HashMap::new();
        for atom in atoms {
            let Some(name) = self.name(atom) else { continue };
            let forms: &[&str] = match name.as_str() {
                "UTF8_STRING" => &["text/plain;charset=utf-8", "UTF8_STRING"],
                "STRING" | "TEXT" => &["text/plain"],
                n if n.contains('/') => &[n],
                _ => &[],
            };
            for form in forms {
                // `UTF8_STRING` before `STRING` or `TEXT`, whichever came
                // first: a form is taken from the best target giving it.
                let better = !targets.contains_key(*form) || name == "UTF8_STRING";
                if better {
                    targets.insert((*form).to_string(), atom);
                }
            }
        }
        let mut forms: Vec<String> = targets.keys().cloned().collect();
        forms.sort();
        self.targets = targets;
        state.x_selection(Some(forms));
        Ok(())
    }

    /// The next form of the X program's selection to read, asked for.
    fn read_next(&mut self) -> Result<(), String> {
        while let Some((form, fd)) = self.reads.pop_front() {
            // A form the selection has not: nothing (its `fd` closed).
            let Some(&target) = self.targets.get(&form) else { continue };
            self.conn
                .convert_selection(
                    self.selection_window,
                    self.atoms.CLIPBOARD,
                    target,
                    self.atoms._FWE_SELECTION,
                    x11rb::CURRENT_TIME,
                )
                .map_err(x_error)?;
            self.reading = Some(Incoming { fd, data: Vec::new(), incr: false });
            return Ok(());
        }
        Ok(())
    }

    /// The selection's converted data, or its next part, in the selection
    /// window's property (`given`: else the conversion was refused).
    fn read_part(&mut self, given: bool) -> Result<(), String> {
        let Some(reading) = self.reading.as_mut() else { return Ok(()) };
        let mut ended = !given;
        if given {
            let reply = self
                .conn
                .get_property(
                    true,
                    self.selection_window,
                    self.atoms._FWE_SELECTION,
                    AtomEnum::ANY,
                    0,
                    (MOST / 4) as u32,
                )
                .map_err(x_error)?
                .reply()
                .map_err(x_error)?;
            if reply.type_ == self.atoms.INCR && !reading.incr {
                // In parts: each comes as the property, deleted above, is
                // written again; the last is empty.
                reading.incr = true;
            } else {
                reading.data.extend_from_slice(&reply.value);
                ended = !reading.incr || reply.value.is_empty() || reading.data.len() > MOST;
            }
        }
        if ended {
            let Some(reading) = self.reading.take() else { return Ok(()) };
            if given && reading.data.len() <= MOST {
                super::data::write_out(reading.fd, reading.data);
            }
            self.read_next()?;
        }
        Ok(())
    }

    /// An X program's request of the window manager's `CLIPBOARD`: the
    /// display's selection, in the form its target names, read from its
    /// owner through a pipe ([`Xwm::converted`]); refused for another
    /// selection or a target it has no form for.
    fn convert(&mut self, state: &mut State, e: SelectionRequestEvent) -> Result<(), String> {
        let mut request = e;
        // (A client of before ICCCM's version 2 names no property.)
        if request.property == x11rb::NONE {
            request.property = request.target;
        }
        if e.selection != self.atoms.CLIPBOARD || !self.owns {
            return self.notify(&request, false);
        }
        let forms = state.selection_forms();
        let has = |f: &str| forms.iter().any(|g| g == f);
        let utf8 = ["text/plain;charset=utf-8", "UTF8_STRING"].into_iter().find(|f| has(f));
        let plain = has("text/plain").then_some("text/plain");
        if request.target == self.atoms.TARGETS {
            let mut targets = vec![self.atoms.TARGETS];
            if utf8.is_some() || plain.is_some() {
                targets.extend([self.atoms.UTF8_STRING, AtomEnum::STRING.into(), self.atoms.TEXT]);
            }
            for form in forms.iter().filter(|f| f.contains('/') && !f.starts_with("text/plain")) {
                targets.push(self.atom(form)?);
            }
            self.conn
                .change_property32(
                    PropMode::REPLACE,
                    request.requestor,
                    request.property,
                    AtomEnum::ATOM,
                    &targets,
                )
                .map_err(x_error)?;
            return self.notify(&request, true);
        }
        let name = self.name(request.target).unwrap_or_default();
        let (form, latin1) = match name.as_str() {
            "UTF8_STRING" => (utf8.or(plain), false),
            "STRING" | "TEXT" => match plain {
                Some(p) => (Some(p), false),
                None => (utf8, true),
            },
            n if n.contains('/') && has(n) => (Some(n), false),
            _ => (None, false),
        };
        let Some(form) = form.map(str::to_string) else {
            return self.notify(&request, false);
        };
        let Some((r, w)) = super::data::pipe() else { return self.notify(&request, false) };
        state.selection_send(form, w);
        self.outgoing.push(Outgoing {
            pipe: Some(r),
            data: Vec::new(),
            sent: None,
            latin1,
            request,
        });
        Ok(())
    }

    /// Read what the pipes of the conversions for X programs hold; each
    /// whose data is all read is given to its program, whole or in parts.
    fn converted(&mut self) -> Result<(), String> {
        let mut buf = vec![0u8; 65536];
        let mut i = 0;
        while i < self.outgoing.len() {
            let o = &mut self.outgoing[i];
            let Some(pipe) = &o.pipe else {
                i += 1;
                continue;
            };
            let ended = loop {
                // SAFETY: a read into a buffer of its length.
                let n = unsafe { libc::read(pipe.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    o.data.extend_from_slice(&buf[..n as usize]);
                    if o.data.len() > MOST {
                        break Some(false);
                    }
                    continue;
                }
                let again = n < 0
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock;
                break (!again).then_some(true);
            };
            match ended {
                None => i += 1,
                Some(false) => {
                    let o = self.outgoing.remove(i);
                    self.notify(&o.request, false)?;
                }
                Some(true) => {
                    o.pipe = None;
                    if o.latin1 {
                        let text = String::from_utf8_lossy(&o.data);
                        o.data = text.chars().map(|c| u8::try_from(c).unwrap_or(b'?')).collect();
                    }
                    if self.give(i)? {
                        self.outgoing.remove(i);
                    } else {
                        i += 1;
                    }
                }
            }
        }
        Ok(())
    }

    /// Conversion `i`'s data, all read, given to its program: whole, or in
    /// parts where it is larger than a request carries (`INCR`, each part
    /// as the program deletes the last). Whether the conversion is done.
    fn give(&mut self, i: usize) -> Result<bool, String> {
        let o = &self.outgoing[i];
        let r = o.request;
        let target = if o.latin1 { AtomEnum::STRING.into() } else { r.target };
        if o.data.len() + 1024 <= self.conn.maximum_request_bytes() {
            self.conn
                .change_property8(PropMode::REPLACE, r.requestor, r.property, target, &o.data)
                .map_err(x_error)?;
            self.notify(&r, true)?;
            return Ok(true);
        }
        self.conn
            .change_window_attributes(
                r.requestor,
                &ChangeWindowAttributesAux::new().event_mask(EventMask::PROPERTY_CHANGE),
            )
            .map_err(x_error)?;
        let len = u32::try_from(o.data.len()).unwrap_or(u32::MAX);
        self.conn
            .change_property32(PropMode::REPLACE, r.requestor, r.property, self.atoms.INCR, &[len])
            .map_err(x_error)?;
        self.outgoing[i].sent = Some(0);
        self.notify(&r, true)?;
        Ok(false)
    }

    /// Conversion `i`'s next part, its program having taken the last; the
    /// last part is empty.
    fn send_part(&mut self, i: usize) -> Result<(), String> {
        let part = self.conn.maximum_request_bytes().saturating_sub(1024).clamp(4096, 1 << 20);
        let o = &self.outgoing[i];
        let (r, sent) = (o.request, o.sent.unwrap_or(0));
        let target = if o.latin1 { AtomEnum::STRING.into() } else { r.target };
        let end = (sent + part).min(o.data.len());
        self.conn
            .change_property8(
                PropMode::REPLACE,
                r.requestor,
                r.property,
                target,
                &o.data[sent..end],
            )
            .map_err(x_error)?;
        if sent == end {
            self.outgoing.remove(i);
        } else {
            self.outgoing[i].sent = Some(end);
        }
        Ok(())
    }

    /// The program that asked for a conversion told it is done (`given`),
    /// or refused.
    fn notify(&self, r: &SelectionRequestEvent, given: bool) -> Result<(), String> {
        let event = SelectionNotifyEvent {
            response_type: SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time: r.time,
            requestor: r.requestor,
            selection: r.selection,
            target: r.target,
            property: if given { r.property } else { x11rb::NONE },
        };
        self.conn.send_event(false, r.requestor, EventMask::NO_EVENT, event).map_err(x_error)?;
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
