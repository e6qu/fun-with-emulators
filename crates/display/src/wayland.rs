//! The Wayland compositor: clients' surfaces, the shared memory their
//! pixels are in, and the shell's toplevels, each of which the windowing
//! side ([`crate::window`]) shows as a window of its own.
//!
//! It runs on a thread of its own ([`run`]), waiting on the listening
//! socket, the clients' connections, its test interface's socket and a
//! pipe the windowing side wakes it by. What it tells the windowing side
//! ([`ToUi`]) and what that side tells it ([`FromUi`]: input, a window's
//! size, its close) cross on channels.
//!
//! A client's pool of shared memory is a descriptor it passes: a guest's
//! memfd reaches the compositor as the first extent of its data in fwe's
//! file store, which the compositor maps with the rest of the file
//! ([`fwe_kernel::filestore::data::map_for_host`]); another file is read
//! where a frame is. A surface's contents are copied as it commits, and
//! the buffer is released then.

use std::collections::HashMap;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use wayland_protocols::xdg::shell::server::{
    xdg_popup, xdg_positioner, xdg_surface, xdg_toplevel, xdg_wm_base,
};
use wayland_server::backend::{ClientData, ClientId, DisconnectReason, ObjectId};
use wayland_server::protocol::{
    wl_buffer, wl_callback, wl_compositor, wl_keyboard, wl_output, wl_pointer, wl_region, wl_seat,
    wl_shm, wl_shm_pool, wl_surface,
};
use wayland_server::{
    Client, DataInit, Dispatch, Display, DisplayHandle, GlobalDispatch, ListeningSocket, New,
    Resource, WEnum,
};

/// A window, as both sides name it.
pub type WindowId = u64;

/// What the compositor tells the windowing side.
#[derive(Debug)]
pub enum ToUi {
    /// A toplevel's first contents: make its window.
    Open {
        window: WindowId,
        title: String,
        width: u32,
        height: u32,
    },
    /// New contents for a window: `width`×`height` pixels, 4 bytes each
    /// (B, G, R, A in memory), `stride` bytes a row.
    Frame {
        window: WindowId,
        width: u32,
        height: u32,
        stride: u32,
        pixels: Arc<[u8]>,
    },
    Title {
        window: WindowId,
        title: String,
    },
    Close {
        window: WindowId,
    },
}

/// What the windowing side tells the compositor.
#[derive(Debug)]
pub enum FromUi {
    /// The pointer is at (`x`, `y`) in the window's surface, in its pixels.
    Pointer {
        window: WindowId,
        x: f64,
        y: f64,
    },
    PointerLeft {
        window: WindowId,
    },
    /// A button, by Linux's code (`BTN_LEFT` 0x110 and on).
    Button {
        window: WindowId,
        button: u32,
        pressed: bool,
    },
    /// Scrolling, in surface pixels (positive is down or right).
    Scroll {
        window: WindowId,
        dx: f64,
        dy: f64,
    },
    /// A key, by Linux's evdev code.
    Key {
        window: WindowId,
        code: u32,
        pressed: bool,
    },
    /// The modifiers held, as the keymap's masks.
    Modifiers {
        window: WindowId,
        depressed: u32,
        locked: u32,
    },
    Focused {
        window: WindowId,
        focused: bool,
    },
    /// The user resized the window, to this size in surface pixels.
    Resized {
        window: WindowId,
        width: u32,
        height: u32,
    },
    /// The user asked the window to close.
    CloseAsked {
        window: WindowId,
    },
    /// The window is on the screen (`shown`), or no longer.
    Shown {
        window: WindowId,
        shown: bool,
    },
}

/// The other side of the windowing channel, and how to wake it.
pub struct UiLink {
    pub to_ui: Sender<ToUi>,
    /// Called after each batch sent, to have the windowing side read them.
    pub wake_ui: Box<dyn Fn() + Send>,
    pub from_ui: Receiver<FromUi>,
    /// Written by the windowing side after it sends, to wake the
    /// compositor.
    pub wake: OwnedFd,
    /// Asked each minute that no client is connected: whether to end
    /// ([`run`] returns).
    pub ends_when_idle: Box<dyn Fn() -> bool + Send>,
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
struct Buffer {
    pool: Arc<Mutex<Pool>>,
    offset: usize,
    width: u32,
    height: u32,
    stride: u32,
}

/// What a surface is to the shell.
#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    #[default]
    None,
    Toplevel(WindowId),
}

/// A surface's state: pending, then current at a commit.
#[derive(Default)]
struct Surface {
    pending_buffer: Option<Option<wl_buffer::WlBuffer>>,
    buffer: Option<wl_buffer::WlBuffer>,
    frames: Vec<wl_callback::WlCallback>,
    role: Role,
    /// The toplevel's configure acknowledged, so its contents may show.
    configured: bool,
}

/// A toplevel window.
struct Window {
    surface: wl_surface::WlSurface,
    toplevel: xdg_toplevel::XdgToplevel,
    xdg_surface: xdg_surface::XdgSurface,
    title: String,
    opened: bool,
    /// The window side shows it.
    shown: bool,
    /// Its latest contents: width, height, stride and pixels.
    last: Option<(u32, u32, u32, Arc<[u8]>)>,
}

/// The compositor's state.
pub struct State {
    surfaces: HashMap<ObjectId, Surface>,
    windows: HashMap<WindowId, Window>,
    next_window: WindowId,
    serial: u32,
    seats: Vec<wl_seat::WlSeat>,
    pointers: Vec<wl_pointer::WlPointer>,
    keyboards: Vec<wl_keyboard::WlKeyboard>,
    /// The window the pointer is over, and the keyboard's.
    pointer_in: Option<WindowId>,
    keyboard_in: Option<WindowId>,
    to_ui: Sender<ToUi>,
    started: std::time::Instant,
}

impl State {
    fn next_serial(&mut self) -> u32 {
        self.serial = self.serial.wrapping_add(1);
        self.serial
    }

    fn now_ms(&self) -> u32 {
        self.started.elapsed().as_millis() as u32
    }

    /// A surface's commit: its pending state becomes current; a toplevel's
    /// contents go to its window.
    fn commit(&mut self, surface: &wl_surface::WlSurface) {
        let id = surface.id();
        let Some(s) = self.surfaces.get_mut(&id) else { return };
        if let Some(b) = s.pending_buffer.take() {
            if let Some(old) = s.buffer.take()
                && Some(&old) != b.as_ref()
            {
                old.release();
            }
            s.buffer = b;
        }
        let Role::Toplevel(window) = s.role else {
            // Contents of no window yet: their frames are done at once.
            let now = self.now_ms();
            for f in self
                .surfaces
                .get_mut(&id)
                .map(|s| std::mem::take(&mut s.frames))
                .unwrap_or_default()
            {
                f.done(now);
            }
            return;
        };
        if !s.configured {
            return;
        }
        let frame = s.buffer.as_ref().and_then(|b| b.data::<Buffer>()).and_then(|b| {
            let pool = b.pool.lock().ok()?;
            let len = (b.stride as usize).checked_mul(b.height as usize)?;
            let pixels = pool.read(b.offset, len)?;
            Some((b.width, b.height, b.stride, pixels))
        });
        // The contents are copied: the buffer is the client's again.
        if let Some(b) = s.buffer.take() {
            b.release();
        }
        let frames = std::mem::take(&mut s.frames);
        let Some(w) = self.windows.get_mut(&window) else { return };
        if let Some((width, height, stride, pixels)) = frame {
            let pixels: Arc<[u8]> = pixels.into();
            w.last = Some((width, height, stride, pixels.clone()));
            if !w.opened {
                w.opened = true;
                let _ =
                    self.to_ui.send(ToUi::Open { window, title: w.title.clone(), width, height });
            }
            let _ = self.to_ui.send(ToUi::Frame { window, width, height, stride, pixels });
        }
        let now = self.now_ms();
        for f in frames {
            f.done(now);
        }
    }

    /// Configure toplevel `window` at `width`×`height` (0 for the client's
    /// choice), activated or not.
    fn configure(&mut self, window: WindowId, width: u32, height: u32, activated: bool) {
        let serial = self.next_serial();
        let Some(w) = self.windows.get(&window) else { return };
        let mut states = Vec::new();
        if activated {
            states.extend((xdg_toplevel::State::Activated as u32).to_ne_bytes());
        }
        w.toplevel.configure(width as i32, height as i32, states);
        w.xdg_surface.configure(serial);
    }

    fn window_surface(&self, window: WindowId) -> Option<wl_surface::WlSurface> {
        self.windows.get(&window).map(|w| w.surface.clone())
    }

    /// Input from the windowing side.
    fn input(&mut self, event: FromUi) {
        match event {
            FromUi::Pointer { window, x, y } => {
                let Some(surface) = self.window_surface(window) else { return };
                let now = self.now_ms();
                if self.pointer_in != Some(window) {
                    let serial = self.next_serial();
                    for p in self.pointers_of(&surface) {
                        p.enter(serial, &surface, x, y);
                        p.frame();
                    }
                    self.pointer_in = Some(window);
                } else {
                    for p in self.pointers_of(&surface) {
                        p.motion(now, x, y);
                        p.frame();
                    }
                }
            }
            FromUi::PointerLeft { window } => {
                let Some(surface) = self.window_surface(window) else { return };
                if self.pointer_in == Some(window) {
                    let serial = self.next_serial();
                    for p in self.pointers_of(&surface) {
                        p.leave(serial, &surface);
                        p.frame();
                    }
                    self.pointer_in = None;
                }
            }
            FromUi::Button { window, button, pressed } => {
                let Some(surface) = self.window_surface(window) else { return };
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
            FromUi::Scroll { window, dx, dy } => {
                let Some(surface) = self.window_surface(window) else { return };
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
            FromUi::Key { window, code, pressed } => {
                let Some(surface) = self.window_surface(window) else { return };
                let (serial, now) = (self.next_serial(), self.now_ms());
                let state = if pressed {
                    wl_keyboard::KeyState::Pressed
                } else {
                    wl_keyboard::KeyState::Released
                };
                for k in self.keyboards_of(&surface) {
                    k.key(serial, now, code, state);
                }
            }
            FromUi::Modifiers { window, depressed, locked } => {
                let Some(surface) = self.window_surface(window) else { return };
                let serial = self.next_serial();
                for k in self.keyboards_of(&surface) {
                    k.modifiers(serial, depressed, 0, locked, 0);
                }
            }
            FromUi::Focused { window, focused } => {
                let Some(surface) = self.window_surface(window) else { return };
                let serial = self.next_serial();
                if focused {
                    if let Some(old) = self.keyboard_in.take()
                        && let Some(old_surface) = self.window_surface(old)
                    {
                        for k in self.keyboards_of(&old_surface) {
                            k.leave(serial, &old_surface);
                        }
                    }
                    for k in self.keyboards_of(&surface) {
                        k.enter(serial, &surface, Vec::new());
                    }
                    self.keyboard_in = Some(window);
                } else if self.keyboard_in == Some(window) {
                    for k in self.keyboards_of(&surface) {
                        k.leave(serial, &surface);
                    }
                    self.keyboard_in = None;
                }
                self.configure(window, 0, 0, focused);
            }
            FromUi::Resized { window, width, height } => {
                let active = self.keyboard_in == Some(window);
                self.configure(window, width, height, active);
            }
            FromUi::CloseAsked { window } => {
                if let Some(w) = self.windows.get(&window) {
                    w.toplevel.close();
                }
            }
            FromUi::Shown { window, shown } => {
                if let Some(w) = self.windows.get_mut(&window) {
                    w.shown = shown;
                }
            }
        }
    }

    /// A command of the display's test interface, and its answer (see
    /// [`run`]'s `control`).
    fn control(&mut self, line: &str) -> String {
        let words: Vec<&str> = line.split_whitespace().collect();
        let known: std::collections::HashSet<WindowId> = self.windows.keys().copied().collect();
        let window = |i: usize| -> Result<WindowId, String> {
            let id: WindowId = words
                .get(i)
                .and_then(|w| w.parse().ok())
                .ok_or_else(|| format!("error: no window number in {line:?}\n"))?;
            if known.contains(&id) { Ok(id) } else { Err(format!("error: no window {id}\n")) }
        };
        let number = |i: usize| -> Result<f64, String> {
            words
                .get(i)
                .and_then(|w| w.parse().ok())
                .ok_or_else(|| format!("error: no number in {line:?}\n"))
        };
        let answer = (|| -> Result<String, String> {
            match words.first().copied() {
                Some("windows") => {
                    let mut ids: Vec<&WindowId> = self.windows.keys().collect();
                    ids.sort();
                    Ok(ids
                        .into_iter()
                        .map(|id| {
                            let w = &self.windows[id];
                            let (width, height) = w.last.as_ref().map_or((0, 0), |l| (l.0, l.1));
                            let shown = if w.shown { "shown" } else { "hidden" };
                            format!("{id} {width}x{height} {shown} {}\n", w.title)
                        })
                        .collect())
                }
                Some("capture") => {
                    let id = window(1)?;
                    let path = words.get(2).ok_or("error: no file to capture to\n")?;
                    let (width, height, stride, pixels) =
                        self.windows[&id].last.clone().ok_or("error: nothing drawn yet\n")?;
                    std::fs::write(path, ppm(width, height, stride, &pixels))
                        .map_err(|e| format!("error: {path}: {e}\n"))?;
                    Ok("ok\n".into())
                }
                Some("focus") => {
                    self.input(FromUi::Focused { window: window(1)?, focused: true });
                    Ok("ok\n".into())
                }
                Some("key") => {
                    let id = window(1)?;
                    let code = number(2)? as u32;
                    if self.keyboard_in != Some(id) {
                        self.input(FromUi::Focused { window: id, focused: true });
                    }
                    self.input(FromUi::Key { window: id, code, pressed: true });
                    self.input(FromUi::Key { window: id, code, pressed: false });
                    Ok("ok\n".into())
                }
                Some("click") => {
                    let id = window(1)?;
                    let (x, y) = (number(2)?, number(3)?);
                    self.input(FromUi::Pointer { window: id, x, y });
                    self.input(FromUi::Button { window: id, button: 0x110, pressed: true });
                    self.input(FromUi::Button { window: id, button: 0x110, pressed: false });
                    Ok("ok\n".into())
                }
                Some("resize") => {
                    let id = window(1)?;
                    let (width, height) = (number(2)? as u32, number(3)? as u32);
                    self.input(FromUi::Resized { window: id, width, height });
                    Ok("ok\n".into())
                }
                Some("close") => {
                    self.input(FromUi::CloseAsked { window: window(1)? });
                    Ok("ok\n".into())
                }
                _ => Err(format!("error: unknown command {line:?}\n")),
            }
        })();
        answer.unwrap_or_else(|e| e)
    }

    /// The pointers of the client that owns `surface`.
    fn pointers_of(&self, surface: &wl_surface::WlSurface) -> Vec<wl_pointer::WlPointer> {
        let owner = surface.client().map(|c| c.id());
        self.pointers.iter().filter(|p| p.client().map(|c| c.id()) == owner).cloned().collect()
    }

    fn keyboards_of(&self, surface: &wl_surface::WlSurface) -> Vec<wl_keyboard::WlKeyboard> {
        let owner = surface.client().map(|c| c.id());
        self.keyboards.iter().filter(|k| k.client().map(|c| c.id()) == owner).cloned().collect()
    }
}

/// `width`×`height` pixels (B, G, R, A bytes, `stride` a row) as a binary
/// PPM image.
fn ppm(width: u32, height: u32, stride: u32, pixels: &[u8]) -> Vec<u8> {
    let mut out = format!("P6\n{width} {height}\n255\n").into_bytes();
    for y in 0..height as usize {
        for x in 0..width as usize {
            let at = y * stride as usize + x * 4;
            if let Some(p) = pixels.get(at..at + 4) {
                out.extend([p[2], p[1], p[0]]);
            }
        }
    }
    out
}

/// What the compositor keeps of a client: the count of clients connected,
/// which it is one of.
struct ClientState(Arc<std::sync::atomic::AtomicUsize>);

impl ClientData for ClientState {
    fn initialized(&self, _client_id: ClientId) {}
    fn disconnected(&self, _client_id: ClientId, _reason: DisconnectReason) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The keymap clients are given (an XKB keymap, text), with its NUL.
fn keymap() -> &'static [u8] {
    concat!(include_str!("us.xkb"), "\0").as_bytes()
}

/// A file holding `data`, for a client to map.
fn sealed_file(data: &[u8]) -> std::io::Result<OwnedFd> {
    use std::io::Write;
    let path = std::env::temp_dir().join(format!("fwe-display-keymap-{}", std::process::id()));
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

/// How often an idle compositor asks whether to end.
const IDLE_CHECK_MS: i32 = 60_000;

/// Serve Wayland clients on `socket`, with the windowing side at `ui`,
/// until the process ends or, with no client connected, `ui` says to end
/// (the sockets are removed first).
///
/// The display's test interface is socket `control`: a connection there
/// sends one command line and reads the answer, until the display closes
/// it:
/// - `windows`: a line for each toplevel, `ID WIDTHxHEIGHT shown|hidden
///   TITLE` (its latest contents' size, and whether the Mac shows it);
/// - `capture ID FILE`: its latest contents, as a PPM image;
/// - `focus ID`, `key ID CODE` (a press and release, by Linux's evdev
///   code), `click ID X Y` (the left button, at surface pixels),
///   `resize ID WIDTH HEIGHT`, `close ID` (as the user asks it):
///   input, as from the Mac.
///
/// Each answers `ok`, or a line that starts `error:`.
pub fn run(socket: &Path, control: &Path, ui: UiLink) -> Result<(), String> {
    let mut display: Display<State> = Display::new().map_err(|e| e.to_string())?;
    let dh = display.handle();
    dh.create_global::<State, wl_compositor::WlCompositor, ()>(6, ());
    dh.create_global::<State, wl_shm::WlShm, ()>(1, ());
    dh.create_global::<State, xdg_wm_base::XdgWmBase, ()>(6, ());
    dh.create_global::<State, wl_seat::WlSeat, ()>(7, ());
    dh.create_global::<State, wl_output::WlOutput, ()>(4, ());
    let _ = std::fs::remove_file(socket);
    let listener = ListeningSocket::bind_absolute(socket.to_path_buf())
        .map_err(|e| format!("{}: {e}", socket.display()))?;
    let mut state = State {
        surfaces: HashMap::new(),
        windows: HashMap::new(),
        next_window: 1,
        serial: 0,
        seats: Vec::new(),
        pointers: Vec::new(),
        keyboards: Vec::new(),
        pointer_in: None,
        keyboard_in: None,
        to_ui: ui.to_ui,
        started: std::time::Instant::now(),
    };
    let _ = std::fs::remove_file(control);
    let control_listener = std::os::unix::net::UnixListener::bind(control)
        .map_err(|e| format!("{}: {e}", control.display()))?;
    control_listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let clients = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    loop {
        let idle = clients.load(std::sync::atomic::Ordering::Relaxed) == 0;
        let mut fds = [
            libc::pollfd { fd: listener.as_fd().as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd {
                fd: display.backend().poll_fd().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd { fd: ui.wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: control_listener.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        let timeout = if idle { IDLE_CHECK_MS } else { -1 };
        // SAFETY: four pollfds, as the count says.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll: {e}"));
        }
        if n == 0 && idle && (ui.ends_when_idle)() {
            let _ = std::fs::remove_file(socket);
            let _ = std::fs::remove_file(control);
            return Ok(());
        }
        if fds[3].revents != 0 {
            while let Ok((stream, _)) = control_listener.accept() {
                serve_control(&mut state, stream);
            }
        }
        if fds[0].revents != 0 {
            while let Ok(Some(stream)) = listener.accept() {
                clients.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let state = Arc::new(ClientState(clients.clone()));
                if dh.clone().insert_client(stream, state).is_err() {
                    clients.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        if fds[2].revents != 0 {
            let mut buf = [0u8; 64];
            // SAFETY: a read into a buffer of its length.
            unsafe { libc::read(ui.wake.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            while let Ok(event) = ui.from_ui.try_recv() {
                state.input(event);
            }
        }
        display.dispatch_clients(&mut state).map_err(|e| e.to_string())?;
        display.flush_clients().map_err(|e| e.to_string())?;
        (ui.wake_ui)();
    }
}

/// One command on a connection to the test interface, answered.
fn serve_control(state: &mut State, stream: std::os::unix::net::UnixStream) {
    use std::io::{BufRead, Write};
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let mut line = String::new();
    let mut reader = std::io::BufReader::new(&stream);
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let answer = state.control(line.trim_end());
    let _ = (&stream).write_all(answer.as_bytes());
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
                state.surfaces.insert(surface.id(), Surface::default());
            }
            wl_compositor::Request::CreateRegion { id } => {
                data_init.init(id, ());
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
        match request {
            wl_surface::Request::Attach { buffer, .. } => {
                if let Some(s) = state.surfaces.get_mut(&surface.id()) {
                    s.pending_buffer = Some(buffer);
                }
            }
            wl_surface::Request::Frame { callback } => {
                let cb = data_init.init(callback, ());
                if let Some(s) = state.surfaces.get_mut(&surface.id()) {
                    s.frames.push(cb);
                }
            }
            wl_surface::Request::Commit => state.commit(surface),
            _ => {}
        }
    }

    fn destroyed(state: &mut Self, _: ClientId, surface: &wl_surface::WlSurface, _: &()) {
        state.surfaces.remove(&surface.id());
    }
}

impl Dispatch<wl_region::WlRegion, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &wl_region::WlRegion,
        _: wl_region::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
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

// --- wl_shm, wl_shm_pool, wl_buffer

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
                let ok_format = matches!(
                    format,
                    WEnum::Value(wl_shm::Format::Argb8888 | wl_shm::Format::Xrgb8888)
                );
                let sizes = (u32::try_from(width), u32::try_from(height), u32::try_from(stride));
                match (ok_format, usize::try_from(offset), sizes) {
                    (true, Ok(offset), (Ok(width), Ok(height), Ok(stride)))
                        if width > 0 && height > 0 && stride >= width * 4 =>
                    {
                        let buffer = Buffer { pool: pool.clone(), offset, width, height, stride };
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

// --- xdg_wm_base, xdg_surface, xdg_toplevel, xdg_positioner, xdg_popup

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
                data_init.init(id, surface);
            }
            xdg_wm_base::Request::CreatePositioner { id } => {
                data_init.init(id, ());
            }
            _ => {}
        }
    }
}

impl Dispatch<xdg_surface::XdgSurface, wl_surface::WlSurface> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        xdg: &xdg_surface::XdgSurface,
        request: xdg_surface::Request,
        surface: &wl_surface::WlSurface,
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            xdg_surface::Request::GetToplevel { id } => {
                let window = state.next_window;
                state.next_window += 1;
                let toplevel = data_init.init(id, window);
                if let Some(s) = state.surfaces.get_mut(&surface.id()) {
                    s.role = Role::Toplevel(window);
                }
                state.windows.insert(
                    window,
                    Window {
                        surface: surface.clone(),
                        toplevel,
                        xdg_surface: xdg.clone(),
                        title: String::new(),
                        opened: false,
                        shown: false,
                        last: None,
                    },
                );
                state.configure(window, 0, 0, false);
            }
            xdg_surface::Request::GetPopup { id, .. } => {
                // Popups are shown as their own windows by a later change;
                // until then the client is told it is dismissed.
                let popup = data_init.init(id, ());
                popup.popup_done();
            }
            xdg_surface::Request::AckConfigure { .. } => {
                if let Some(s) = state.surfaces.get_mut(&surface.id()) {
                    s.configured = true;
                }
            }
            _ => {}
        }
    }
}

impl Dispatch<xdg_toplevel::XdgToplevel, WindowId> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &xdg_toplevel::XdgToplevel,
        request: xdg_toplevel::Request,
        window: &WindowId,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if let xdg_toplevel::Request::SetTitle { title } = request
            && let Some(w) = state.windows.get_mut(window)
        {
            w.title = title.clone();
            if w.opened {
                let _ = state.to_ui.send(ToUi::Title { window: *window, title });
            }
        }
    }

    fn destroyed(state: &mut Self, _: ClientId, _: &xdg_toplevel::XdgToplevel, window: &WindowId) {
        if let Some(w) = state.windows.remove(window) {
            if let Some(s) = state.surfaces.get_mut(&w.surface.id()) {
                s.role = Role::None;
            }
            if w.opened {
                let _ = state.to_ui.send(ToUi::Close { window: *window });
            }
        }
    }
}

impl Dispatch<xdg_positioner::XdgPositioner, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &xdg_positioner::XdgPositioner,
        _: xdg_positioner::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
    }
}

impl Dispatch<xdg_popup::XdgPopup, ()> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &xdg_popup::XdgPopup,
        _: xdg_popup::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
    }
}

// --- wl_seat, wl_pointer, wl_keyboard, wl_output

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
                if let Ok(fd) = sealed_file(keymap()) {
                    k.keymap(wl_keyboard::KeymapFormat::XkbV1, fd.as_fd(), keymap().len() as u32);
                }
                if k.version() >= 4 {
                    k.repeat_info(30, 500);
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
        _: &mut Self,
        _: &Client,
        _: &wl_pointer::WlPointer,
        _: wl_pointer::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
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

impl GlobalDispatch<wl_output::WlOutput, ()> for State {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<wl_output::WlOutput>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        let output = data_init.init(resource, ());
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
        output.mode(wl_output::Mode::Current | wl_output::Mode::Preferred, 1920, 1080, 60000);
        if output.version() >= 2 {
            output.scale(1);
            output.done();
        }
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
}
