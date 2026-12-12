//! The Wayland compositor: clients' surfaces, the shared memory their
//! pixels are in, the shell's toplevels and popups, each of which the
//! windowing side ([`crate::window`]) shows as a window of its own, and the
//! seat, whose input the windowing side gives.
//!
//! It runs on a thread of its own ([`run`]), waiting on the listening
//! socket, the clients' connections, its test interface's socket and a
//! pipe the windowing side wakes it by. What it tells the windowing side
//! ([`ToUi`]) and what that side tells it ([`FromUi`]) cross on channels.
//!
//! - **Surfaces** ([`surface`]) are layers: a window is its root surface
//!   and the subsurfaces under and over it, each a layer of the window
//!   side's with contents of its own ([`ToUi::Contents`]), placed by
//!   [`ToUi::Layers`] (in the window's points: Wayland's logical units). A
//!   surface's contents are copied from its buffer as it commits, and the
//!   buffer released then; a synchronized subsurface's state is applied
//!   with its parent's.
//! - **Shared memory** ([`shm`]): a client's pool is a descriptor it
//!   passes. A guest's memfd reaches the compositor as the first extent of
//!   its data in fwe's file store, which the compositor maps with the rest
//!   of the file ([`fwe_kernel::filestore::data::map_for_host`]); another
//!   file is read where a frame is.
//! - **The shell** ([`shell`]): a toplevel is a window the size of its
//!   window geometry. One whose decorations the compositor draws
//!   (`xdg-decoration`'s server-side mode) is a titled window of the
//!   Mac's; one that draws its own (a GTK program) is a borderless one
//!   with the Mac's shadow, its own shadows outside its geometry not
//!   shown. A popup is a child window placed by its positioner.
//! - **Frames** are paced by the display: a surface's frame callbacks
//!   are done at the next refresh of the screen after its commit. How
//!   long they wait, how late refreshes come and how long each pass of
//!   the display's loop works (the longest by part) are counted
//!   ([`Pacing`], the test interface's `frames`).
//! - **The seat** ([`seat`]): the pointer's surface is the topmost layer
//!   under it whose input region holds it; the keyboard's is the focused
//!   window's, or the topmost popup that grabbed it. One window has the
//!   keyboard: the one it leaves is no longer active. Keys for an X window
//!   wait for X's input focus on it, and are dropped if the keyboard
//!   leaves it first; those the test interface types into a window take
//!   the keyboard back to it, whatever the Mac made key meanwhile.
//! - **The cursor** ([`cursor`]) is the program's, over its surfaces.
//! - **The clipboard** ([`data`]) is the Mac's pasteboard, both ways.
//! - **X programs** reach the display's Xwayland ([`xwayland`]), whose
//!   windows the display's window manager ([`xwm`]) makes the
//!   compositor's.
//! - **dma-bufs** ([`dmabuf`]): the feedback names the GPU's render node,
//!   where OpenGL programs find the GPU; a buffer of a dma-buf of fwe's
//!   Vulkan driver is read as a pool's, once the GPU's writes are done.

mod cursor;
mod data;
mod dmabuf;
mod output;
mod seat;
mod shell;
mod shm;
mod surface;
mod xwayland;
mod xwm;

use std::collections::HashMap;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender};
use wayland_server::backend::{ClientData, ClientId, DisconnectReason, ObjectId};
use wayland_server::protocol::{wl_keyboard, wl_pointer, wl_seat};
use wayland_server::{Display, ListeningSocket};

/// A window, as both sides name it.
pub type WindowId = u64;

/// A surface, as both sides name it.
pub type SurfaceId = u64;

/// A surface's contents: `width`×`height` pixels, 4 bytes each (B, G, R, A
/// in memory, the colour premultiplied by the alpha, as Wayland's
/// ARGB8888 is), `stride` bytes a row; `opaque` for XRGB8888, whose alpha
/// bytes mean nothing.
#[derive(Debug, Clone)]
pub struct Contents {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub pixels: Arc<[u8]>,
    pub opaque: bool,
}

/// A layer of a window: a surface's contents at (`x`, `y`) in the window,
/// `width`×`height`, in the window's points, cropped to `source` (x, y,
/// width, height in the contents' pixels; all of them where `None`).
#[derive(Debug, Clone, PartialEq)]
pub struct Layer {
    pub surface: SurfaceId,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub source: Option<[f64; 4]>,
}

/// A window's limits: its least and greatest size, in points (0: none).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Limits {
    pub min: (f64, f64),
    pub max: (f64, f64),
}

/// What the compositor tells the windowing side.
#[derive(Debug)]
pub enum ToUi {
    /// A window, as its first contents are shown: a toplevel, titled and
    /// decorated by the Mac or not, or a popup at (x, y) in its parent
    /// window; `width`×`height` points.
    Open {
        window: WindowId,
        title: String,
        decorated: bool,
        popup: Option<(WindowId, f64, f64)>,
        width: f64,
        height: f64,
        limits: Limits,
    },
    /// A surface's new contents.
    Contents {
        surface: SurfaceId,
        contents: Contents,
    },
    /// A window's size and its layers, bottom first.
    Layers {
        window: WindowId,
        width: f64,
        height: f64,
        layers: Vec<Layer>,
    },
    Title {
        window: WindowId,
        title: String,
    },
    Decorated {
        window: WindowId,
        decorated: bool,
    },
    Limits {
        window: WindowId,
        limits: Limits,
    },
    /// A popup's new place in its parent.
    Moved {
        window: WindowId,
        x: f64,
        y: f64,
    },
    /// The program asks that the user's press move the window.
    Drag {
        window: WindowId,
    },
    Minimize {
        window: WindowId,
    },
    Maximize {
        window: WindowId,
        on: bool,
    },
    Fullscreen {
        window: WindowId,
        on: bool,
    },
    Close {
        window: WindowId,
    },
    /// A surface is gone: what shows it goes.
    Forget {
        surface: SurfaceId,
    },
    /// The pointer's cursor, while it is over a window.
    Cursor {
        cursor: Cursor,
    },
    /// The Mac's pasteboard read, as when a window of the display's
    /// becomes key: what it holds, if it changed, is the selection
    /// ([`FromUi::Clipboard`]).
    Pasteboard,
    /// A program's selection, for the Mac's pasteboard: each form (a MIME
    /// type of [`MAC_FORMS`]) and its bytes.
    Clipboard {
        items: Vec<(String, Vec<u8>)>,
    },
}

pub use cursor::Cursor;
pub use data::MAC_FORMS;

/// What the windowing side tells the compositor.
#[derive(Debug)]
pub enum FromUi {
    /// The pointer is at (`x`, `y`) in the window, in points.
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
    /// Scrolling, in points (positive is down or right).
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
    /// The user resized the window, to this size in points.
    Resized {
        window: WindowId,
        width: f64,
        height: f64,
    },
    /// The window's maximized and full-screen states, as the Mac has them.
    States {
        window: WindowId,
        maximized: bool,
        fullscreen: bool,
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
    /// The window's content is now at (`x`, `y`) points on the screen (from
    /// the main screen's top left).
    Moved {
        window: WindowId,
        x: f64,
        y: f64,
    },
    /// The user pressed outside a popup, or left its program: it goes.
    Dismissed {
        window: WindowId,
    },
    /// The Mac's pasteboard, changed since a window of fwe's last had the
    /// keyboard: each form, as programs name it, and its bytes. Sent
    /// before the window's [`FromUi::Focused`].
    Clipboard {
        items: Vec<(String, Vec<u8>)>,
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
    /// Asked every 5 seconds that no client is connected: whether to end
    /// ([`run`] returns).
    pub ends_when_idle: Box<dyn Fn() -> bool + Send>,
}

/// The compositor's state.
pub struct State {
    surfaces: HashMap<ObjectId, surface::Surface>,
    next_surface: SurfaceId,
    windows: HashMap<WindowId, shell::Window>,
    next_window: WindowId,
    serial: u32,
    seats: Vec<wl_seat::WlSeat>,
    outputs: Vec<wayland_server::protocol::wl_output::WlOutput>,
    pointers: Vec<wl_pointer::WlPointer>,
    keyboards: Vec<wl_keyboard::WlKeyboard>,
    /// The surface the pointer is over, and the window it is in.
    pointer_in: Option<(ObjectId, WindowId)>,
    /// The window whose program has the keyboard, and the surface that
    /// has it (its root, or a popup's).
    keyboard_in: Option<(WindowId, ObjectId)>,
    /// The screen: its size in points, its scale, and its refresh period.
    screen: output::Screen,
    /// When frame callbacks are next done (some wait).
    next_tick: Option<std::time::Instant>,
    /// How frames are paced.
    pacing: Pacing,
    to_ui: Sender<ToUi>,
    started: std::time::Instant,
    /// The display, to make offers of the selection with.
    display: wayland_server::DisplayHandle,
    data_devices: Vec<wayland_server::protocol::wl_data_device::WlDataDevice>,
    selection: data::Selection,
    /// A program's selection being read for the Mac.
    reading: Option<data::Reading>,
    /// The cursor surface, and its hotspot.
    cursor: Option<(ObjectId, (i32, i32))>,
    /// Xwayland's process, while it runs.
    xwayland: Option<i32>,
    /// The surfaces Xwayland named by serial, for its X windows.
    x_serials: HashMap<u64, ObjectId>,
    /// What the compositor asks of X windows, for the window manager.
    x_requests: Vec<xwm::Request>,
    /// The X window X's input focus is on, as the window manager set it
    /// and Xwayland answered.
    x_focus: Option<u32>,
    /// Keys for an X window that has the keyboard but not yet X's input
    /// focus: Xwayland gives keys to the window X's focus is on, so they
    /// wait for it.
    held_keys: Vec<(WindowId, seat::HeldKey)>,
}

impl State {
    fn new(to_ui: Sender<ToUi>, display: wayland_server::DisplayHandle) -> State {
        State {
            surfaces: HashMap::new(),
            next_surface: 1,
            windows: HashMap::new(),
            next_window: 1,
            serial: 0,
            seats: Vec::new(),
            outputs: Vec::new(),
            pointers: Vec::new(),
            keyboards: Vec::new(),
            pointer_in: None,
            keyboard_in: None,
            screen: output::Screen::main(),
            next_tick: None,
            pacing: Pacing::default(),
            to_ui,
            started: std::time::Instant::now(),
            display,
            data_devices: Vec::new(),
            selection: data::Selection::None,
            reading: None,
            cursor: None,
            xwayland: None,
            x_serials: HashMap::new(),
            x_requests: Vec::new(),
            x_focus: None,
            held_keys: Vec::new(),
        }
    }

    fn next_serial(&mut self) -> u32 {
        self.serial = self.serial.wrapping_add(1);
        self.serial
    }

    fn now_ms(&self) -> u32 {
        self.started.elapsed().as_millis() as u32
    }

    fn send(&self, msg: ToUi) {
        let _ = self.to_ui.send(msg);
    }

    /// Frame callbacks wait: they are done at the next refresh.
    fn frames_wait(&mut self) {
        if self.next_tick.is_none() {
            self.next_tick = Some(std::time::Instant::now() + self.screen.period);
        }
    }

    /// The refresh: every frame callback waiting is done.
    fn tick(&mut self) {
        let at = std::time::Instant::now();
        if let Some(due) = self.next_tick.take() {
            self.pacing.ticked(at.saturating_duration_since(due));
        }
        let now = self.now_ms();
        for s in self.surfaces.values_mut() {
            for (f, committed) in s.frames.drain(..) {
                f.done(now);
                self.pacing.done(at.saturating_duration_since(committed));
            }
        }
    }

    /// The window surface `id` is in, through its parents.
    fn window_of(&self, mut id: ObjectId) -> Option<WindowId> {
        for _ in 0..64 {
            match &self.surfaces.get(&id)?.role {
                surface::Role::Window(w) => return Some(*w),
                surface::Role::Subsurface(sub) => id = sub.parent.clone(),
                _ => return None,
            }
        }
        None
    }

    /// Input from the windowing side.
    fn input(&mut self, event: FromUi) {
        match event {
            FromUi::Pointer { window, x, y } => self.pointer_at(window, x, y),
            FromUi::PointerLeft { window } => {
                if self.pointer_in.as_ref().is_some_and(|(_, w)| *w == window) {
                    self.pointer_leave();
                }
            }
            FromUi::Button { window, button, pressed } => self.button(window, button, pressed),
            FromUi::Scroll { window, dx, dy } => self.scroll(window, dx, dy),
            FromUi::Key { window, code, pressed } => self.key(window, false, code, pressed),
            FromUi::Modifiers { window, depressed, locked } => {
                self.modifiers(window, false, depressed, locked)
            }
            FromUi::Focused { window, focused } => {
                // Logged, as the test interface's moves of the keyboard are:
                // the log shows what took it from a window typed into.
                if focused {
                    eprintln!("fwe-display: the Mac makes window {window} key");
                } else {
                    eprintln!("fwe-display: the Mac's key leaves window {window}");
                }
                self.focus(window, focused)
            }
            FromUi::Resized { window, width, height } => {
                self.resized(window, width, height);
            }
            FromUi::States { window, maximized, fullscreen } => {
                self.states(window, maximized, fullscreen)
            }
            FromUi::CloseAsked { window } => {
                let Some(w) = self.windows.get(&window) else { return };
                if let Some(t) = w.toplevel() {
                    t.close();
                } else if let Some(xid) = w.xid() {
                    self.x_requests.push(xwm::Request::Close { xid });
                }
            }
            FromUi::Moved { window, x, y } => {
                if let Some(xid) = self.windows.get(&window).and_then(shell::Window::xid) {
                    let (x, y) = (x.round() as i32, y.round() as i32);
                    self.x_requests.push(xwm::Request::Place { xid, x, y });
                }
            }
            FromUi::Shown { window, shown } => {
                if let Some(w) = self.windows.get_mut(&window) {
                    w.shown = shown;
                }
            }
            FromUi::Dismissed { window } => self.dismiss(window),
            FromUi::Clipboard { items } => self.mac_clipboard(items),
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
                        .filter(|id| self.windows[id].opened)
                        .map(|id| {
                            let w = &self.windows[id];
                            let (width, height) = w.size;
                            let shown = if w.shown { "shown" } else { "hidden" };
                            format!("{id} {width}x{height} {shown} [{}] {}\n", w.class, w.title)
                        })
                        .collect())
                }
                Some("capture") => {
                    let id = window(1)?;
                    let path = words.get(2).ok_or("error: no file to capture to\n")?;
                    let image = self.capture(id).ok_or("error: nothing drawn yet\n")?;
                    std::fs::write(path, image).map_err(|e| format!("error: {path}: {e}\n"))?;
                    Ok("ok\n".into())
                }
                Some("focus") => {
                    let id = window(1)?;
                    eprintln!("fwe-display: the test interface gives window {id} the keyboard");
                    self.focus(id, true);
                    Ok("ok\n".into())
                }
                Some("frames") => Ok(self.pacing.said()),
                Some("pasteboard") => {
                    self.send(ToUi::Pasteboard);
                    Ok("ok\n".into())
                }
                Some("key") => {
                    let id = window(1)?;
                    let code = number(2)? as u32;
                    if self.keyboard_in.as_ref().is_none_or(|(w, _)| *w != id) {
                        eprintln!("fwe-display: the test interface gives window {id} the keyboard");
                        self.focus(id, true);
                    }
                    self.key(id, true, code, true);
                    self.key(id, true, code, false);
                    Ok("ok\n".into())
                }
                Some("type") => {
                    let id = window(1)?;
                    let text = line.splitn(3, ' ').nth(2).unwrap_or_default();
                    let mut codes = Vec::new();
                    let mut chars = text.chars();
                    while let Some(c) = chars.next() {
                        let c = match (c, c == '\\') {
                            (_, true) => match chars.next() {
                                Some('n') => '\n',
                                Some('t') => '\t',
                                Some('\\') => '\\',
                                other => return Err(format!("error: no escape \\{other:?}\n")),
                            },
                            (c, false) => c,
                        };
                        let (code, shift) = crate::keys::typed(c)
                            .ok_or_else(|| format!("error: no key types {c:?}\n"))?;
                        codes.push(if shift { vec![42, code] } else { vec![code] });
                    }
                    for keys in codes {
                        self.press(id, &keys);
                    }
                    Ok("ok\n".into())
                }
                Some("keys") => {
                    let id = window(1)?;
                    let mut combinations = Vec::new();
                    for spec in &words[2..] {
                        let keys = crate::keys::combination(spec)
                            .ok_or_else(|| format!("error: no key {spec:?}\n"))?;
                        combinations.push(keys);
                    }
                    for keys in combinations {
                        self.press(id, &keys);
                    }
                    Ok("ok\n".into())
                }
                Some("point") => {
                    let id = window(1)?;
                    self.pointer_at(id, number(2)?, number(3)?);
                    Ok("ok\n".into())
                }
                Some("click") => {
                    let id = window(1)?;
                    let (x, y) = (number(2)?, number(3)?);
                    self.pointer_at(id, x, y);
                    self.button(id, 0x110, true);
                    self.button(id, 0x110, false);
                    Ok("ok\n".into())
                }
                Some("resize") => {
                    let id = window(1)?;
                    self.resized(id, number(2)?, number(3)?);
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

    /// Keys `codes` pressed in order with window `id` focused, then
    /// released in the opposite order, the modifiers among them held.
    fn press(&mut self, id: WindowId, codes: &[u32]) {
        if self.keyboard_in.as_ref().is_none_or(|(w, _)| *w != id) {
            eprintln!("fwe-display: the test interface gives window {id} the keyboard");
            self.focus(id, true);
        }
        let mut held = 0;
        for &code in codes {
            self.key(id, true, code, true);
            let m = crate::keys::modifier(code);
            if m != 0 {
                held |= m;
                self.modifiers(id, true, held, 0);
            }
        }
        for &code in codes.iter().rev() {
            self.key(id, true, code, false);
            let m = crate::keys::modifier(code);
            if m != 0 {
                held &= !m;
                self.modifiers(id, true, held, 0);
            }
        }
    }

    /// Window `id`'s layers composited (each surface's latest contents at
    /// its place, scaled to the window's points by the nearest pixel), as a
    /// binary PPM image the window's size in points.
    fn capture(&self, id: WindowId) -> Option<Vec<u8>> {
        let w = self.windows.get(&id)?;
        let (width, height) = (w.size.0.round() as usize, w.size.1.round() as usize);
        let mut out = vec![0f32; width * height * 3];
        let mut drawn = false;
        for (surface, layer) in &w.layers {
            let Some(c) = self.surfaces.get(surface).and_then(|s| s.contents.as_ref()) else {
                continue;
            };
            drawn = true;
            let [sx, sy, sw, sh] =
                layer.source.unwrap_or([0.0, 0.0, c.width as f64, c.height as f64]);
            for py in 0..height {
                let fy = (py as f64 + 0.5 - layer.y) / layer.height;
                if !(0.0..1.0).contains(&fy) {
                    continue;
                }
                for px in 0..width {
                    let fx = (px as f64 + 0.5 - layer.x) / layer.width;
                    if !(0.0..1.0).contains(&fx) {
                        continue;
                    }
                    let cx = (sx + fx * sw) as usize;
                    let cy = (sy + fy * sh) as usize;
                    let at = cy * c.stride as usize + cx * 4;
                    let Some(p) = c.pixels.get(at..at + 4) else { continue };
                    let a = if c.opaque { 1.0 } else { f32::from(p[3]) / 255.0 };
                    let o = (py * width + px) * 3;
                    for (k, ch) in [p[2], p[1], p[0]].into_iter().enumerate() {
                        out[o + k] = f32::from(ch) + out[o + k] * (1.0 - a);
                    }
                }
            }
        }
        if !drawn {
            return None;
        }
        let mut ppm = format!("P6\n{width} {height}\n255\n").into_bytes();
        ppm.extend(out.into_iter().map(|v| v.round().clamp(0.0, 255.0) as u8));
        Some(ppm)
    }
}

/// What the compositor keeps of a client: the count of clients connected,
/// which it is one of, and whether it is the display's Xwayland.
struct ClientState {
    clients: Arc<std::sync::atomic::AtomicUsize>,
    xwayland: bool,
}

impl ClientData for ClientState {
    fn initialized(&self, _client_id: ClientId) {}
    fn disconnected(&self, _client_id: ClientId, _reason: DisconnectReason) {
        self.clients.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// How often an idle compositor asks whether to end: soon after fwe is
/// upgraded, so the new program serves.
const IDLE_CHECK_MS: i32 = 5_000;

/// How the display paces frames: each frame callback's wait from the
/// commit that asked for it to its done, how late each refresh comes after
/// it is due, and how long each pass of the display's loop works (from
/// its `poll`'s return to the next `poll`), each as a count by bounds of
/// [`PACING_BOUNDS_MS`] and the longest; the longest pass's time by the
/// part of the pass that took it ([`Parts`]); and the test interface's
/// slowest command.
#[derive(Default)]
struct Pacing {
    waits: Spread,
    late: Spread,
    passes: Spread,
    longest_pass: Parts,
    /// The test interface's slowest command: its first word, and how long
    /// it took.
    longest_command: (String, std::time::Duration),
}

/// A pass of the display's loop, its time by part: each part's name and
/// how long it took after the one before.
#[derive(Clone, Copy)]
struct Parts {
    last: std::time::Instant,
    spent: [(&'static str, std::time::Duration); 12],
    n: usize,
}

impl Default for Parts {
    fn default() -> Parts {
        Parts::from(std::time::Instant::now())
    }
}

impl Parts {
    fn from(began: std::time::Instant) -> Parts {
        Parts { last: began, spent: [("", std::time::Duration::ZERO); 12], n: 0 }
    }

    /// Part `name` ends now.
    fn mark(&mut self, name: &'static str) {
        let now = std::time::Instant::now();
        if self.n < self.spent.len() {
            self.spent[self.n] = (name, now - self.last);
            self.n += 1;
        }
        self.last = now;
    }

    /// `NAME X ms, ...`, the parts that took a millisecond or more.
    fn said(&self) -> String {
        let parts: Vec<String> = self.spent[..self.n]
            .iter()
            .filter(|(_, d)| d.as_micros() >= 1000)
            .map(|(name, d)| format!("{name} {:.1} ms", d.as_secs_f64() * 1000.0))
            .collect();
        if parts.is_empty() { "none over 1 ms".into() } else { parts.join(", ") }
    }
}

/// The bounds, in milliseconds, [`Pacing`] counts under: a refresh at
/// 60 Hz, two and three of them, and longer.
const PACING_BOUNDS_MS: [u64; 5] = [17, 33, 50, 100, 200];

/// Durations counted under each of [`PACING_BOUNDS_MS`] and over the last,
/// and the longest.
#[derive(Default)]
struct Spread {
    counts: [u64; PACING_BOUNDS_MS.len() + 1],
    longest: std::time::Duration,
}

impl Spread {
    fn add(&mut self, d: std::time::Duration) {
        let ms = d.as_millis() as u64;
        let i = PACING_BOUNDS_MS.iter().position(|&b| ms < b).unwrap_or(PACING_BOUNDS_MS.len());
        self.counts[i] += 1;
        self.longest = self.longest.max(d);
    }

    /// `<17:N <33:N <50:N <100:N <200:N more:N longest X ms`.
    fn said(&self) -> String {
        let mut out: Vec<String> =
            PACING_BOUNDS_MS.iter().zip(&self.counts).map(|(b, n)| format!("<{b}:{n}")).collect();
        out.push(format!("more:{}", self.counts[PACING_BOUNDS_MS.len()]));
        format!("{} longest {:.1} ms", out.join(" "), self.longest.as_secs_f64() * 1000.0)
    }
}

impl Pacing {
    fn done(&mut self, waited: std::time::Duration) {
        self.waits.add(waited);
    }

    fn ticked(&mut self, late: std::time::Duration) {
        self.late.add(late);
    }

    fn pass(&mut self, worked: std::time::Duration, parts: Parts) {
        if worked > self.passes.longest {
            self.longest_pass = parts;
        }
        self.passes.add(worked);
    }

    /// The test interface's answer to `frames`.
    fn said(&self) -> String {
        format!(
            "frame callbacks waited {}\nrefreshes late by {}\nloop passes worked {}\n\
             the longest pass's parts: {}\nthe slowest test command: {} {:.1} ms\n",
            self.waits.said(),
            self.late.said(),
            self.passes.said(),
            self.longest_pass.said(),
            self.longest_command.0,
            self.longest_command.1.as_secs_f64() * 1000.0
        )
    }
}

/// Serve Wayland clients on `socket` and X clients on `x_socket` (by
/// Xwayland, [`xwayland`]), with the windowing side at `ui`,
/// until the process ends or, with no client connected, `ui` says to end
/// (the sockets are removed first).
///
/// The display's test interface is socket `control`: a connection there
/// sends one command line and reads the answer, until the display closes
/// it:
/// - `windows`: a line for each window shown, `ID WIDTHxHEIGHT
///   shown|hidden [CLASS] TITLE` (its size in points, whether the Mac
///   shows it, and its program's app id or X class);
/// - `capture ID FILE`: its contents, as a PPM image;
/// - `frames`: how frames were paced ([`Pacing`]), five lines: frame
///   callbacks' waits, refreshes' lateness and loop passes' work, each
///   counted by milliseconds, the longest pass's time by part, and the
///   slowest command of this interface;
/// - `pasteboard`: the Mac's pasteboard read, as when one of the
///   display's windows becomes key;
/// - `focus ID`, `key ID CODE` (a press and release, by Linux's evdev
///   code), `type ID TEXT` (each character's keys on the US keymap; `\n`,
///   `\t` and `\\` for a newline, a tab and a backslash), `keys ID SPEC...`
///   (each an xdotool combination, `ctrl+q`, its modifiers held for its
///   key), `point ID X Y` (the pointer, at points in the window), `click
///   ID X Y` (the left button there), `resize ID WIDTH HEIGHT`, `close ID`
///   (as the user asks it): input, as from the Mac, the window given the
///   keyboard first for keys.
///
/// Each answers `ok`, or a line that starts `error:`.
pub fn run(socket: &Path, x_socket: &Path, control: &Path, ui: UiLink) -> Result<(), String> {
    let mut display: Display<State> = Display::new().map_err(|e| e.to_string())?;
    let dh = display.handle();
    surface::globals(&dh);
    shm::globals(&dh);
    shell::globals(&dh);
    seat::globals(&dh);
    output::globals(&dh);
    data::globals(&dh);
    xwayland::globals(&dh);
    cursor::globals(&dh);
    dmabuf::globals(&dh);
    let _ = std::fs::remove_file(socket);
    let listener = ListeningSocket::bind_absolute(socket.to_path_buf())
        .map_err(|e| format!("{}: {e}", socket.display()))?;
    let _ = std::fs::remove_file(control);
    let control_listener = std::os::unix::net::UnixListener::bind(control)
        .map_err(|e| format!("{}: {e}", control.display()))?;
    control_listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let mut xserver = xwayland::Xserver::bind(x_socket)?;
    let clients = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut state = State::new(ui.to_ui, dh.clone());
    loop {
        let idle = clients.load(std::sync::atomic::Ordering::Relaxed) == 0;
        let pollfd = |fd: i32| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let mut fds = vec![
            pollfd(listener.as_fd().as_raw_fd()),
            pollfd(display.backend().poll_fd().as_raw_fd()),
            pollfd(ui.wake.as_raw_fd()),
            pollfd(control_listener.as_raw_fd()),
        ];
        // The X server's, then the pipes a program's selection is read from.
        let x_waits = xserver.waits();
        fds.extend(x_waits.iter().map(|(fd, _)| pollfd(*fd)));
        let reading = fds.len();
        fds.extend(state.reading_fds().into_iter().map(pollfd));
        let timeout = match state.next_tick {
            Some(at) => {
                let left = at.saturating_duration_since(std::time::Instant::now());
                left.as_millis().min(i32::MAX as u128) as i32
            }
            None if idle => IDLE_CHECK_MS,
            None => -1,
        };
        // SAFETY: as many pollfds as the count says.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        let woke = std::time::Instant::now();
        let mut parts = Parts::from(woke);
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll: {e}"));
        }
        if state.next_tick.is_some_and(|at| at <= std::time::Instant::now()) {
            state.tick();
        }
        parts.mark("refresh");
        if n == 0 && idle && state.next_tick.is_none() && (ui.ends_when_idle)() {
            let _ = std::fs::remove_file(socket);
            let _ = std::fs::remove_file(control);
            return Ok(());
        }
        if fds[0].revents != 0 {
            while let Ok(Some(stream)) = listener.accept() {
                clients.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let peer = xwayland::peer_pid(stream.as_raw_fd());
                let xwayland = state.xwayland.is_some() && peer == state.xwayland;
                if state.xwayland.is_some() {
                    // Xwayland's connection is told by its peer's process;
                    // the log says how each connection was told.
                    eprintln!(
                        "fwe-display: a client of process {} connects (Xwayland's is {}): {}",
                        peer.map_or("unknown".into(), |p| p.to_string()),
                        state.xwayland.unwrap_or_default(),
                        if xwayland { "Xwayland" } else { "another" }
                    );
                }
                let data = Arc::new(ClientState { clients: clients.clone(), xwayland });
                if dh.clone().insert_client(stream, data).is_err() {
                    clients.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        parts.mark("new clients");
        if fds[2].revents != 0 {
            let mut buf = [0u8; 64];
            // SAFETY: a read into a buffer of its length.
            unsafe { libc::read(ui.wake.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            while let Ok(event) = ui.from_ui.try_recv() {
                state.input(event);
            }
        }
        parts.mark("input");
        if fds[3].revents != 0 {
            while let Ok((stream, _)) = control_listener.accept() {
                serve_control(&mut state, stream);
            }
        }
        parts.mark("test interface");
        if fds[reading..].iter().any(|f| f.revents != 0) {
            state.read_selection();
        }
        parts.mark("selection");
        for (i, (_, what)) in x_waits.into_iter().enumerate() {
            if fds[4 + i].revents != 0 {
                xserver.ready(&mut state, what);
            }
        }
        parts.mark("X server");
        display.dispatch_clients(&mut state).map_err(|e| e.to_string())?;
        parts.mark("clients' requests");
        // The window manager's turn after the clients': the surfaces
        // Xwayland named, and what the compositor asked of X windows.
        xserver.serve(&mut state);
        parts.mark("window manager");
        display.flush_clients().map_err(|e| e.to_string())?;
        parts.mark("flush");
        (ui.wake_ui)();
        parts.mark("windows woken");
        state.pacing.pass(woke.elapsed(), parts);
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
    let began = std::time::Instant::now();
    let answer = state.control(line.trim_end());
    let took = began.elapsed();
    if took > state.pacing.longest_command.1 {
        let name = line.split_whitespace().next().unwrap_or_default();
        state.pacing.longest_command = (name.to_string(), took);
    }
    let _ = (&stream).write_all(answer.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::{Parts, Spread};
    use std::time::{Duration, Instant};

    #[test]
    fn a_pass_says_the_parts_that_took_a_millisecond_or_more() {
        let began = Instant::now();
        let mut parts = Parts::from(began);
        parts.mark("refresh");
        parts.last = Instant::now() - Duration::from_millis(30);
        parts.mark("clients' requests");
        parts.mark("flush");
        let said = parts.said();
        assert!(said.starts_with("clients' requests 3"), "{said}");
        assert!(!said.contains("flush") && !said.contains("refresh"), "{said}");
        assert_eq!(Parts::from(began).said(), "none over 1 ms");
    }

    #[test]
    fn a_spread_counts_each_duration_under_its_bound() {
        let mut s = Spread::default();
        for ms in [0, 16, 17, 40, 99, 150, 250, 900] {
            s.add(Duration::from_millis(ms));
        }
        assert_eq!(s.counts, [2, 1, 1, 1, 1, 2]);
        assert_eq!(s.longest, Duration::from_millis(900));
        assert_eq!(s.said(), "<17:2 <33:1 <50:1 <100:1 <200:1 more:2 longest 900.0 ms");
    }
}
