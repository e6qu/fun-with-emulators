//! The compositor's protocol, without windows: a Wayland client in the test
//! makes toplevels, subsurfaces and popups and draws them, and the test
//! stands in for the windowing side, reading what the compositor tells it
//! and sending it input.
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this file are to be interpreted as described in BCP 14
//! (RFC 2119, RFC 8174) when, and only when, they appear in all capitals,
//! as shown here.

#![allow(clippy::disallowed_methods)] // tests sleep as they like

use fwe_display::wayland::{self, Cursor, FromUi, Layer, ToUi, UiLink, WindowId};
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;
use wayland_client::protocol::{
    wl_buffer, wl_callback, wl_compositor, wl_data_device, wl_data_device_manager, wl_data_offer,
    wl_data_source, wl_keyboard, wl_output, wl_pointer, wl_registry, wl_seat, wl_shm, wl_shm_pool,
    wl_subcompositor, wl_subsurface, wl_surface,
};
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle, WEnum, delegate_noop};
use wayland_protocols::wp::cursor_shape::v1::client::{
    wp_cursor_shape_device_v1, wp_cursor_shape_manager_v1,
};
use wayland_protocols::wp::linux_dmabuf::zv1::client::{
    zwp_linux_buffer_params_v1, zwp_linux_dmabuf_feedback_v1, zwp_linux_dmabuf_v1,
};
use wayland_protocols::xdg::decoration::zv1::client::{
    zxdg_decoration_manager_v1, zxdg_toplevel_decoration_v1,
};
use wayland_protocols::xdg::shell::client::{
    xdg_popup, xdg_positioner, xdg_surface, xdg_toplevel, xdg_wm_base,
};

/// The client's globals, and what it saw, in order.
#[derive(Default)]
struct Client {
    compositor: Option<wl_compositor::WlCompositor>,
    subcompositor: Option<wl_subcompositor::WlSubcompositor>,
    shm: Option<wl_shm::WlShm>,
    wm: Option<xdg_wm_base::XdgWmBase>,
    seat: Option<wl_seat::WlSeat>,
    decorations: Option<zxdg_decoration_manager_v1::ZxdgDecorationManagerV1>,
    data: Option<wl_data_device_manager::WlDataDeviceManager>,
    shapes: Option<wp_cursor_shape_manager_v1::WpCursorShapeManagerV1>,
    dmabuf: Option<zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1>,
    /// The dma-buf feedback's format table, as read from its file.
    format_table: Vec<u8>,
    /// The selection offered last.
    offer: Option<wl_data_offer::WlDataOffer>,
    configures: Vec<u32>,
    seen: Vec<String>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for Client {
    fn event(
        c: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global { name, interface, version } = event {
            match interface.as_str() {
                "wl_compositor" => c.compositor = Some(registry.bind(name, version.min(6), qh, ())),
                "wl_subcompositor" => c.subcompositor = Some(registry.bind(name, 1, qh, ())),
                "wl_shm" => c.shm = Some(registry.bind(name, 1, qh, ())),
                "xdg_wm_base" => c.wm = Some(registry.bind(name, version.min(6), qh, ())),
                "wl_seat" => c.seat = Some(registry.bind(name, version.min(7), qh, ())),
                "zxdg_decoration_manager_v1" => {
                    c.decorations = Some(registry.bind(name, 1, qh, ()))
                }
                "wl_data_device_manager" => c.data = Some(registry.bind(name, 3, qh, ())),
                "wl_output" => {
                    registry.bind::<wl_output::WlOutput, _, _>(name, version.min(4), qh, ());
                }
                "wp_cursor_shape_manager_v1" => c.shapes = Some(registry.bind(name, 1, qh, ())),
                "zwp_linux_dmabuf_v1" => {
                    c.dmabuf = Some(registry.bind(name, version.min(4), qh, ()))
                }
                _ => {}
            }
        }
    }
}

impl Dispatch<xdg_wm_base::XdgWmBase, ()> for Client {
    fn event(
        _: &mut Self,
        wm: &xdg_wm_base::XdgWmBase,
        event: xdg_wm_base::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_wm_base::Event::Ping { serial } = event {
            wm.pong(serial);
        }
    }
}

impl Dispatch<xdg_surface::XdgSurface, ()> for Client {
    fn event(
        c: &mut Self,
        _: &xdg_surface::XdgSurface,
        event: xdg_surface::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_surface::Event::Configure { serial } = event {
            c.configures.push(serial);
        }
    }
}

impl Dispatch<xdg_toplevel::XdgToplevel, ()> for Client {
    fn event(
        c: &mut Self,
        _: &xdg_toplevel::XdgToplevel,
        event: xdg_toplevel::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            xdg_toplevel::Event::Configure { width, height, states } => {
                let activated = states
                    .chunks(4)
                    .any(|s| s == (xdg_toplevel::State::Activated as u32).to_ne_bytes());
                let active = if activated { " activated" } else { "" };
                c.seen.push(format!("configure {width}x{height}{active}"));
            }
            xdg_toplevel::Event::Close => c.seen.push("close".into()),
            _ => {}
        }
    }
}

impl Dispatch<xdg_popup::XdgPopup, ()> for Client {
    fn event(
        c: &mut Self,
        _: &xdg_popup::XdgPopup,
        event: xdg_popup::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            xdg_popup::Event::Configure { x, y, width, height } => {
                c.seen.push(format!("popup at {x},{y} {width}x{height}"));
            }
            xdg_popup::Event::PopupDone => c.seen.push("popup done".into()),
            _ => {}
        }
    }
}

impl Dispatch<zxdg_toplevel_decoration_v1::ZxdgToplevelDecorationV1, ()> for Client {
    fn event(
        c: &mut Self,
        _: &zxdg_toplevel_decoration_v1::ZxdgToplevelDecorationV1,
        event: zxdg_toplevel_decoration_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let zxdg_toplevel_decoration_v1::Event::Configure { mode } = event {
            c.seen.push(format!("decoration {mode:?}"));
        }
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for Client {
    fn event(
        _: &mut Self,
        _: &wl_seat::WlSeat,
        _: wl_seat::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_keyboard::WlKeyboard, ()> for Client {
    fn event(
        c: &mut Self,
        _: &wl_keyboard::WlKeyboard,
        event: wl_keyboard::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wl_keyboard::Event::Keymap { format, fd, size } => {
                // The keymap is a whole XKB keymap the client can map.
                let mut text = vec![0u8; size as usize];
                // SAFETY: a read of the keymap's file into a buffer of its size.
                let n =
                    unsafe { libc::pread(fd.as_raw_fd(), text.as_mut_ptr().cast(), text.len(), 0) };
                let whole = n == size as isize && text.starts_with(b"// fwe's keymap");
                c.seen.push(format!("keymap {format:?} whole {whole}"));
            }
            wl_keyboard::Event::Enter { .. } => c.seen.push("keyboard enter".into()),
            wl_keyboard::Event::Leave { .. } => c.seen.push("keyboard leave".into()),
            wl_keyboard::Event::Key { key, state: WEnum::Value(s), .. } => {
                let down = s == wl_keyboard::KeyState::Pressed;
                c.seen.push(format!("key {key} {}", if down { "down" } else { "up" }));
            }
            wl_keyboard::Event::Modifiers { mods_depressed, .. } => {
                c.seen.push(format!("modifiers {mods_depressed}"));
            }
            _ => {}
        }
    }
}

impl Dispatch<wl_pointer::WlPointer, ()> for Client {
    fn event(
        c: &mut Self,
        _: &wl_pointer::WlPointer,
        event: wl_pointer::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wl_pointer::Event::Enter { surface_x, surface_y, surface, .. } => {
                let id = surface.id().protocol_id();
                c.seen.push(format!("pointer enter {id} {surface_x},{surface_y}"));
            }
            wl_pointer::Event::Motion { surface_x, surface_y, .. } => {
                c.seen.push(format!("pointer at {surface_x},{surface_y}"));
            }
            wl_pointer::Event::Button { button, state: WEnum::Value(s), .. } => {
                let down = s == wl_pointer::ButtonState::Pressed;
                c.seen.push(format!("button {button:#x} {}", if down { "down" } else { "up" }));
            }
            _ => {}
        }
    }
}

impl Dispatch<wl_surface::WlSurface, ()> for Client {
    fn event(
        c: &mut Self,
        _: &wl_surface::WlSurface,
        event: wl_surface::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wl_surface::Event::Enter { .. } => c.seen.push("surface enter".into()),
            wl_surface::Event::PreferredBufferScale { factor } => {
                c.seen.push(format!("preferred scale {factor}"))
            }
            _ => {}
        }
    }
}

impl Dispatch<wl_output::WlOutput, ()> for Client {
    fn event(
        c: &mut Self,
        _: &wl_output::WlOutput,
        event: wl_output::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_output::Event::Scale { factor } = event {
            c.seen.push(format!("output scale {factor}"));
        }
    }
}

impl Dispatch<zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1, ()> for Client {
    fn event(
        _: &mut Self,
        _: &zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1,
        _: zwp_linux_dmabuf_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<zwp_linux_dmabuf_feedback_v1::ZwpLinuxDmabufFeedbackV1, ()> for Client {
    fn event(
        c: &mut Self,
        _: &zwp_linux_dmabuf_feedback_v1::ZwpLinuxDmabufFeedbackV1,
        event: zwp_linux_dmabuf_feedback_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        use zwp_linux_dmabuf_feedback_v1::Event;
        let seen = match event {
            Event::FormatTable { fd, size } => {
                // From its start, as a client maps it.
                let f = std::fs::File::from(fd);
                c.format_table = vec![0; size as usize];
                std::os::unix::fs::FileExt::read_exact_at(&f, &mut c.format_table, 0).unwrap();
                format!("format table {size}")
            }
            Event::MainDevice { device } => format!("main device {device:?}"),
            Event::TrancheTargetDevice { device } => format!("tranche device {device:?}"),
            Event::TrancheFormats { indices } => format!("tranche formats {indices:?}"),
            Event::TrancheFlags { flags } => format!("tranche flags {:?}", flags.into_result()),
            Event::TrancheDone => "tranche done".into(),
            Event::Done => "feedback done".into(),
            _ => return,
        };
        c.seen.push(seen);
    }
}

impl Dispatch<zwp_linux_buffer_params_v1::ZwpLinuxBufferParamsV1, ()> for Client {
    fn event(
        c: &mut Self,
        _: &zwp_linux_buffer_params_v1::ZwpLinuxBufferParamsV1,
        event: zwp_linux_buffer_params_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let zwp_linux_buffer_params_v1::Event::Failed = event {
            c.seen.push("dma-buf buffer failed".into());
        }
    }
}

impl Dispatch<wl_buffer::WlBuffer, ()> for Client {
    fn event(
        c: &mut Self,
        _: &wl_buffer::WlBuffer,
        event: wl_buffer::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_buffer::Event::Release = event {
            c.seen.push("buffer released".into());
        }
    }
}

impl Dispatch<wl_callback::WlCallback, ()> for Client {
    fn event(
        c: &mut Self,
        _: &wl_callback::WlCallback,
        event: wl_callback::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { .. } = event {
            c.seen.push("frame done".into());
        }
    }
}

impl Dispatch<wl_data_device::WlDataDevice, ()> for Client {
    fn event(
        c: &mut Self,
        _: &wl_data_device::WlDataDevice,
        event: wl_data_device::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_data_device::Event::Selection { id } = event {
            c.seen.push(format!("selection {}", if id.is_some() { "offered" } else { "none" }));
            c.offer = id;
        }
    }

    wayland_client::event_created_child!(Client, wl_data_device::WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (wl_data_offer::WlDataOffer, ()),
    ]);
}

impl Dispatch<wl_data_offer::WlDataOffer, ()> for Client {
    fn event(
        c: &mut Self,
        _: &wl_data_offer::WlDataOffer,
        event: wl_data_offer::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_data_offer::Event::Offer { mime_type } = event {
            c.seen.push(format!("offer {mime_type}"));
        }
    }
}

impl Dispatch<wl_data_source::WlDataSource, ()> for Client {
    fn event(
        c: &mut Self,
        _: &wl_data_source::WlDataSource,
        event: wl_data_source::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wl_data_source::Event::Send { mime_type, fd } => {
                std::fs::File::from(fd).write_all(b"copied").unwrap();
                c.seen.push(format!("sent {mime_type}"));
            }
            wl_data_source::Event::Cancelled => c.seen.push("source cancelled".into()),
            _ => {}
        }
    }
}

delegate_noop!(Client: ignore wl_compositor::WlCompositor);
delegate_noop!(Client: ignore wl_data_device_manager::WlDataDeviceManager);
delegate_noop!(Client: ignore wp_cursor_shape_manager_v1::WpCursorShapeManagerV1);
delegate_noop!(Client: ignore wp_cursor_shape_device_v1::WpCursorShapeDeviceV1);
delegate_noop!(Client: ignore wl_subcompositor::WlSubcompositor);
delegate_noop!(Client: ignore wl_subsurface::WlSubsurface);
delegate_noop!(Client: ignore wl_shm::WlShm);
delegate_noop!(Client: ignore wl_shm_pool::WlShmPool);
delegate_noop!(Client: ignore xdg_positioner::XdgPositioner);
delegate_noop!(Client: ignore zxdg_decoration_manager_v1::ZxdgDecorationManagerV1);

/// A window opened: its id, title, decoration, place as a popup, and size.
struct Opened {
    window: WindowId,
    title: String,
    decorated: bool,
    popup: Option<(WindowId, f64, f64)>,
    size: (f64, f64),
}

/// The compositor, serving on a socket of its own, and the windowing side's
/// ends of its channels.
struct Compositor {
    socket: std::path::PathBuf,
    control: std::path::PathBuf,
    to_ui: Receiver<ToUi>,
    from_ui: Sender<FromUi>,
    wake: OwnedFd,
}

impl Compositor {
    fn start(name: &str) -> Compositor {
        let dir = std::env::temp_dir().join(format!("fwe-display-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join(name);
        let (to_ui, ui_rx) = std::sync::mpsc::channel();
        let (from_ui, from_rx) = std::sync::mpsc::channel();
        let mut ends = [0; 2];
        // SAFETY: pipe writes the two descriptors it makes.
        assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
        // SAFETY: the pipe's ends, just made, owned from here on.
        let (r, w) = unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        let link = UiLink {
            to_ui,
            wake_ui: Box::new(|| {}),
            from_ui: from_rx,
            wake: r,
            ends_when_idle: Box::new(|| false),
        };
        let path = socket.clone();
        let control = dir.join(format!("{name}-control"));
        let control_path = control.clone();
        let x_path = dir.join(format!("{name}-X"));
        std::thread::spawn(move || wayland::run(&path, &x_path, &control_path, link));
        for _ in 0..200 {
            if socket.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Compositor { socket, control, to_ui: ui_rx, from_ui, wake: w }
    }

    /// What the compositor tells the windowing side next.
    fn next(&self) -> ToUi {
        self.to_ui.recv_timeout(Duration::from_secs(10)).expect("the compositor said nothing")
    }

    /// The next message of window `window`'s that `pick` takes, the others
    /// before it passed over.
    fn next_of<T>(&self, mut pick: impl FnMut(ToUi) -> Option<T>) -> T {
        loop {
            if let Some(t) = pick(self.next()) {
                return t;
            }
        }
    }

    /// The next window opened.
    fn opened(&self) -> Opened {
        self.next_of(|m| match m {
            ToUi::Open { window, title, decorated, popup, width, height, .. } => {
                Some(Opened { window, title, decorated, popup, size: (width, height) })
            }
            _ => None,
        })
    }

    /// Window `window`'s next layers.
    fn layers(&self, window: WindowId) -> Vec<Layer> {
        self.next_of(|m| match m {
            ToUi::Layers { window: w, layers, .. } if w == window => Some(layers),
            _ => None,
        })
    }

    /// A command of the test interface, and its answer.
    fn command(&self, line: &str) -> String {
        use std::io::{Read, Write};
        let mut s = UnixStream::connect(&self.control).unwrap();
        s.write_all(format!("{line}\n").as_bytes()).unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).unwrap();
        answer
    }

    /// Input, as the windowing side gives it.
    fn send(&self, event: FromUi) {
        self.from_ui.send(event).unwrap();
        // SAFETY: a one-byte write to the compositor's wake pipe.
        unsafe { libc::write(self.wake.as_raw_fd(), b"w".as_ptr().cast(), 1) };
    }
}

impl Drop for Compositor {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
        let _ = std::fs::remove_file(&self.control);
    }
}

/// A client connected to `compositor`, its globals bound.
fn connect(compositor: &Compositor) -> (Connection, EventQueue<Client>, Client) {
    let conn = Connection::from_socket(UnixStream::connect(&compositor.socket).unwrap()).unwrap();
    let mut queue = conn.new_event_queue();
    conn.display().get_registry(&queue.handle(), ());
    let mut client = Client::default();
    queue.roundtrip(&mut client).unwrap();
    (conn, queue, client)
}

/// Dispatch the client's events until `seen` holds `want`.
fn until(queue: &mut EventQueue<Client>, client: &mut Client, conn: &Connection, want: &str) {
    for _ in 0..100 {
        if client.seen.iter().any(|s| s == want) {
            return;
        }
        conn.flush().unwrap();
        if let Some(guard) = queue.prepare_read() {
            let fd = guard.connection_fd().as_raw_fd();
            let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            // SAFETY: one pollfd.
            unsafe { libc::poll(&mut p, 1, 100) };
            if p.revents != 0 {
                let _ = guard.read();
            }
        }
        queue.dispatch_pending(client).unwrap();
    }
    panic!("the client never saw {want:?}; it saw {:?}", client.seen);
}

/// A file of `pixels`, for a pool.
fn pool_file(pixels: &[u8]) -> std::fs::File {
    let path = std::env::temp_dir().join(format!(
        "fwe-display-pool-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    f.write_all(pixels).unwrap();
    f
}

/// A buffer of `width`×`height` pixels of one colour (B, G, R, A).
fn solid(
    client: &Client,
    qh: &QueueHandle<Client>,
    width: i32,
    height: i32,
    bgra: [u8; 4],
) -> wl_buffer::WlBuffer {
    let pixels: Vec<u8> = (0..width * height).flat_map(|_| bgra).collect();
    let file = pool_file(&pixels);
    let pool = client.shm.as_ref().unwrap().create_pool(file.as_fd(), pixels.len() as i32, qh, ());
    pool.create_buffer(0, width, height, width * 4, wl_shm::Format::Argb8888, qh, ())
}

/// A toplevel's life: configured, drawn (its pixels reach the window side
/// exactly), given keys and buttons, asked to close, and gone.
#[test]
fn a_toplevel_is_a_window() {
    let compositor = Compositor::start("wayland-a");
    let (conn, mut queue, mut client) = connect(&compositor);
    let qh = queue.handle();
    let seat = client.seat.clone().expect("a seat");
    seat.get_keyboard(&qh, ());
    seat.get_pointer(&qh, ());
    let surface = client.compositor.as_ref().expect("a compositor").create_surface(&qh, ());
    let xdg = client.wm.as_ref().expect("xdg_wm_base").get_xdg_surface(&surface, &qh, ());
    let toplevel = xdg.get_toplevel(&qh, ());
    toplevel.set_title("hello".into());
    surface.commit();
    queue.roundtrip(&mut client).unwrap();
    assert!(client.seen.iter().any(|s| s == "keymap Value(XkbV1) whole true"), "{:?}", client.seen);
    let serial = *client.configures.first().expect("the toplevel is configured");
    xdg.ack_configure(serial);

    // 3×2 pixels with a stride of 4 pixels: the padding never shows.
    let (w, h, stride) = (3u32, 2u32, 16u32);
    let mut pixels = vec![0xeeu8; (stride * h) as usize];
    for y in 0..h {
        for x in 0..w {
            let at = (y * stride + x * 4) as usize;
            pixels[at..at + 4].copy_from_slice(&[x as u8, y as u8, 0x80, 0xff]);
        }
    }
    let file = pool_file(&pixels);
    let pool = client.shm.as_ref().unwrap().create_pool(file.as_fd(), pixels.len() as i32, &qh, ());
    let buffer =
        pool.create_buffer(0, w as i32, h as i32, stride as i32, wl_shm::Format::Argb8888, &qh, ());
    surface.attach(Some(&buffer), 0, 0);
    surface.commit();
    conn.flush().unwrap();

    let surface_id = match compositor.next() {
        ToUi::Contents { surface, contents } => {
            let c = contents;
            assert_eq!((c.width, c.height, c.stride, c.opaque), (w, h, stride, false));
            assert_eq!(&c.pixels[..], &pixels[..]);
            surface
        }
        other => panic!("not contents: {other:?}"),
    };
    let Opened { window, title, decorated, popup, size } = compositor.opened();
    // On the screen, told so, and of the screen's scale.
    until(&mut queue, &mut client, &conn, "surface enter");
    let scale =
        client.seen.iter().find_map(|s| s.strip_prefix("output scale ")).unwrap().to_string();
    assert!(client.seen.contains(&format!("preferred scale {scale}")), "{:?}", client.seen);
    assert_eq!((title.as_str(), decorated, popup, size), ("hello", false, None, (3.0, 2.0)));
    let layers = compositor.layers(window);
    let want = Layer { surface: surface_id, x: 0.0, y: 0.0, width: 3.0, height: 2.0, source: None };
    assert_eq!(layers, [want]);
    until(&mut queue, &mut client, &conn, "buffer released");

    // The test interface: the window listed, its contents captured, a
    // window it does not know refused.
    compositor.send(FromUi::Shown { window, shown: true });
    assert_eq!(compositor.command("windows"), format!("{window} 3x2 shown [] hello\n"));
    let image = compositor.socket.with_file_name("capture-a.ppm");
    let capture = format!("capture {window} {}", image.display());
    assert_eq!(compositor.command(&capture), "ok\n");
    let mut want = b"P6\n3 2\n255\n".to_vec();
    for y in 0..2u8 {
        for x in 0..3u8 {
            want.extend([0x80, y, x]);
        }
    }
    assert_eq!(std::fs::read(&image).unwrap(), want);
    let _ = std::fs::remove_file(&image);
    assert_eq!(compositor.command("close 99"), "error: no window 99\n");

    compositor.send(FromUi::Focused { window, focused: true });
    compositor.send(FromUi::Key { window, code: 30, pressed: true });
    compositor.send(FromUi::Key { window, code: 30, pressed: false });
    compositor.send(FromUi::Modifiers { window, depressed: 1, locked: 0 });
    until(&mut queue, &mut client, &conn, "modifiers 1");
    let keys: Vec<&str> = client
        .seen
        .iter()
        .map(String::as_str)
        .filter(|s| {
            s.starts_with("key ") || s.starts_with("keyboard") || s.starts_with("modifiers")
        })
        .collect();
    assert_eq!(keys, ["keyboard enter", "key 30 down", "key 30 up", "modifiers 1"]);
    assert!(client.seen.iter().any(|s| s == "configure 0x0 activated"), "{:?}", client.seen);

    compositor.send(FromUi::Pointer { window, x: 1.0, y: 1.5 });
    compositor.send(FromUi::Pointer { window, x: 2.0, y: 0.5 });
    compositor.send(FromUi::Button { window, button: 0x110, pressed: true });
    until(&mut queue, &mut client, &conn, "button 0x110 down");
    let root = surface.id().protocol_id();
    let pointer: Vec<String> = client
        .seen
        .iter()
        .filter(|s| s.starts_with("pointer") || s.starts_with("button"))
        .cloned()
        .collect();
    let enter = format!("pointer enter {root} 1,1.5");
    assert_eq!(pointer, [enter.as_str(), "pointer at 2,0.5", "button 0x110 down"]);

    // The test interface's keys: a combination's modifier held around its
    // key, and a character typed with Shift where it needs it.
    client.seen.clear();
    assert_eq!(compositor.command(&format!("keys {window} ctrl+q")), "ok\n");
    assert_eq!(compositor.command(&format!("type {window} H\\n")), "ok\n");
    until(&mut queue, &mut client, &conn, "key 28 up");
    let keys: Vec<&str> = client
        .seen
        .iter()
        .map(String::as_str)
        .filter(|s| s.starts_with("key ") || s.starts_with("modifiers"))
        .collect();
    assert_eq!(
        keys,
        [
            "key 29 down",
            "modifiers 4",
            "key 16 down",
            "key 16 up",
            "key 29 up",
            "modifiers 0",
            "key 42 down",
            "modifiers 1",
            "key 35 down",
            "key 35 up",
            "key 42 up",
            "modifiers 0",
            "key 28 down",
            "key 28 up",
        ]
    );
    assert!(compositor.command(&format!("type {window} é")).starts_with("error: "));

    compositor.send(FromUi::Resized { window, width: 640.0, height: 480.0 });
    until(&mut queue, &mut client, &conn, "configure 640x480 activated");

    compositor.send(FromUi::CloseAsked { window });
    until(&mut queue, &mut client, &conn, "close");
    toplevel.destroy();
    conn.flush().unwrap();
    let closed = compositor.next_of(|m| match m {
        ToUi::Close { window } => Some(window),
        _ => None,
    });
    assert_eq!(closed, window);
}

/// Subsurfaces are layers under and over their parent: a synchronized
/// one's contents and place show with its parent's commit; restacked
/// below its parent, it is the bottom layer; the pointer is over the
/// topmost surface under it.
#[test]
fn subsurfaces_are_layers() {
    let compositor = Compositor::start("wayland-b");
    let (conn, mut queue, mut client) = connect(&compositor);
    let qh = queue.handle();
    client.seat.clone().expect("a seat").get_pointer(&qh, ());
    let compositor_g = client.compositor.clone().unwrap();
    let root = compositor_g.create_surface(&qh, ());
    let child = compositor_g.create_surface(&qh, ());
    let xdg = client.wm.as_ref().unwrap().get_xdg_surface(&root, &qh, ());
    let _toplevel = xdg.get_toplevel(&qh, ());
    let sub = client.subcompositor.as_ref().expect("a subcompositor").get_subsurface(
        &child,
        &root,
        &qh,
        (),
    );
    root.commit();
    queue.roundtrip(&mut client).unwrap();
    xdg.ack_configure(client.configures[0]);
    let red = solid(&client, &qh, 8, 6, [0, 0, 0xff, 0xff]);
    let blue = solid(&client, &qh, 2, 2, [0xff, 0, 0, 0xff]);
    // The child's commit is cached until its parent's.
    child.attach(Some(&blue), 0, 0);
    sub.set_position(3, 1);
    child.commit();
    root.attach(Some(&red), 0, 0);
    root.commit();
    conn.flush().unwrap();
    let Opened { window, size, .. } = compositor.opened();
    assert_eq!(size, (8.0, 6.0));
    let layers = compositor.layers(window);
    let places: Vec<(f64, f64, f64, f64)> =
        layers.iter().map(|l| (l.x, l.y, l.width, l.height)).collect();
    assert_eq!(places, [(0.0, 0.0, 8.0, 6.0), (3.0, 1.0, 2.0, 2.0)]);
    let image = compositor.socket.with_file_name("capture-b.ppm");
    assert_eq!(compositor.command(&format!("capture {window} {}", image.display())), "ok\n");
    let ppm = std::fs::read(&image).unwrap();
    let _ = std::fs::remove_file(&image);
    let pixel = |x: usize, y: usize| {
        let at = b"P6\n8 6\n255\n".len() + (y * 8 + x) * 3;
        [ppm[at], ppm[at + 1], ppm[at + 2]]
    };
    assert_eq!(
        (pixel(0, 0), pixel(3, 1), pixel(4, 2), pixel(5, 1)),
        ([0xff, 0, 0], [0, 0, 0xff], [0, 0, 0xff], [0xff, 0, 0])
    );

    // The pointer over the child is over it, at its own point.
    compositor.send(FromUi::Pointer { window, x: 3.5, y: 2.0 });
    let enter = format!("pointer enter {} 0.5,1", child.id().protocol_id());
    until(&mut queue, &mut client, &conn, &enter);

    sub.place_below(&root);
    root.commit();
    conn.flush().unwrap();
    let layers = compositor.layers(window);
    let order: Vec<(f64, f64)> = layers.iter().map(|l| (l.width, l.height)).collect();
    assert_eq!(order, [(2.0, 2.0), (8.0, 6.0)]);
}

/// A popup is placed by its positioner in its parent's window geometry,
/// opens over it, and a press outside it dismisses it once it grabbed.
#[test]
fn a_popup_is_placed_by_its_positioner() {
    let compositor = Compositor::start("wayland-c");
    let (conn, mut queue, mut client) = connect(&compositor);
    let qh = queue.handle();
    let wm = client.wm.clone().unwrap();
    let parent = client.compositor.as_ref().unwrap().create_surface(&qh, ());
    let parent_xdg = wm.get_xdg_surface(&parent, &qh, ());
    let _toplevel = parent_xdg.get_toplevel(&qh, ());
    // A shadow of 10 points round the window's geometry.
    parent_xdg.set_window_geometry(10, 10, 100, 80);
    parent.commit();
    queue.roundtrip(&mut client).unwrap();
    parent_xdg.ack_configure(client.configures[0]);
    let buffer = solid(&client, &qh, 120, 100, [0x20, 0x20, 0x20, 0xff]);
    parent.attach(Some(&buffer), 0, 0);
    parent.commit();
    conn.flush().unwrap();
    let Opened { window: parent_window, size, .. } = compositor.opened();
    assert_eq!(size, (100.0, 80.0));
    let layers = compositor.layers(parent_window);
    assert_eq!((layers[0].x, layers[0].y), (-10.0, -10.0));

    let positioner = wm.create_positioner(&qh, ());
    positioner.set_size(30, 20);
    positioner.set_anchor_rect(10, 10, 20, 5);
    positioner.set_anchor(xdg_positioner::Anchor::BottomLeft);
    positioner.set_gravity(xdg_positioner::Gravity::BottomRight);
    let menu = client.compositor.as_ref().unwrap().create_surface(&qh, ());
    let menu_xdg = wm.get_xdg_surface(&menu, &qh, ());
    let popup = menu_xdg.get_popup(Some(&parent_xdg), &positioner, &qh, ());
    popup.grab(client.seat.as_ref().unwrap(), 1);
    menu.commit();
    until(&mut queue, &mut client, &conn, "popup at 10,15 30x20");
    menu_xdg.ack_configure(*client.configures.last().unwrap());
    let buffer = solid(&client, &qh, 30, 20, [0xff, 0xff, 0xff, 0xff]);
    menu.attach(Some(&buffer), 0, 0);
    menu.commit();
    conn.flush().unwrap();
    let Opened { window: menu_window, popup: popup_at, size, .. } = compositor.opened();
    assert_eq!((popup_at, size), (Some((parent_window, 10.0, 15.0)), (30.0, 20.0)));

    // A press in the popup keeps it; one in its parent dismisses it.
    compositor.send(FromUi::Button { window: menu_window, button: 0x110, pressed: true });
    compositor.send(FromUi::Button { window: parent_window, button: 0x110, pressed: true });
    until(&mut queue, &mut client, &conn, "popup done");
    assert_eq!(client.seen.iter().filter(|s| *s == "popup done").count(), 1);
}

/// A toplevel that asks for server-side decorations gets them, and is
/// opened decorated; a frame callback is done after the commit, at the
/// refresh.
#[test]
fn decorations_and_frames() {
    let compositor = Compositor::start("wayland-d");
    let (conn, mut queue, mut client) = connect(&compositor);
    let qh = queue.handle();
    let surface = client.compositor.as_ref().unwrap().create_surface(&qh, ());
    let xdg = client.wm.as_ref().unwrap().get_xdg_surface(&surface, &qh, ());
    let toplevel = xdg.get_toplevel(&qh, ());
    let decoration = client.decorations.as_ref().expect("xdg-decoration").get_toplevel_decoration(
        &toplevel,
        &qh,
        (),
    );
    decoration.set_mode(zxdg_toplevel_decoration_v1::Mode::ServerSide);
    surface.commit();
    until(&mut queue, &mut client, &conn, "decoration Value(ServerSide)");
    xdg.ack_configure(*client.configures.last().unwrap());
    let buffer = solid(&client, &qh, 4, 4, [0, 0xff, 0, 0xff]);
    surface.attach(Some(&buffer), 0, 0);
    surface.frame(&qh, ());
    surface.commit();
    conn.flush().unwrap();
    let Opened { decorated, .. } = compositor.opened();
    assert!(decorated);
    until(&mut queue, &mut client, &conn, "frame done");
}

/// The clipboard is the Mac's: what a program copies is handed to the
/// pasteboard in the forms it takes, and what the Mac's pasteboard holds is
/// offered to the program with the keyboard, which reads it.
#[test]
fn the_clipboard_is_the_macs() {
    let compositor = Compositor::start("wayland-e");
    let (conn, mut queue, mut client) = connect(&compositor);
    let qh = queue.handle();
    let seat = client.seat.clone().expect("a seat");
    seat.get_keyboard(&qh, ());
    let manager = client.data.clone().expect("wl_data_device_manager");
    let device = manager.get_data_device(&seat, &qh, ());
    let surface = client.compositor.as_ref().unwrap().create_surface(&qh, ());
    let xdg = client.wm.as_ref().unwrap().get_xdg_surface(&surface, &qh, ());
    let _toplevel = xdg.get_toplevel(&qh, ());
    surface.commit();
    queue.roundtrip(&mut client).unwrap();
    xdg.ack_configure(client.configures[0]);
    let buffer = solid(&client, &qh, 4, 4, [0, 0, 0, 0xff]);
    surface.attach(Some(&buffer), 0, 0);
    surface.commit();
    conn.flush().unwrap();
    let Opened { window, .. } = compositor.opened();
    compositor.send(FromUi::Focused { window, focused: true });
    until(&mut queue, &mut client, &conn, "keyboard enter");

    // The program copies: the pasteboard is given the form it takes.
    let source = manager.create_data_source(&qh, ());
    source.offer("text/plain;charset=utf-8".into());
    source.offer("application/x-private".into());
    device.set_selection(Some(&source), 0);
    until(&mut queue, &mut client, &conn, "sent text/plain;charset=utf-8");
    let items = compositor.next_of(|m| match m {
        ToUi::Clipboard { items } => Some(items),
        _ => None,
    });
    assert_eq!(items, [("text/plain;charset=utf-8".to_string(), b"copied".to_vec())]);
    assert!(!client.seen.iter().any(|s| s == "sent application/x-private"), "{:?}", client.seen);

    // The Mac's pasteboard changed: the program is offered it, and reads it.
    let text = "text/plain;charset=utf-8".to_string();
    compositor.send(FromUi::Clipboard { items: vec![(text.clone(), b"from the Mac".to_vec())] });
    until(&mut queue, &mut client, &conn, "source cancelled");
    until(&mut queue, &mut client, &conn, "offer text/plain;charset=utf-8");
    let offer = client.offer.clone().expect("an offer");
    let mut ends = [0; 2];
    // SAFETY: pipe writes the two descriptors it makes.
    assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
    // SAFETY: the pipe's ends, just made, owned from here on.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    offer.receive(text, w.as_fd());
    conn.flush().unwrap();
    drop(w);
    let mut got = String::new();
    std::io::Read::read_to_string(&mut std::fs::File::from(r), &mut got).unwrap();
    assert_eq!(got, "from the Mac");
}

/// The cursor is the program's over its surfaces: the default one as the
/// pointer enters, then a shape it names, an image of its own with its
/// hotspot, or none.
#[test]
fn the_cursor_is_the_programs() {
    let compositor = Compositor::start("wayland-f");
    let (conn, mut queue, mut client) = connect(&compositor);
    let qh = queue.handle();
    let pointer = client.seat.clone().expect("a seat").get_pointer(&qh, ());
    let shapes = client.shapes.clone().expect("cursor-shape");
    let device = shapes.get_pointer(&pointer, &qh, ());
    let surface = client.compositor.as_ref().unwrap().create_surface(&qh, ());
    let xdg = client.wm.as_ref().unwrap().get_xdg_surface(&surface, &qh, ());
    let _toplevel = xdg.get_toplevel(&qh, ());
    surface.commit();
    queue.roundtrip(&mut client).unwrap();
    xdg.ack_configure(client.configures[0]);
    let buffer = solid(&client, &qh, 8, 8, [0, 0, 0, 0xff]);
    surface.attach(Some(&buffer), 0, 0);
    surface.commit();
    conn.flush().unwrap();
    let Opened { window, .. } = compositor.opened();
    let next_cursor = || {
        compositor.next_of(|m| match m {
            ToUi::Cursor { cursor } => Some(cursor),
            _ => None,
        })
    };
    compositor.send(FromUi::Pointer { window, x: 1.0, y: 1.0 });
    assert!(matches!(next_cursor(), Cursor::Named("default")));
    until(
        &mut queue,
        &mut client,
        &conn,
        &format!("pointer enter {} 1,1", surface.id().protocol_id()),
    );

    device.set_shape(1, wp_cursor_shape_device_v1::Shape::Text);
    conn.flush().unwrap();
    assert!(matches!(next_cursor(), Cursor::Named("text")));

    // An image of its own: 2 pixels a point, its hotspot at (3, 4) points.
    let arrow = client.compositor.as_ref().unwrap().create_surface(&qh, ());
    let pixels = solid(&client, &qh, 16, 16, [0xff, 0xff, 0xff, 0xff]);
    arrow.set_buffer_scale(2);
    arrow.attach(Some(&pixels), 0, 0);
    arrow.commit();
    pointer.set_cursor(1, Some(&arrow), 3, 4);
    conn.flush().unwrap();
    match next_cursor() {
        Cursor::Image { contents, scale, hotspot } => {
            assert_eq!((contents.width, contents.height, scale, hotspot), (16, 16, 2, (3.0, 4.0)));
        }
        other => panic!("not an image: {other:?}"),
    }

    pointer.set_cursor(1, None, 0, 0);
    conn.flush().unwrap();
    assert!(matches!(next_cursor(), Cursor::Hidden));
}

/// The dma-buf feedback names the GPU's render node (226:128) and the
/// formats, each linear; a buffer of a dma-buf of fwe's, linear, is the
/// display's (its pixels, red first or blue first, reach the window side),
/// and one of another descriptor, or of a modifier other than linear,
/// fails. Without a Vulkan driver there is no GPU, and no `linux-dmabuf`.
#[cfg(target_os = "macos")]
#[test]
fn dma_bufs_of_the_render_node() {
    let compositor = Compositor::start("wayland-g");
    let (conn, mut queue, mut client) = connect(&compositor);
    let qh = queue.handle();
    let Some(dmabuf) = client.dmabuf.clone() else {
        assert!(!fwe_kernel::vulkan::driver::installed(), "a GPU, but no linux-dmabuf");
        return;
    };
    let _feedback = dmabuf.get_default_feedback(&qh, ());
    until(&mut queue, &mut client, &conn, "feedback done");
    // makedev(226, 128), as Linux encodes it.
    let node = (226u64 << 8 | 128).to_ne_bytes().to_vec();
    let want = [
        "format table 64".to_string(),
        format!("main device {node:?}"),
        format!("tranche device {node:?}"),
        format!("tranche formats {:?}", [0u8, 0, 1, 0, 2, 0, 3, 0]),
        "tranche flags Ok(TrancheFlags(0x0))".to_string(),
        "tranche done".to_string(),
        "feedback done".to_string(),
    ];
    // The feedback's events (the output's come in the same turn).
    let feedback: Vec<String> =
        client.seen.iter().skip_while(|s| !s.starts_with("format table")).cloned().collect();
    assert_eq!(feedback, want);
    let entry = |i: usize| {
        let e = &client.format_table[i * 16..i * 16 + 16];
        (
            u32::from_ne_bytes(e[..4].try_into().unwrap()),
            u64::from_ne_bytes(e[8..].try_into().unwrap()),
        )
    };
    // ARGB8888, XRGB8888, ABGR8888, XBGR8888, linear.
    assert_eq!(
        (0..4).map(entry).collect::<Vec<_>>(),
        [(0x3432_5241, 0), (0x3432_5258, 0), (0x3432_4241, 0), (0x3432_4258, 0)]
    );
    let no_flags = zwp_linux_buffer_params_v1::Flags::empty;

    // A dma-buf of fwe's: 5×2 pixels, 32 bytes a row, from byte 64.
    let page = fwe_kernel::filestore::data::PAGE;
    let held = fwe_kernel::dmabuf::create(2 * page).unwrap();
    let (object, _) = fwe_kernel::dmabuf::object(held).unwrap();
    let map = fwe_kernel::hostmap::HostMap::file(
        object.as_raw_fd(),
        0,
        page as usize,
        libc::PROT_READ | libc::PROT_WRITE,
        true,
    )
    .unwrap();
    let (w, h, stride, offset) = (5u32, 2u32, 32u32, 64u32);
    let pixels: Vec<u8> = (0..stride * h).map(|k| k as u8).collect();
    // SAFETY: the mapping just made, a page long.
    unsafe {
        std::ptr::copy_nonoverlapping(
            pixels.as_ptr(),
            map.ptr().cast::<u8>().add(offset as usize),
            pixels.len(),
        )
    };
    let surface = client.compositor.as_ref().expect("a compositor").create_surface(&qh, ());
    for (format, red_first) in [(0x3432_5241, false), (0x3432_4258, true)] {
        let params = dmabuf.create_params(&qh, ());
        params.add(object.as_fd(), 0, offset, stride, 0, 0);
        let buffer = params.create_immed(w as i32, h as i32, format, no_flags(), &qh, ());
        surface.attach(Some(&buffer), 0, 0);
        surface.commit();
        conn.flush().unwrap();
        let contents = compositor.next_of(|m| match m {
            ToUi::Contents { contents, .. } => Some(contents),
            _ => None,
        });
        let mut want = pixels.clone();
        if red_first {
            for row in want.chunks_mut(stride as usize) {
                for p in row[..w as usize * 4].chunks_mut(4) {
                    p.swap(0, 2);
                }
            }
        }
        let c = contents;
        assert_eq!((c.width, c.height, c.stride, c.opaque), (w, h, stride, red_first));
        assert_eq!(&c.pixels[..], &want[..], "{format:#x}");
    }

    // A descriptor no dma-buf's, and a modifier not linear: failed.
    let file = pool_file(&[0; 4096]);
    for (fd, modifier) in [(file.as_fd(), 0u64), (object.as_fd(), 1 << 56 | 1)] {
        let params = dmabuf.create_params(&qh, ());
        params.add(fd, 0, 0, 32, (modifier >> 32) as u32, modifier as u32);
        params.create(8, 8, 0x3432_5241, no_flags());
        until(&mut queue, &mut client, &conn, "dma-buf buffer failed");
        client.seen.retain(|s| s != "dma-buf buffer failed");
    }
    drop(map);
    fwe_kernel::dmabuf::release(held);
}
