//! The compositor's protocol, without windows: a Wayland client in the test
//! makes a toplevel and draws it, and the test stands in for the windowing
//! side, reading what the compositor tells it and sending it input.
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this file are to be interpreted as described in BCP 14
//! (RFC 2119, RFC 8174) when, and only when, they appear in all capitals,
//! as shown here.

#![allow(clippy::disallowed_methods)] // tests sleep as they like

use fwe_display::wayland::{self, FromUi, ToUi, UiLink};
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;
use wayland_client::protocol::{
    wl_buffer, wl_compositor, wl_keyboard, wl_pointer, wl_registry, wl_seat, wl_shm, wl_shm_pool,
    wl_surface,
};
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle, WEnum, delegate_noop};
use wayland_protocols::xdg::shell::client::{xdg_surface, xdg_toplevel, xdg_wm_base};

/// What the client saw, in order.
#[derive(Default)]
struct Client {
    compositor: Option<wl_compositor::WlCompositor>,
    shm: Option<wl_shm::WlShm>,
    wm: Option<xdg_wm_base::XdgWmBase>,
    seat: Option<wl_seat::WlSeat>,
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
                "wl_shm" => c.shm = Some(registry.bind(name, 1, qh, ())),
                "xdg_wm_base" => c.wm = Some(registry.bind(name, version.min(6), qh, ())),
                "wl_seat" => c.seat = Some(registry.bind(name, version.min(7), qh, ())),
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
            xdg_toplevel::Event::Configure { width, height, .. } => {
                c.seen.push(format!("configure {width}x{height}"));
            }
            xdg_toplevel::Event::Close => c.seen.push("close".into()),
            _ => {}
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
            wl_pointer::Event::Enter { surface_x, surface_y, .. } => {
                c.seen.push(format!("pointer enter {surface_x},{surface_y}"));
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

delegate_noop!(Client: ignore wl_compositor::WlCompositor);
delegate_noop!(Client: ignore wl_surface::WlSurface);
delegate_noop!(Client: ignore wl_shm::WlShm);
delegate_noop!(Client: ignore wl_shm_pool::WlShmPool);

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
        std::thread::spawn(move || wayland::run(&path, &control_path, link));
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
    let path = std::env::temp_dir().join(format!("fwe-display-pool-{}", std::process::id()));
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

/// A toplevel's life: configured, drawn (its pixels reach the window side
/// exactly), given keys and buttons, asked to close, and gone.
#[test]
fn a_toplevel_is_a_window() {
    let compositor = Compositor::start("wayland-a");
    let conn = Connection::from_socket(UnixStream::connect(&compositor.socket).unwrap()).unwrap();
    let mut queue = conn.new_event_queue();
    let qh = queue.handle();
    conn.display().get_registry(&qh, ());
    let mut client = Client::default();
    queue.roundtrip(&mut client).unwrap();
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

    let window = match compositor.next() {
        ToUi::Open { window, title, width, height } => {
            assert_eq!((title.as_str(), width, height), ("hello", w, h));
            window
        }
        other => panic!("not an open: {other:?}"),
    };
    match compositor.next() {
        ToUi::Frame { window: f, width, height, stride: s, pixels: got } => {
            assert_eq!((f, width, height, s), (window, w, h, stride));
            assert_eq!(&got[..], &pixels[..]);
        }
        other => panic!("not a frame: {other:?}"),
    }
    until(&mut queue, &mut client, &conn, "buffer released");

    // The test interface: the window listed, its contents captured, a
    // window it does not know refused.
    compositor.send(FromUi::Shown { window, shown: true });
    assert_eq!(compositor.command("windows"), format!("{window} 3x2 shown hello\n"));
    let image = compositor.socket.with_file_name("capture.ppm");
    let capture = format!("capture {window} {}", image.display());
    assert_eq!(compositor.command(&capture), "ok\n");
    let mut want = b"P6\n3 2\n255\n".to_vec();
    for y in 0..2u8 {
        for x in 0..3u8 {
            want.extend([0x80, y, x]);
        }
    }
    assert_eq!(std::fs::read(&image).unwrap(), want);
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

    compositor.send(FromUi::Pointer { window, x: 1.0, y: 1.5 });
    compositor.send(FromUi::Pointer { window, x: 2.0, y: 0.5 });
    compositor.send(FromUi::Button { window, button: 0x110, pressed: true });
    until(&mut queue, &mut client, &conn, "button 0x110 down");
    let pointer: Vec<&str> = client
        .seen
        .iter()
        .map(String::as_str)
        .filter(|s| s.starts_with("pointer") || s.starts_with("button"))
        .collect();
    assert_eq!(pointer, ["pointer enter 1,1.5", "pointer at 2,0.5", "button 0x110 down"]);

    compositor.send(FromUi::Resized { window, width: 640, height: 480 });
    until(&mut queue, &mut client, &conn, "configure 640x480");

    compositor.send(FromUi::CloseAsked { window });
    until(&mut queue, &mut client, &conn, "close");
    toplevel.destroy();
    conn.flush().unwrap();
    loop {
        match compositor.next() {
            ToUi::Close { window: closed } => {
                assert_eq!(closed, window);
                break;
            }
            ToUi::Frame { .. } | ToUi::Title { .. } => {}
            other => panic!("not a close: {other:?}"),
        }
    }
    let _ = std::fs::remove_dir_all(compositor.socket.parent().unwrap());
}
