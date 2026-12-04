//! The display's X server: Xwayland, the X.org server as a Wayland
//! client, started as an X client first connects.
//!
//! The display listens at its X socket (`X0` beside its Wayland socket,
//! which a guest reaches as `/tmp/.X11-unix/X0`: [`fwe_kernel::display`]).
//! As a client first connects, it starts Xwayland, rootless, under fwe from
//! a root of its own ([`root`]), handing it the listening
//! socket (`-listenfd`), its window manager's socket (`-wm`, the other end
//! the display's [`Xwm`]) and a pipe it writes its display's number to
//! once it is ready (`-displayfd`); Xwayland accepts the connection. It
//! connects to the display as a Wayland client like any other, by its
//! socket; its connection is told by its process (the peer's), and only it
//! is offered `xwayland_shell_v1`, by which it names each X window's
//! surface by a serial ([`State::x_serials`]). It ends as its last client
//! does (`-terminate`), and the next connection starts it again.

use super::{ClientState, State, xwm::Xwm};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use wayland_protocols::xwayland::shell::v1::server::{xwayland_shell_v1, xwayland_surface_v1};
use wayland_server::backend::{ClientId, GlobalId, ObjectId};
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource};

pub(super) fn globals(dh: &DisplayHandle) -> GlobalId {
    dh.create_global::<State, xwayland_shell_v1::XwaylandShellV1, ()>(1, ())
}

/// The X server: its socket, and Xwayland while it runs.
pub(super) struct Xserver {
    listener: UnixListener,
    path: PathBuf,
    running: Option<Running>,
    said: bool,
}

/// A running Xwayland: its process, the pipe it says it is ready on, and
/// its window manager once it is.
struct Running {
    child: std::process::Child,
    ready: Option<OwnedFd>,
    wm_end: Option<UnixStream>,
    xwm: Option<Xwm>,
}

/// What the loop waits on for the X server.
pub(super) enum Wait {
    /// A client connecting with no Xwayland running.
    Listener,
    /// Xwayland saying it is ready.
    Ready,
    /// The window manager's connection.
    Xwm,
}

/// The root Xwayland runs from: `~/Library/Caches/fwe/xwayland`.
pub(super) fn root() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join("Library/Caches/fwe/xwayland"))
}

/// A descriptor of `fd`'s, close-on-exec, numbered 10 or more (so that a
/// child's `dup2` to 3, 4 or 5 never closes another it is handed).
fn high(fd: i32) -> std::io::Result<OwnedFd> {
    // SAFETY: a plain host call duplicating a descriptor of ours.
    let n = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the descriptor just made, owned from here on.
    Ok(unsafe { OwnedFd::from_raw_fd(n) })
}

impl Xserver {
    /// Listen at `path`.
    pub(super) fn bind(path: &Path) -> Result<Xserver, String> {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        Ok(Xserver { listener, path: path.to_path_buf(), running: None, said: false })
    }

    /// What to wait on now, and for what.
    pub(super) fn waits(&self) -> Vec<(i32, Wait)> {
        match &self.running {
            None => vec![(self.listener.as_raw_fd(), Wait::Listener)],
            Some(Running { ready: Some(r), .. }) => vec![(r.as_raw_fd(), Wait::Ready)],
            Some(Running { xwm: Some(x), .. }) => vec![(x.fd(), Wait::Xwm)],
            Some(_) => Vec::new(),
        }
    }

    /// What `waits`' descriptor for `what` said.
    pub(super) fn ready(&mut self, state: &mut State, what: Wait) {
        match what {
            Wait::Listener => {
                if let Err(e) = self.start(state) {
                    if !self.said {
                        eprintln!("fwe-display: Xwayland: {e}");
                        self.said = true;
                    }
                    // The clients waiting are told no.
                    while let Ok((s, _)) = self.listener.accept() {
                        drop(s);
                    }
                }
            }
            Wait::Ready => {
                let Some(r) = self.running.as_mut() else { return };
                r.ready = None;
                let Some(end) = r.wm_end.take() else { return };
                match Xwm::new(end) {
                    Ok(xwm) => r.xwm = Some(xwm),
                    Err(e) => {
                        eprintln!("fwe-display: {e}");
                        self.ended(state);
                    }
                }
            }
            Wait::Xwm => self.serve(state),
        }
    }

    /// The window manager's turn: Xwayland's events, and the compositor's
    /// requests.
    pub(super) fn serve(&mut self, state: &mut State) {
        let Some(Running { xwm: Some(xwm), .. }) = self.running.as_mut() else {
            state.x_requests.clear();
            return;
        };
        if xwm.serve(state).is_err() {
            self.ended(state);
        }
    }

    /// Xwayland ended (or did not start): its windows go, and the next
    /// client starts it again.
    fn ended(&mut self, state: &mut State) {
        if let Some(mut r) = self.running.take() {
            let _ = r.child.kill();
            let _ = r.child.wait();
        }
        state.xwayland = None;
        state.x_requests.clear();
    }

    /// Start Xwayland.
    fn start(&mut self, state: &mut State) -> Result<(), String> {
        let root = root().ok_or("no home directory: HOME is not set")?;
        if !root.join("usr/bin/Xwayland").is_file() {
            return Err(format!("no Xwayland in {}", root.display()));
        }
        let fwe = std::env::current_exe()
            .map_err(|e| format!("fwe-display's own path: {e}"))?
            .with_file_name("fwe");
        let (wm_end, xwayland_end) = UnixStream::pair().map_err(|e| e.to_string())?;
        let mut ends = [0; 2];
        // SAFETY: pipe writes the two descriptors it makes.
        if unsafe { libc::pipe(ends.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        // SAFETY: the pipe's ends, just made, owned from here on.
        let (ready, said) =
            unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        let handed = [
            high(self.listener.as_raw_fd()).map_err(|e| e.to_string())?,
            high(xwayland_end.as_raw_fd()).map_err(|e| e.to_string())?,
            high(said.as_raw_fd()).map_err(|e| e.to_string())?,
        ];
        let raw: [i32; 3] = [handed[0].as_raw_fd(), handed[1].as_raw_fd(), handed[2].as_raw_fd()];
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let runtime = format!("/run/user/{uid}");
        let mut cmd = std::process::Command::new(&fwe);
        cmd.arg("--root")
            .arg(&root)
            .args(["/usr/bin/Xwayland", ":0", "-rootless", "-terminate"])
            .args(["-listenfd", "3", "-wm", "4", "-displayfd", "5"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("WAYLAND_DISPLAY", format!("{runtime}/wayland-0"))
            .stdin(std::process::Stdio::null());
        use std::os::unix::process::CommandExt;
        // SAFETY: only dup2 between fork and exec, which is async-signal-
        // safe; the descriptors are this process's, open across the fork.
        unsafe {
            cmd.pre_exec(move || {
                for (i, fd) in raw.iter().enumerate() {
                    if libc::dup2(*fd, 3 + i as i32) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = cmd.spawn().map_err(|e| format!("{}: {e}", fwe.display()))?;
        state.xwayland = Some(child.id() as i32);
        drop(handed);
        drop(said);
        drop(xwayland_end);
        self.running = Some(Running { child, ready: Some(ready), wm_end: Some(wm_end), xwm: None });
        Ok(())
    }
}

impl Drop for Xserver {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if let Some(mut r) = self.running.take() {
            let _ = r.child.kill();
            let _ = r.child.wait();
        }
    }
}

/// The process at the other end of Unix socket `fd`.
pub(super) fn peer_pid(fd: i32) -> Option<i32> {
    #[cfg(target_os = "macos")]
    {
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        // SAFETY: an option buffer of the length given.
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&raw mut pid).cast(),
                &mut len,
            )
        };
        (r == 0).then_some(pid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        // SAFETY: zeroed bytes are a valid `ucred`.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: an option buffer of the length given.
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &mut len,
            )
        };
        (r == 0).then_some(cred.pid)
    }
}

impl GlobalDispatch<xwayland_shell_v1::XwaylandShellV1, ()> for State {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<xwayland_shell_v1::XwaylandShellV1>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }

    fn can_view(client: Client, _: &()) -> bool {
        client.get_data::<ClientState>().is_some_and(|c| c.xwayland)
    }
}

impl Dispatch<xwayland_shell_v1::XwaylandShellV1, ()> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &xwayland_shell_v1::XwaylandShellV1,
        request: xwayland_shell_v1::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        if let xwayland_shell_v1::Request::GetXwaylandSurface { id, surface } = request {
            let taken = state
                .surfaces
                .get(&surface.id())
                .is_none_or(|s| !matches!(s.role, super::surface::Role::None));
            let x = data_init.init(id, surface.id());
            if taken {
                x.post_error(xwayland_shell_v1::Error::Role, "the surface has a role already");
            }
        }
    }
}

impl Dispatch<xwayland_surface_v1::XwaylandSurfaceV1, ObjectId> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &xwayland_surface_v1::XwaylandSurfaceV1,
        request: xwayland_surface_v1::Request,
        surface: &ObjectId,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if let xwayland_surface_v1::Request::SetSerial { serial_lo, serial_hi } = request {
            let serial = u64::from(serial_lo) | u64::from(serial_hi) << 32;
            state.x_serials.insert(serial, surface.clone());
        }
    }

    fn destroyed(
        state: &mut Self,
        _: ClientId,
        _: &xwayland_surface_v1::XwaylandSurfaceV1,
        surface: &ObjectId,
    ) {
        state.x_serials.retain(|_, s| s != surface);
    }
}
