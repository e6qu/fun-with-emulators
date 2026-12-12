//! The display's X server: Xwayland, the X.org server as a Wayland
//! client, started as an X client first connects.
//!
//! The display listens at its X socket (`X0` beside its Wayland socket,
//! which a guest reaches as `/tmp/.X11-unix/X0`: [`fwe_kernel::display`]).
//! As a client first connects, it starts Xwayland, rootless, under fwe in
//! a userland of its own ([`userland`]), handing it the listening
//! socket (`-listenfd`), its window manager's socket (`-wm`, the other end
//! the display's [`Xwm`]) and a pipe it writes its display's number to
//! once it is ready (`-displayfd`); Xwayland accepts the connection. Its
//! clients are whoever reaches the socket, which is in fwe's directory for
//! the Mac user, as the display's Wayland clients are: every guest user is
//! the Mac user, so Xwayland's own check that a client is its user
//! (`si:localuser`) is off (`-ac`), and a program run as another guest
//! user (a browser as `nobody`) is let in. Xwayland connects to the
//! display as a Wayland client like any other, by its socket; its
//! connection is told by its process (the peer's), and only it
//! is offered `xwayland_shell_v1`, by which it names each X window's
//! surface by a serial ([`State::x_serials`]). It draws on the GPU
//! (glamor, over Mesa's GBM and Zink on fwe's Vulkan driver), finding the
//! GPU's render node in the display's dma-buf feedback: its windows'
//! buffers are dma-bufs the display imports, and X programs drawing with
//! OpenGL get the GPU too (DRI3, which Mesa's GLX takes Zink to need).
//! Where the display has no GPU (no feedback), Xwayland draws in shared
//! memory. It ends as its last client does (`-terminate`), and the next
//! connection starts it again.
//!
//! Its userland is made the first time a client connects, if Xwayland is
//! not in it (or not all it runs with, [`NEEDED`]): Alpine's image pulled
//! by fwe ([`IMAGE`]), then Xwayland and the X server's fonts and keymaps
//! installed into it by Alpine's `apk` run under fwe ([`PACKAGES`]); one
//! an earlier display left half made is made again. The clients wait meanwhile (their connections in the
//! socket's backlog); what the steps print goes to the display's log.
//!
//! With `FWE_DISPLAY_TRACE` in the display's environment (the fwe that
//! started it had it), Xwayland's system calls are traced to
//! `xwayland.trace` beside the display's socket (`fwe --strace`).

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

/// The X server: its socket, its root being made, and Xwayland while it
/// runs.
pub(super) struct Xserver {
    listener: UnixListener,
    path: PathBuf,
    preparing: Option<Preparing>,
    running: Option<Running>,
    said: bool,
}

/// The image Xwayland's root is made from.
const IMAGE: &str = "alpine:3.25";

/// What `apk` installs into it: Xwayland, the keymaps it compiles (by
/// `xkbcomp`), the core fonts' default (`fixed`) with what indexes them,
/// and glamor's GPU (Mesa's GBM, EGL and Zink, and Vulkan's loader, which
/// finds fwe's driver).
const PACKAGES: &str = "xwayland xkbcomp xkeyboard-config mkfontscale font-misc-misc font-alias \
                        mesa-gbm mesa-egl mesa-dri-gallium vulkan-loader";

/// What Xwayland runs with, in its root: itself, and glamor's GBM, EGL,
/// Zink and Vulkan loader. A userland without one of them (made by an
/// earlier display) is made again.
const NEEDED: [&str; 5] = [
    "usr/bin/Xwayland",
    "usr/lib/libgbm.so.1",
    "usr/lib/libEGL.so.1",
    "usr/lib/dri/zink_dri.so",
    "usr/lib/libvulkan.so.1",
];

/// A step of making Xwayland's root.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// `fwe --pull` of [`IMAGE`].
    Pull,
    /// `apk add` of [`PACKAGES`], then the fonts' indexes.
    Install,
}

/// Xwayland's root being made: the step's process, and the pipe its
/// output comes by (at its end once the process has).
struct Preparing {
    step: Step,
    child: std::process::Child,
    output: OwnedFd,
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
    /// A step of making Xwayland's root saying something, or ending.
    Preparing,
}

/// The user's home: their account's (as `NSHomeDirectory` has it), not
/// the environment's, which is whichever the fwe that started the display
/// was given.
fn home() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0 as libc::c_char; 4096];
    // SAFETY: zeroed bytes are a valid `passwd`, which getpwuid_r fills.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwuid_r writes the entry and its strings into `pw` and
    // `buf`, of the length given, and `found` to `pw` or null.
    let r = unsafe {
        libc::getpwuid_r(libc::getuid(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut found)
    };
    if r != 0 || found.is_null() || pw.pw_dir.is_null() {
        return None;
    }
    // SAFETY: a NUL-terminated string in `buf`, which is alive here.
    let dir = unsafe { std::ffi::CStr::from_ptr(pw.pw_dir) };
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes())))
}

/// The userland Xwayland runs in: `~/Library/Caches/fwe/xwayland`.
pub(super) fn userland() -> Option<PathBuf> {
    Some(home()?.join("Library/Caches/fwe/xwayland"))
}

/// Whether Xwayland is in its userland: its root (named after the
/// userland, as `fwe --pull` names it) has what it runs with ([`NEEDED`]).
fn made(userland: &Path) -> bool {
    let root = userland.join("xwayland");
    NEEDED.iter().all(|f| root.join(f).exists())
}

/// Remove `path` and all it holds, giving the user write and search
/// permission on each directory first (an image's directory can deny its
/// owner, as fwe keeps it).
fn remove_tree(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return std::fs::remove_file(path);
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    for entry in std::fs::read_dir(path)? {
        remove_tree(&entry?.path())?;
    }
    std::fs::remove_dir(path)
}

/// fwe's program, beside the display's.
fn fwe() -> Result<PathBuf, String> {
    Ok(std::env::current_exe()
        .map_err(|e| format!("fwe-display's own path: {e}"))?
        .with_file_name("fwe"))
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
        Ok(Xserver {
            listener,
            path: path.to_path_buf(),
            preparing: None,
            running: None,
            said: false,
        })
    }

    /// What to wait on now, and for what.
    pub(super) fn waits(&self) -> Vec<(i32, Wait)> {
        if let Some(p) = &self.preparing {
            return vec![(p.output.as_raw_fd(), Wait::Preparing)];
        }
        match &self.running {
            None => vec![(self.listener.as_raw_fd(), Wait::Listener)],
            Some(Running { ready: Some(r), .. }) => vec![(r.as_raw_fd(), Wait::Ready)],
            Some(Running { xwm: Some(x), .. }) => {
                x.fds().into_iter().map(|fd| (fd, Wait::Xwm)).collect()
            }
            Some(_) => Vec::new(),
        }
    }

    /// What `waits`' descriptor for `what` said.
    pub(super) fn ready(&mut self, state: &mut State, what: Wait) {
        match what {
            Wait::Listener => self.begin(state),
            Wait::Preparing => self.prepared(state),
            Wait::Ready => {
                let Some(r) = self.running.as_mut() else { return };
                r.ready = None;
                let Some(end) = r.wm_end.take() else { return };
                match Xwm::new(end) {
                    Ok(xwm) => {
                        eprintln!("fwe-display: Xwayland is ready; its window manager runs");
                        r.xwm = Some(xwm);
                        // `CLIPBOARD` is the display's selection's.
                        state.x_requests.push(super::xwm::Request::Selection);
                        self.serve(state);
                    }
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
            state.x_focused(None);
            return;
        };
        if let Err(e) = xwm.serve(state) {
            eprintln!("fwe-display: Xwayland's window manager: {e}");
            self.ended(state);
        }
    }

    /// Xwayland ended (or did not start): its windows go, and the next
    /// client starts it again.
    fn ended(&mut self, state: &mut State) {
        if let Some(mut r) = self.running.take() {
            let _ = r.child.kill();
            match r.child.wait() {
                Ok(st) => eprintln!("fwe-display: Xwayland ended: {st}"),
                Err(e) => eprintln!("fwe-display: Xwayland: {e}"),
            }
        }
        state.xwayland = None;
        state.x_requests.clear();
        state.x_focused(None);
    }

    /// A client is waiting: Xwayland started, or its root made first.
    fn begin(&mut self, state: &mut State) {
        let begun = match userland().map(|u| made(&u)) {
            None => Err("the user has no home directory".to_string()),
            Some(true) => self.start(state),
            Some(false) => self.prepare(Step::Pull),
        };
        if let Err(e) = begun {
            self.refuse(&e);
        }
    }

    /// Xwayland cannot be had: the clients waiting are told no (their
    /// connections closed), and the reason said once.
    fn refuse(&mut self, why: &str) {
        if !self.said {
            eprintln!("fwe-display: Xwayland: {why}");
            self.said = true;
        }
        while let Ok((s, _)) = self.listener.accept() {
            drop(s);
        }
    }

    /// Step `step` of making Xwayland's root, begun.
    fn prepare(&mut self, step: Step) -> Result<(), String> {
        let land = userland().ok_or("the user has no home directory")?;
        let mut cmd = std::process::Command::new(fwe()?);
        match step {
            Step::Pull => {
                eprintln!("fwe-display: making Xwayland's userland {}", land.display());
                // What an earlier display left half made.
                if land.exists() {
                    remove_tree(&land).map_err(|e| format!("{}: {e}", land.display()))?;
                }
                // (Its layers kept in the user's caches, found by `HOME`.)
                cmd.arg("--pull").arg(IMAGE).arg(&land);
                cmd.env("HOME", home().ok_or("the user has no home directory")?);
            }
            Step::Install => {
                let script = format!(
                    "apk add -q --no-progress {PACKAGES} && \
                     mkfontscale /usr/share/fonts/misc && mkfontdir /usr/share/fonts/misc"
                );
                cmd.arg("-r").arg(&land).args(["/bin/sh", "-c", &script]).env_clear();
            }
        }
        let mut ends = [0; 2];
        // SAFETY: pipe writes the two descriptors it makes.
        if unsafe { libc::pipe(ends.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        // SAFETY: the pipe's ends, just made, owned from here on.
        let (output, said) =
            unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        // SAFETY: plain host calls on the descriptor just made.
        unsafe {
            libc::fcntl(output.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(output.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK);
        }
        let err = said.try_clone().map_err(|e| e.to_string())?;
        cmd.stdin(std::process::Stdio::null()).stdout(said).stderr(err);
        let child = cmd.spawn().map_err(|e| format!("{step:?}: {e}"))?;
        self.preparing = Some(Preparing { step, child, output });
        Ok(())
    }

    /// What the step making Xwayland's root said, passed to the log; once
    /// it has ended, the next step, or Xwayland started.
    fn prepared(&mut self, state: &mut State) {
        let Some(p) = self.preparing.as_mut() else { return };
        let mut buf = [0u8; 4096];
        loop {
            // SAFETY: a read into a buffer of its length.
            let n = unsafe { libc::read(p.output.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                use std::io::Write;
                let _ = std::io::stderr().write_all(&buf[..n as usize]);
                continue;
            }
            if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
                return;
            }
            break;
        }
        let Some(mut p) = self.preparing.take() else { return };
        let status = p.child.wait().map_err(|e| e.to_string());
        let next = match (p.step, status) {
            (step, Err(e)) => Err(format!("making its root, {step:?}: {e}")),
            (step, Ok(s)) if !s.success() => Err(format!("making its root, {step:?}: {s}")),
            (Step::Pull, Ok(_)) => self.prepare(Step::Install),
            (Step::Install, Ok(_)) => {
                eprintln!("fwe-display: Xwayland's userland is made");
                self.start(state)
            }
        };
        if let Err(e) = next {
            self.refuse(&e);
        }
    }

    /// Start Xwayland.
    fn start(&mut self, state: &mut State) -> Result<(), String> {
        let land = userland().ok_or("the user has no home directory")?;
        let fwe = fwe()?;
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
        if std::env::var_os("FWE_DISPLAY_TRACE").is_some() {
            let trace = self.path.with_file_name("xwayland.trace");
            cmd.arg("--strace").arg(format!("--strace-file={}", trace.display()));
        }
        // (Its userland's session: the display's Wayland socket is its
        // runtime directory's, given as `-e` for it to name.)
        cmd.arg("-r")
            .arg(&land)
            .arg("-e")
            .arg(format!("XDG_RUNTIME_DIR={runtime}"))
            .args(["-e", "WAYLAND_DISPLAY=wayland-0"])
            .args(["/usr/bin/Xwayland", ":0", "-rootless", "-terminate"])
            .args(["-listenfd", "3", "-wm", "4", "-displayfd", "5", "-ac"])
            .env_clear()
            .stdin(std::process::Stdio::null());
        // fwe's own choice of the Mac's Vulkan driver, which glamor draws
        // with, as the display was started with it.
        if let Some(driver) = std::env::var_os("FWE_VULKAN_DRIVER") {
            cmd.env("FWE_VULKAN_DRIVER", driver);
        }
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
        if let Some(mut p) = self.preparing.take() {
            let _ = p.child.kill();
            let _ = p.child.wait();
        }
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
