//! fwe's display for Linux programs: the Wayland socket of `fwe-display`,
//! fwe's display add-on, whose windows are the Mac's.
//!
//! A guest's Wayland client connects to `wayland-0` in its
//! `XDG_RUNTIME_DIR`, which fwe gives as `/run/user/UID` with the add-on
//! installed ([`GUEST_RUNTIME`], [`guest_runtime`]; with `DISPLAY` and
//! `WAYLAND_DISPLAY`, each unless fwe's environment names one): a Unix
//! socket the guest
//! connects by the name `/run/user/N/wayland-0` reaches the display's
//! socket, `display/wayland-0` in fwe's directory for the user
//! ([`host_socket`]), unless the guest has a socket of its own there (a
//! compositor it runs itself). A guest that binds the name binds its own.
//! The display's X server (Xwayland, which the display starts as an X
//! client first connects) is the guest's display `:0` the same way: a
//! connection to `/tmp/.X11-unix/X0` reaches `display/X0`, unless the
//! guest has a socket of its own there (an X server it runs itself); with
//! the add-on installed, fwe relays no host display ([`crate::x11`]). The
//! display's X server holds `:0`'s abstract name, which Linux's libxcb
//! tries first, in the initial network namespace, as a Linux system's X
//! server holds its own ([`holds_abstract`]): a connection by it reaches
//! the display, and a guest's X server cannot bind it (`EADDRINUSE`), so
//! it takes another number, as it would beside a running `:0`.
//!
//! The display is an add-on of fwe's ([`crate::addon`]): one process for
//! the user's session, started by a fresh fwe if it is installed beside
//! fwe and not running ([`crate::addon::start_all`]). A connection made
//! while it starts waits for its socket; without the add-on, a connection
//! by the display's name is refused, and fwe says once what would serve
//! it ([`crate::addon::Addon::refused`]).

/// The start of the `XDG_RUNTIME_DIR` fwe gives a guest: `/run/user/UID`,
/// as `systemd-logind` makes it.
pub const GUEST_RUNTIME: &[u8] = b"/run/user/";

/// The display's socket's name in a runtime directory: `WAYLAND_DISPLAY`'s
/// default.
pub const SOCKET: &[u8] = b"wayland-0";

/// The X display's socket: its guest name (display `:0`), and its name in
/// the display's directory.
pub const X_GUEST: &[u8] = b"/tmp/.X11-unix/X0";
pub const X_SOCKET: &[u8] = b"X0";

/// The guest's `XDG_RUNTIME_DIR` for a process of user `uid`.
pub fn guest_runtime(uid: u32) -> Vec<u8> {
    [GUEST_RUNTIME, uid.to_string().as_bytes()].concat()
}

/// The display's socket on the host.
pub fn socket() -> Option<Vec<u8>> {
    crate::addon::DISPLAY.socket()
}

/// The add-on's program, if it is installed beside fwe's.
pub fn addon() -> Option<std::path::PathBuf> {
    crate::addon::DISPLAY.installed()
}

/// Whether `name` (a guest Unix socket's path) is the display's Wayland
/// socket, `/run/user/N/wayland-0`.
pub fn is_guest_name(name: &[u8]) -> bool {
    let Some(rest) = name.strip_prefix(GUEST_RUNTIME) else { return false };
    let Some(slash) = rest.iter().position(|&b| b == b'/') else { return false };
    let (uid, file) = rest.split_at(slash);
    !uid.is_empty() && uid.iter().all(u8::is_ascii_digit) && &file[1..] == SOCKET
}

/// The host socket guest name `name` stands for when connecting, if it
/// is the display's and the guest has no socket of its own there
/// (`own_socket`, asked only then).
pub fn host_socket(name: &[u8], own_socket: impl FnOnce() -> bool) -> Option<Vec<u8>> {
    let file = if is_guest_name(name) {
        SOCKET
    } else if name == X_GUEST {
        X_SOCKET
    } else {
        return None;
    };
    if own_socket() {
        return None;
    }
    crate::addon::DISPLAY.file(file)
}

/// Whether abstract name `name` (without its leading NUL) is the
/// display's: `:0`'s, in the initial network namespace, with the add-on
/// installed.
pub fn holds_abstract(name: &[u8]) -> bool {
    name == X_GUEST && crate::netns::current().is_none() && addon().is_some()
}

/// The display's X socket.
pub fn x_socket() -> Option<Vec<u8>> {
    crate::addon::DISPLAY.file(X_SOCKET)
}

/// Whether host path `path` is one of the display's sockets.
pub fn is_host_socket(path: &[u8]) -> bool {
    socket().is_some_and(|s| s == path) || x_socket().is_some_and(|s| s == path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `/run/user/N/wayland-0` is the display's, for any user; other
    /// names, and other sockets of the runtime directory, are not.
    #[test]
    fn the_displays_guest_name() {
        assert!(is_guest_name(b"/run/user/0/wayland-0"));
        assert!(is_guest_name(b"/run/user/501/wayland-0"));
        assert!(!is_guest_name(b"/run/user/501/wayland-1"));
        assert!(!is_guest_name(b"/run/user//wayland-0"));
        assert!(!is_guest_name(b"/run/user/x/wayland-0"));
        assert!(!is_guest_name(b"/run/user/501/pulse/native"));
        assert!(!is_guest_name(b"/tmp/wayland-0"));
        assert_eq!(guest_runtime(501), b"/run/user/501");
    }

    /// A guest's own socket at the name is its own; otherwise the name is
    /// the display's socket.
    #[test]
    fn a_guests_own_socket_is_its_own() {
        assert_eq!(host_socket(b"/run/user/0/wayland-0", || true), None);
        assert_eq!(host_socket(b"/run/user/0/wayland-0", || false), socket());
        assert_eq!(host_socket(b"/tmp/x", || panic!("not asked")), None);
        assert_eq!(host_socket(b"/tmp/.X11-unix/X0", || true), None);
        assert_eq!(host_socket(b"/tmp/.X11-unix/X0", || false), x_socket());
        assert_eq!(host_socket(b"/tmp/.X11-unix/X1", || panic!("not asked")), None);
        assert!(x_socket().is_none_or(|x| is_host_socket(&x)));
    }
}
