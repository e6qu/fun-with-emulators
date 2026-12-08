//! `fwe-display`: fwe's display add-on. Linux programs' windows are macOS
//! windows: a Wayland compositor whose toplevels are `NSWindow`s, and an
//! X server (Xwayland, run by fwe) for X11 programs, whose windows it
//! manages as Wayland ones.
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this crate's documentation are to be interpreted as
//! described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they
//! appear in all capitals, as shown here.

pub mod keys;
pub mod wayland;
#[cfg(target_os = "macos")]
pub mod window;
