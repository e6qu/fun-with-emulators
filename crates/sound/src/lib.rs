//! `fwe-sound`: fwe's sound add-on. A PulseAudio server speaking
//! PulseAudio's native protocol to Linux programs (libpulse, ALSA's pulse
//! plugin, PipeWire's pulse tunnel), playing on the Mac's default output
//! and recording from its default input through CoreAudio.
//!
//! fwe starts it (its kernel's `addon` module, which hands it the lock it
//! holds for its life) and gives guests its socket at PulseAudio's places
//! (`/run/pulse/native`, `/run/user/UID/pulse/native`); the server is
//! [`server`], the sink's clock and the devices [`engine`] and
//! [`device`], the wire format [`frame`] and [`tagstruct`].
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this crate's documentation are to be interpreted as
//! described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they
//! appear in all capitals, as shown here.

pub mod device;
pub mod engine;
pub mod frame;
pub mod proto;
pub mod queue;
pub mod resample;
pub mod ring;
pub mod sample;
pub mod server;
pub mod tagstruct;
