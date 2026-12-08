//! The sink's clock and the Mac's devices.
//!
//! The sink mixes every [`TICK`] while anything plays or records: as many
//! frames as its clock has made due ([`Engine::due`]).
//!
//! - **With the Mac's output open,** the device is the clock: the sink
//!   keeps the device's ring [`TARGET_MS`] full (or two of the device's
//!   largest requests and a tick, if more), so it makes what the device
//!   took. Its latency is what the ring holds and a request's worth.
//! - **Without one** (no output device, as on a runner, or the server run
//!   with none), and while the device is opening or after it stopped
//!   taking frames for [`STALLED`], the host's monotonic clock is: the
//!   sink makes its rate's frames for the time gone by, so its clients and
//!   its monitor keep time all the same.
//!
//! The output opens as something starts playing and closes once nothing
//! has played for [`IDLE`]; one that fails to open is tried again after
//! [`RETRY`], and one that stopped taking frames only once the Mac's
//! default output device is another. The input opens on the Mac's default input device while a
//! stream records from it, opening again on the new default as it
//! changes; its frames are the input source's, at the device's own pace,
//! converted to the source's rate ([`crate::resample`]). Without an input
//! device, the input source is silence at the sink's pace.

use crate::device::{Input, Output};
use crate::resample::Resampler;
use crate::sample;
use std::time::{Duration, Instant};

/// The sink's (and its sources') rate and channels: 32-bit float stereo at
/// 48 kHz, which the output unit converts to the device's format.
pub const RATE: u32 = 48_000;
pub const CHANNELS: usize = 2;

/// How often the sink mixes.
pub const TICK: Duration = Duration::from_millis(10);

/// How full the output's ring is kept, and the most a tick makes.
pub const TARGET_MS: usize = 50;
const MOST_MS: usize = 200;

/// How long an output that takes nothing is waited for, how long an output
/// stays open with nothing playing, and how soon a failed one is tried
/// again.
pub const STALLED: Duration = Duration::from_millis(500);
pub const IDLE: Duration = Duration::from_secs(5);
pub const RETRY: Duration = Duration::from_secs(5);

/// How often an open input checks the Mac's default input.
const INPUT_CHECK: Duration = Duration::from_secs(1);

fn frames_ms(ms: usize) -> usize {
    RATE as usize * ms / 1000
}

/// The host clock's count of frames due.
struct Clock {
    start: Instant,
    made: u64,
}

struct Out {
    out: Output,
    calls: u64,
    progress: Instant,
}

struct In {
    input: Input,
    matrix: Vec<Vec<f32>>,
    resampler: Resampler,
}

/// The sink's clock and the devices.
pub struct Engine {
    devices: bool,
    clock: Option<Clock>,
    output: Option<Out>,
    output_try: Option<Instant>,
    /// The default output device an output stopped taking frames on.
    stalled_on: Option<Option<u32>>,
    idle_since: Option<Instant>,
    input: Option<In>,
    input_check: Option<Instant>,
    input_try: Option<Instant>,
}

impl Engine {
    /// An engine that opens the Mac's devices if `devices`.
    pub fn new(devices: bool) -> Engine {
        Engine {
            devices,
            clock: None,
            output: None,
            output_try: None,
            stalled_on: None,
            idle_since: None,
            input: None,
            input_check: None,
            input_try: None,
        }
    }

    /// Frames the sink is to make now, `playing` saying whether any stream
    /// plays (which opens the output).
    pub fn due(&mut self, now: Instant, playing: bool) -> usize {
        self.manage_output(now, playing);
        if let Some(o) = &mut self.output {
            let shared = o.out.shared();
            let calls = shared.calls();
            if calls != o.calls {
                o.calls = calls;
                o.progress = now;
            }
            if now.duration_since(o.progress) < STALLED {
                let target = frames_ms(TARGET_MS).max(2 * shared.burst() + frames_ms(10));
                // The host clock takes over from here if the device stops.
                self.clock = Some(Clock { start: now, made: 0 });
                return target.saturating_sub(shared.queued()).min(frames_ms(MOST_MS));
            }
            eprintln!("fwe-sound: the output took nothing for {STALLED:?}: playing on the clock");
            self.output = None;
            self.output_try = Some(now + RETRY);
            self.stalled_on = Some(crate::device::default_output());
        }
        let c = self.clock.get_or_insert(Clock { start: now, made: 0 });
        let total =
            (now.duration_since(c.start).as_nanos() * u128::from(RATE) / 1_000_000_000) as u64;
        let mut n = total.saturating_sub(c.made);
        let most = frames_ms(MOST_MS) as u64;
        if n > most {
            // The process stood still: time it missed is not made up.
            c.made = total - most;
            n = most;
        }
        c.made += n;
        n as usize
    }

    fn manage_output(&mut self, now: Instant, playing: bool) {
        if !playing {
            let since = *self.idle_since.get_or_insert(now);
            if self.output.is_some() && now.duration_since(since) >= IDLE {
                self.output = None;
            }
            return;
        }
        self.idle_since = None;
        if !self.devices || self.output.is_some() || self.output_try.is_some_and(|t| now < t) {
            return;
        }
        if let Some(device) = self.stalled_on {
            if device == crate::device::default_output() {
                self.output_try = Some(now + RETRY);
                return;
            }
            self.stalled_on = None;
        }
        match Output::open(RATE, CHANNELS) {
            Ok(out) => {
                eprintln!("fwe-sound: playing on the Mac's default output");
                self.output = Some(Out { out, calls: 0, progress: now });
                self.output_try = None;
            }
            Err(e) => {
                if self.output_try.is_none() {
                    eprintln!("fwe-sound: no output ({e}): playing on the clock");
                }
                self.output_try = Some(now + RETRY);
            }
        }
    }

    /// The sink's frames `frames`, mixed, to the output if it is open.
    pub fn play(&mut self, frames: &[f32]) {
        if let Some(o) = &self.output {
            o.out.shared().ring.push_frames(frames, CHANNELS);
        }
    }

    /// Nothing plays or records: the clock stops, until something does.
    pub fn stop(&mut self, now: Instant) {
        self.clock = None;
        self.manage_output(now, false);
        self.input = None;
    }

    /// Whether the Mac's output is open.
    pub fn output_open(&self) -> bool {
        self.output.is_some()
    }

    /// Whether the Mac's input is open.
    pub fn input_open(&self) -> bool {
        self.input.is_some()
    }

    /// The sink's latency: what it has made that the device has not yet
    /// played.
    pub fn latency_usec(&self) -> u64 {
        let frames = self.output.as_ref().map_or(0, |o| {
            let s = o.out.shared();
            s.queued() + s.burst()
        });
        frames as u64 * 1_000_000 / u64::from(RATE)
    }

    /// The input source's frames now (interleaved, the sink's rate and
    /// channels), appended to `out`: the Mac's input's, while `recording`
    /// and it has one, else `due` frames of silence.
    pub fn input(&mut self, now: Instant, recording: bool, due: usize, out: &mut Vec<f32>) {
        if !recording {
            self.input = None;
            return;
        }
        if self.devices && self.input_check.is_none_or(|t| now >= t) {
            self.input_check = Some(now + INPUT_CHECK);
            let default = crate::device::default_input();
            if self.input.as_ref().map(|i| i.input.device()) != default {
                self.input = None;
            }
            if let Some(device) = default
                && self.input.is_none()
                && self.input_try.is_none_or(|t| now >= t)
            {
                match Input::open(device) {
                    Ok(input) => {
                        eprintln!(
                            "fwe-sound: recording from the Mac's default input ({} Hz, {} channels)",
                            input.rate(),
                            input.channels()
                        );
                        let from = sample::default_map(input.channels() as u8);
                        let matrix = sample::remix_matrix(&from, &sample::default_map(2));
                        let resampler = Resampler::new(CHANNELS, input.rate(), RATE);
                        self.input = Some(In { input, matrix, resampler });
                        self.input_try = None;
                    }
                    Err(e) => {
                        eprintln!("fwe-sound: no input ({e}): recording silence");
                        self.input_try = Some(now + RETRY);
                    }
                }
            }
        }
        match &mut self.input {
            Some(i) => {
                let mut raw = Vec::new();
                i.input.read(&mut raw);
                let stereo = remix(&raw, &i.matrix);
                i.resampler.process(&stereo, out);
            }
            None => out.resize(out.len() + due * CHANNELS, 0.0),
        }
    }

    /// A line on what plays and records, for the test interface.
    pub fn status(&self) -> String {
        format!(
            "output {} input {} latency {} us",
            if self.output.is_some() { "device" } else { "clock" },
            if self.input.is_some() { "device" } else { "none" },
            self.latency_usec()
        )
    }
}

/// Frames `frames` (as many channels as `matrix` has columns) remixed by
/// `matrix` ([`sample::remix_matrix`]).
pub fn remix(frames: &[f32], matrix: &[Vec<f32>]) -> Vec<f32> {
    let from = matrix.first().map_or(1, Vec::len).max(1);
    let mut out = Vec::with_capacity(frames.len() / from * matrix.len());
    for frame in frames.chunks_exact(from) {
        for row in matrix {
            out.push(row.iter().zip(frame).map(|(w, x)| w * x).sum());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With no device, the clock makes the frames of the time gone by,
    /// and no more than [`MOST_MS`] after the process stood still.
    #[test]
    fn the_clock_keeps_time() {
        let mut e = Engine::new(false);
        let t0 = Instant::now();
        assert_eq!(e.due(t0, true), 0);
        assert_eq!(e.due(t0 + Duration::from_millis(10), true), 480);
        assert_eq!(e.due(t0 + Duration::from_millis(25), true), 720);
        assert_eq!(e.due(t0 + Duration::from_secs(5), true), frames_ms(MOST_MS));
        assert_eq!(e.due(t0 + Duration::from_millis(5010), true), 480);
        assert!(!e.output_open());
        assert_eq!(e.latency_usec(), 0);
    }

    /// Without an input device, the input source is silence at the sink's
    /// pace.
    #[test]
    fn no_input_is_silence() {
        let mut e = Engine::new(false);
        let mut out = Vec::new();
        e.input(Instant::now(), true, 480, &mut out);
        assert_eq!(out, vec![0.0; 960]);
        assert!(!e.input_open());
    }

    #[test]
    fn remixing_frames() {
        let m = sample::remix_matrix(&sample::default_map(1), &sample::default_map(2));
        assert_eq!(remix(&[0.5, -0.25], &m), [0.5, 0.5, -0.25, -0.25]);
    }
}
