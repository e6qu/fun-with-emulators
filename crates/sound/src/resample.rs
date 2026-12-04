//! Sample rate conversion, of interleaved float frames.
//!
//! **Band-limited interpolation** ([`Resampler`]): each output sample is
//! the input convolved with a windowed sinc low-pass filter centred on
//! the output sample's time, as Smith's resampler (and PulseAudio's
//! `src-sinc-*`, `speex-*`) computes it. The filter's cutoff is the lower
//! of the two Nyquist frequencies, less 3%, so a rate lowered keeps
//! nothing above its new Nyquist frequency (no aliasing) and a rate raised
//! adds no images; it reaches [`ZEROS`] zero crossings to each side,
//! weighted by a Blackman-Harris window (sidelobes at -92 dB). The kernel
//! is one table of [`STEPS`] values per zero crossing, read with linear
//! interpolation, shared by every stream; a lower cutoff widens it in
//! input samples. An output frame is ready once the input reaches
//! [`ZEROS`] crossings past it: the converter delays by that, under a
//! millisecond. Equal rates copy.
//!
//! **Peaks** ([`Resampler::peaks`]): each output sample is the greatest
//! magnitude of its span of input, for a recorder's level meter (a
//! stream's `PEAK_DETECT`).

use std::sync::OnceLock;

/// Zero crossings of the sinc to each side of its centre.
pub const ZEROS: usize = 16;

/// Kernel values per zero crossing.
pub const STEPS: usize = 512;

/// The windowed sinc, at `STEPS` points per zero crossing from 0 to
/// `ZEROS` (it is symmetric), with one more past the end for the
/// interpolation.
fn kernel() -> &'static [f32] {
    static TABLE: OnceLock<Vec<f32>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let n = ZEROS * STEPS;
        (0..=n + 1)
            .map(|i| {
                if i > n {
                    return 0.0;
                }
                let u = i as f64 / STEPS as f64;
                let sinc = if i == 0 {
                    1.0
                } else {
                    (std::f64::consts::PI * u).sin() / (std::f64::consts::PI * u)
                };
                // Blackman-Harris, centred: x from 0 (the middle) to 1
                // (the edge).
                let x = u / ZEROS as f64;
                let c = |k: f64| (k * std::f64::consts::PI * x).cos();
                let w = 0.35875 + 0.48829 * c(1.0) + 0.14128 * c(2.0) + 0.01168 * c(3.0);
                (sinc * w) as f32
            })
            .collect()
    })
}

/// The kernel at `u` zero crossings from its centre (`|u| <= ZEROS`).
fn kernel_at(table: &[f32], u: f64) -> f32 {
    let x = u.abs() * STEPS as f64;
    let i = x as usize;
    if i >= ZEROS * STEPS {
        return 0.0;
    }
    let frac = (x - i as f64) as f32;
    table[i] + (table[i + 1] - table[i]) * frac
}

/// A converter of one stream's frames from one rate to another.
pub struct Resampler {
    channels: usize,
    kind: Kind,
}

enum Kind {
    Copy,
    Sinc(Sinc),
    Peaks(Peaks),
}

struct Sinc {
    /// Input frames per output frame.
    step: f64,
    /// The cutoff, as a fraction of the input's Nyquist frequency.
    cutoff: f64,
    /// Input samples to each side of an output sample's time.
    half: usize,
    /// Input frames kept (interleaved), the first [`Sinc::half`] of them
    /// zeros at the start.
    hist: Vec<f32>,
    /// The next output frame's time, in input frames from `hist`'s first.
    pos: f64,
}

struct Peaks {
    step: f64,
    /// Input frames into the current output frame, and its peak so far.
    pos: f64,
    peak: f32,
}

impl Resampler {
    /// A converter of `channels` channels from `from` Hz to `to` Hz.
    pub fn new(channels: usize, from: u32, to: u32) -> Resampler {
        let kind = if from == to { Kind::Copy } else { Kind::Sinc(Sinc::new(channels, from, to)) };
        Resampler { channels, kind }
    }

    /// A level meter's converter: each output frame the peak of its input.
    pub fn peaks(channels: usize, from: u32, to: u32) -> Resampler {
        let step = f64::from(from) / f64::from(to.max(1));
        Resampler { channels, kind: Kind::Peaks(Peaks { step, pos: 0.0, peak: 0.0 }) }
    }

    /// Whether it only copies.
    pub fn copies(&self) -> bool {
        matches!(self.kind, Kind::Copy)
    }

    /// The method's name, as a stream's information shows it.
    pub fn method(&self) -> &'static str {
        match self.kind {
            Kind::Copy => "copy",
            Kind::Sinc(_) => "fwe-sinc",
            Kind::Peaks(_) => "peaks",
        }
    }

    /// Convert from `from` Hz to `to` Hz from here on, keeping what it
    /// holds.
    pub fn set_rates(&mut self, from: u32, to: u32) {
        match &mut self.kind {
            Kind::Peaks(p) => p.step = f64::from(from) / f64::from(to.max(1)),
            Kind::Sinc(s) if from != to => s.set_rates(from, to),
            _ if from == to => self.kind = Kind::Copy,
            _ => self.kind = Kind::Sinc(Sinc::new(self.channels, from, to)),
        }
    }

    /// Input frames to give it for `out` more output frames.
    pub fn needed(&self, out: usize) -> usize {
        match &self.kind {
            Kind::Copy => out,
            Kind::Sinc(s) => {
                let have = s.hist.len() / self.channels;
                let last = s.pos + (out.max(1) - 1) as f64 * s.step;
                (last.floor() as usize + s.half + 1).saturating_sub(have)
            }
            Kind::Peaks(p) => (out as f64 * p.step - p.pos).ceil().max(0.0) as usize,
        }
    }

    /// Convert input frames `input` (interleaved), appending every output
    /// frame now ready to `out`.
    pub fn process(&mut self, input: &[f32], out: &mut Vec<f32>) {
        let ch = self.channels;
        match &mut self.kind {
            Kind::Copy => out.extend_from_slice(input),
            Kind::Sinc(s) => s.process(ch, input, out),
            Kind::Peaks(p) => {
                for frame in input.chunks_exact(ch) {
                    for &x in frame {
                        p.peak = p.peak.max(x.abs());
                    }
                    p.pos += 1.0;
                    while p.pos >= p.step {
                        p.pos -= p.step;
                        out.extend(std::iter::repeat_n(p.peak, ch));
                        p.peak = 0.0;
                    }
                }
            }
        }
    }
}

impl Sinc {
    fn new(channels: usize, from: u32, to: u32) -> Sinc {
        let mut s = Sinc { step: 1.0, cutoff: 1.0, half: 0, hist: Vec::new(), pos: 0.0 };
        s.set_rates(from, to);
        s.hist = vec![0.0; s.half * channels];
        s.pos = s.half as f64;
        s
    }

    fn set_rates(&mut self, from: u32, to: u32) {
        self.step = f64::from(from) / f64::from(to.max(1));
        self.cutoff = (1.0f64).min(1.0 / self.step) * 0.97;
        self.half = (ZEROS as f64 / self.cutoff).ceil() as usize;
    }

    fn process(&mut self, ch: usize, input: &[f32], out: &mut Vec<f32>) {
        self.hist.extend_from_slice(input);
        let table = kernel();
        let frames = self.hist.len() / ch;
        let mut acc = vec![0f32; ch];
        while (self.pos.floor() as usize) + self.half < frames {
            let centre = self.pos.floor() as usize;
            let first = centre + 1 - self.half;
            acc.iter_mut().for_each(|a| *a = 0.0);
            for i in first..=centre + self.half {
                let u = (i as f64 - self.pos) * self.cutoff;
                let w = kernel_at(table, u);
                if w == 0.0 {
                    continue;
                }
                for (a, x) in acc.iter_mut().zip(&self.hist[i * ch..(i + 1) * ch]) {
                    *a += w * x;
                }
            }
            let gain = self.cutoff as f32;
            out.extend(acc.iter().map(|a| a * gain));
            self.pos += self.step;
        }
        // Keep only what later outputs reach.
        let keep_from = (self.pos.floor() as usize + 1).saturating_sub(self.half);
        if keep_from > 0 {
            self.hist.drain(..keep_from * ch);
            self.pos -= keep_from as f64;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tone's frames at `rate`.
    fn tone(freq: f64, rate: u32, frames: usize) -> Vec<f32> {
        (0..frames)
            .map(|i| (i as f64 / f64::from(rate) * freq * std::f64::consts::TAU).sin() as f32 * 0.5)
            .collect()
    }

    /// The tone `freq` most like `signal` at `rate`: its amplitude, and the
    /// greatest error past the converter's start.
    fn fit(signal: &[f32], freq: f64, rate: u32, skip: usize) -> (f64, f64) {
        let w = freq * std::f64::consts::TAU / f64::from(rate);
        let (mut s, mut c) = (0.0, 0.0);
        let part = &signal[skip..];
        for (i, &x) in part.iter().enumerate() {
            let t = (i + skip) as f64 * w;
            s += f64::from(x) * t.sin();
            c += f64::from(x) * t.cos();
        }
        let n = part.len() as f64;
        let (a, b) = (2.0 * s / n, 2.0 * c / n);
        let worst = part
            .iter()
            .enumerate()
            .map(|(i, &x)| {
                let t = (i + skip) as f64 * w;
                (f64::from(x) - a * t.sin() - b * t.cos()).abs()
            })
            .fold(0.0, f64::max);
        ((a * a + b * b).sqrt(), worst)
    }

    /// A 1 kHz tone converted from 44.1 to 48 kHz and from 48 to 44.1 kHz,
    /// in pieces of any size, is the same tone at the new rate: its
    /// amplitude kept, nothing else in it above -70 dB, as many frames as
    /// the rates make, after the converter's delay.
    #[test]
    fn a_tone_keeps_its_shape() {
        for (from, to) in [(44_100u32, 48_000u32), (48_000, 44_100), (8_000, 48_000)] {
            let input = tone(1000.0, from, from as usize);
            let mut r = Resampler::new(1, from, to);
            let mut out = Vec::new();
            for piece in input.chunks(373) {
                r.process(piece, &mut out);
            }
            let delay = (ZEROS as f64 / (1.0f64).min(f64::from(to) / f64::from(from)) / 0.97).ceil()
                as usize
                * to as usize
                / from as usize
                + 1;
            let want = to as usize - delay;
            assert!(out.len().abs_diff(want) <= 2, "{from}->{to}: {} frames", out.len());
            // Past the tone's sudden start, which rings for a kernel's
            // width.
            let (amp, worst) = fit(&out, 1000.0, to, 2 * delay);
            assert!((amp - 0.5).abs() < 0.005, "{from}->{to}: amplitude {amp}");
            assert!(worst < 0.5 * 10f64.powf(-70.0 / 20.0) * 4.0, "{from}->{to}: error {worst}");
        }
    }

    /// Lowering the rate leaves out what the new one cannot carry: a tone
    /// above its Nyquist frequency is gone.
    #[test]
    fn lowering_the_rate_does_not_alias() {
        let input = tone(20_000.0, 48_000, 48_000);
        let mut r = Resampler::new(1, 48_000, 16_000);
        let mut out = Vec::new();
        r.process(&input, &mut out);
        let loudest = out[200..].iter().fold(0f32, |m, x| m.max(x.abs()));
        assert!(loudest < 0.001, "{loudest}");
    }

    /// Each output frame needs no more input than it asks for, and gets
    /// that many frames out.
    #[test]
    fn needed_input_gives_the_output() {
        for (from, to) in [(44_100u32, 48_000u32), (48_000, 22_050), (48_000, 48_000)] {
            let mut r = Resampler::new(2, from, to);
            let mut out = Vec::new();
            for n in [1usize, 7, 480, 1000] {
                let before = out.len();
                let need = r.needed(n);
                r.process(&vec![0.25; need * 2], &mut out);
                assert!((out.len() - before) / 2 >= n, "{from}->{to}: {n}");
            }
        }
    }

    /// The peaks of a span are its loudest samples, at the meter's rate.
    #[test]
    fn peaks_of_spans() {
        let mut r = Resampler::peaks(1, 48_000, 25);
        let mut input = vec![0.1f32; 48_000];
        input[100] = -0.9;
        input[2000] = 0.3;
        let mut out = Vec::new();
        r.process(&input, &mut out);
        assert_eq!(out.len(), 25);
        assert_eq!(out[0], 0.9);
        assert_eq!(out[1], 0.3);
        assert_eq!(out[2], 0.1);
    }
}
