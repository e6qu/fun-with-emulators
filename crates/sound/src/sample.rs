//! Samples: PulseAudio's formats to and from the server's own (32-bit
//! float, -1 to 1), channel maps and the matrix that remixes one into
//! another, and volumes.

use crate::tagstruct::{ChannelMap, FormatInfo, Proplist, SampleSpec};

/// The sample formats (`pa_sample_format_t`).
pub mod format {
    pub const U8: u8 = 0;
    pub const ALAW: u8 = 1;
    pub const ULAW: u8 = 2;
    pub const S16LE: u8 = 3;
    pub const S16BE: u8 = 4;
    pub const FLOAT32LE: u8 = 5;
    pub const FLOAT32BE: u8 = 6;
    pub const S32LE: u8 = 7;
    pub const S32BE: u8 = 8;
    pub const S24LE: u8 = 9;
    pub const S24BE: u8 = 10;
    pub const S24_32LE: u8 = 11;
    pub const S24_32BE: u8 = 12;
}

/// Each format's name, as PulseAudio's `pa_sample_format_to_string`
/// gives it.
const NAMES: [&str; 13] = [
    "u8",
    "aLaw",
    "uLaw",
    "s16le",
    "s16be",
    "float32le",
    "float32be",
    "s32le",
    "s32be",
    "s24le",
    "s24be",
    "s24-32le",
    "s24-32be",
];

/// The bytes of a sample of format `f`, if it is one.
pub fn sample_size(f: u8) -> Option<usize> {
    use format::*;
    Some(match f {
        U8 | ALAW | ULAW => 1,
        S16LE | S16BE => 2,
        S24LE | S24BE => 3,
        FLOAT32LE | FLOAT32BE | S32LE | S32BE | S24_32LE | S24_32BE => 4,
        _ => return None,
    })
}

/// Format `f`'s name.
pub fn format_name(f: u8) -> &'static str {
    NAMES.get(usize::from(f)).copied().unwrap_or("invalid")
}

/// The format named `name` (as PulseAudio's `pa_parse_sample_format`
/// takes its names, and the native-endian ones as little-endian).
pub fn parse_format(name: &str) -> Option<u8> {
    let n = name.to_ascii_lowercase();
    let n = n.strip_suffix("ne").map(|s| format!("{s}le")).unwrap_or(n);
    if let Some(i) = NAMES.iter().position(|x| x.eq_ignore_ascii_case(&n)) {
        return Some(i as u8);
    }
    Some(match n.as_str() {
        "s16" | "16" => format::S16LE,
        "float32" | "float" => format::FLOAT32LE,
        "s32" => format::S32LE,
        "s24" => format::S24LE,
        "s24-32" => format::S24_32LE,
        "alaw" | "a-law" => format::ALAW,
        "ulaw" | "mulaw" | "u-law" => format::ULAW,
        _ => return None,
    })
}

/// Whether `ss` is a sample spec PulseAudio takes.
pub fn spec_valid(ss: &SampleSpec) -> bool {
    sample_size(ss.format).is_some()
        && (1..=crate::proto::CHANNELS_MAX).contains(&ss.channels)
        && (1..=crate::proto::RATE_MAX).contains(&ss.rate)
}

/// The bytes of one frame (a sample per channel) of `ss`.
pub fn frame_size(ss: &SampleSpec) -> usize {
    sample_size(ss.format).unwrap_or(1) * usize::from(ss.channels)
}

/// Microseconds of `bytes` of `ss`.
pub fn bytes_to_usec(bytes: u64, ss: &SampleSpec) -> u64 {
    let frames = bytes / frame_size(ss) as u64;
    frames * 1_000_000 / u64::from(ss.rate.max(1))
}

/// Bytes of `usec` microseconds of `ss`, whole frames, rounded down.
pub fn usec_to_bytes(usec: u64, ss: &SampleSpec) -> u64 {
    usec * u64::from(ss.rate) / 1_000_000 * frame_size(ss) as u64
}

/// [`usec_to_bytes`], rounded up.
pub fn usec_to_bytes_round_up(usec: u64, ss: &SampleSpec) -> u64 {
    (usec * u64::from(ss.rate)).div_ceil(1_000_000) * frame_size(ss) as u64
}

/// Samples of format `f` in `bytes` (whole samples), as floats appended to
/// `out`.
pub fn decode(f: u8, bytes: &[u8], out: &mut Vec<f32>) {
    use format::*;
    let size = sample_size(f).unwrap_or(1);
    out.reserve(bytes.len() / size);
    for s in bytes.chunks_exact(size) {
        let v = match f {
            U8 => (f32::from(s[0]) - 128.0) / 128.0,
            ALAW => f32::from(alaw_to_s16(s[0])) / 32768.0,
            ULAW => f32::from(ulaw_to_s16(s[0])) / 32768.0,
            S16LE => f32::from(i16::from_le_bytes([s[0], s[1]])) / 32768.0,
            S16BE => f32::from(i16::from_be_bytes([s[0], s[1]])) / 32768.0,
            FLOAT32LE => f32::from_le_bytes([s[0], s[1], s[2], s[3]]),
            FLOAT32BE => f32::from_be_bytes([s[0], s[1], s[2], s[3]]),
            S32LE => i32::from_le_bytes([s[0], s[1], s[2], s[3]]) as f32 / 2_147_483_648.0,
            S32BE => i32::from_be_bytes([s[0], s[1], s[2], s[3]]) as f32 / 2_147_483_648.0,
            S24LE => (i32::from_le_bytes([0, s[0], s[1], s[2]]) >> 8) as f32 / 8_388_608.0,
            S24BE => (i32::from_be_bytes([s[0], s[1], s[2], 0]) >> 8) as f32 / 8_388_608.0,
            S24_32LE => {
                (i32::from_le_bytes([s[0], s[1], s[2], s[3]]) << 8 >> 8) as f32 / 8_388_608.0
            }
            S24_32BE => {
                (i32::from_be_bytes([s[0], s[1], s[2], s[3]]) << 8 >> 8) as f32 / 8_388_608.0
            }
            _ => 0.0,
        };
        // A float stream's NaN or infinity plays as silence, not as noise
        // in every stream mixed with it.
        out.push(if v.is_finite() { v } else { 0.0 });
    }
}

/// `v` scaled to a signed integer of `bits` bits, clipped and rounded.
fn scaled(v: f32, bits: u32) -> i32 {
    let max = (1i64 << (bits - 1)) as f64;
    let x = (f64::from(v) * max).round();
    x.clamp(-max, max - 1.0) as i32
}

/// Floats `samples` as samples of format `f`, appended to `out`.
pub fn encode(f: u8, samples: &[f32], out: &mut Vec<u8>) {
    use format::*;
    out.reserve(samples.len() * sample_size(f).unwrap_or(1));
    for &v in samples {
        match f {
            U8 => out.push((scaled(v, 8) + 128) as u8),
            ALAW => out.push(s16_to_alaw(scaled(v, 16) as i16)),
            ULAW => out.push(s16_to_ulaw(scaled(v, 16) as i16)),
            S16LE => out.extend((scaled(v, 16) as i16).to_le_bytes()),
            S16BE => out.extend((scaled(v, 16) as i16).to_be_bytes()),
            FLOAT32LE => out.extend(v.to_le_bytes()),
            FLOAT32BE => out.extend(v.to_be_bytes()),
            S32LE => out.extend(scaled(v, 32).to_le_bytes()),
            S32BE => out.extend(scaled(v, 32).to_be_bytes()),
            S24LE => out.extend(&scaled(v, 24).to_le_bytes()[..3]),
            S24BE => out.extend(&scaled(v, 24).to_be_bytes()[1..]),
            S24_32LE => out.extend(scaled(v, 24).to_le_bytes()),
            S24_32BE => out.extend(scaled(v, 24).to_be_bytes()),
            _ => {}
        }
    }
}

/// A G.711 µ-law code as a 16-bit sample.
fn ulaw_to_s16(u: u8) -> i16 {
    let u = !u;
    let exponent = (u >> 4) & 7;
    let mantissa = i32::from(u & 0x0f);
    let magnitude = (((mantissa << 3) + 0x84) << exponent) - 0x84;
    (if u & 0x80 != 0 { -magnitude } else { magnitude }) as i16
}

/// A 16-bit sample as a G.711 µ-law code.
fn s16_to_ulaw(s: i16) -> u8 {
    let mut v = i32::from(s);
    let sign = if v < 0 {
        v = -v;
        0x80
    } else {
        0
    };
    let v = v.min(32_635) + 0x84;
    let mut exponent = 7;
    while exponent > 0 && v & (0x80 << exponent) == 0 {
        exponent -= 1;
    }
    let mantissa = (v >> (exponent + 3)) & 0x0f;
    !(sign | (exponent << 4) | mantissa) as u8
}

/// A G.711 A-law code as a 16-bit sample.
fn alaw_to_s16(a: u8) -> i16 {
    let a = a ^ 0x55;
    let segment = (a >> 4) & 7;
    let mut magnitude = i32::from(a & 0x0f) << 4;
    magnitude += if segment == 0 { 8 } else { 0x108 };
    if segment > 1 {
        magnitude <<= segment - 1;
    }
    (if a & 0x80 != 0 { magnitude } else { -magnitude }) as i16
}

/// A 16-bit sample as a G.711 A-law code.
fn s16_to_alaw(s: i16) -> u8 {
    const SEGMENT_ENDS: [i32; 8] = [0x1f, 0x3f, 0x7f, 0xff, 0x1ff, 0x3ff, 0x7ff, 0xfff];
    let mut v = i32::from(s) >> 3;
    let mask = if v >= 0 {
        0xd5
    } else {
        v = -v - 1;
        0x55
    };
    let Some(segment) = SEGMENT_ENDS.iter().position(|&end| v <= end) else {
        return 0x7f ^ mask;
    };
    let quantized = if segment < 2 { (v >> 1) & 0x0f } else { (v >> segment) & 0x0f };
    ((segment as i32) << 4 | quantized) as u8 ^ mask
}

/// The channel positions (`pa_channel_position_t`).
pub mod pos {
    pub const MONO: u8 = 0;
    pub const FRONT_LEFT: u8 = 1;
    pub const FRONT_RIGHT: u8 = 2;
    pub const FRONT_CENTER: u8 = 3;
    pub const REAR_CENTER: u8 = 4;
    pub const REAR_LEFT: u8 = 5;
    pub const REAR_RIGHT: u8 = 6;
    pub const LFE: u8 = 7;
    pub const FRONT_LEFT_OF_CENTER: u8 = 8;
    pub const FRONT_RIGHT_OF_CENTER: u8 = 9;
    pub const SIDE_LEFT: u8 = 10;
    pub const SIDE_RIGHT: u8 = 11;
    /// `AUX0` to `AUX31` are 12 to 43.
    pub const AUX0: u8 = 12;
    pub const TOP_CENTER: u8 = 44;
    pub const TOP_FRONT_LEFT: u8 = 45;
    pub const TOP_FRONT_RIGHT: u8 = 46;
    pub const TOP_FRONT_CENTER: u8 = 47;
    pub const TOP_REAR_LEFT: u8 = 48;
    pub const TOP_REAR_RIGHT: u8 = 49;
    pub const TOP_REAR_CENTER: u8 = 50;
    /// One past the last.
    pub const MAX: u8 = 51;
}

/// A position's name, as PulseAudio's `pa_channel_position_to_string`
/// gives it.
pub fn position_name(p: u8) -> String {
    use pos::*;
    let name = match p {
        MONO => "mono",
        FRONT_LEFT => "front-left",
        FRONT_RIGHT => "front-right",
        FRONT_CENTER => "front-center",
        REAR_CENTER => "rear-center",
        REAR_LEFT => "rear-left",
        REAR_RIGHT => "rear-right",
        LFE => "lfe",
        FRONT_LEFT_OF_CENTER => "front-left-of-center",
        FRONT_RIGHT_OF_CENTER => "front-right-of-center",
        SIDE_LEFT => "side-left",
        SIDE_RIGHT => "side-right",
        TOP_CENTER => "top-center",
        TOP_FRONT_LEFT => "top-front-left",
        TOP_FRONT_RIGHT => "top-front-right",
        TOP_FRONT_CENTER => "top-front-center",
        TOP_REAR_LEFT => "top-rear-left",
        TOP_REAR_RIGHT => "top-rear-right",
        TOP_REAR_CENTER => "top-rear-center",
        p if (AUX0..TOP_CENTER).contains(&p) => return format!("aux{}", p - AUX0),
        _ => "invalid",
    };
    name.to_string()
}

/// The position named `name`, by PulseAudio's names and its aliases
/// (`left`, `right`, `center`, `subwoofer`).
pub fn parse_position(name: &str) -> Option<u8> {
    match name {
        "left" => return Some(pos::FRONT_LEFT),
        "right" => return Some(pos::FRONT_RIGHT),
        "center" => return Some(pos::FRONT_CENTER),
        "subwoofer" => return Some(pos::LFE),
        _ => {}
    }
    (0..pos::MAX).find(|&p| position_name(p) == name)
}

/// Whether `map` is a channel map PulseAudio takes: 1 to 32 known
/// positions.
pub fn map_valid(map: &ChannelMap) -> bool {
    (1..=usize::from(crate::proto::CHANNELS_MAX)).contains(&map.0.len())
        && map.0.iter().all(|&p| p < pos::MAX)
}

/// The default map for `channels` channels (ALSA's order, as PulseAudio's
/// `PA_CHANNEL_MAP_DEFAULT`), auxiliary positions past eight.
pub fn default_map(channels: u8) -> ChannelMap {
    use pos::*;
    let known: &[u8] = match channels {
        1 => &[MONO],
        2 => &[FRONT_LEFT, FRONT_RIGHT],
        3 => &[FRONT_LEFT, FRONT_RIGHT, FRONT_CENTER],
        4 => &[FRONT_LEFT, FRONT_RIGHT, REAR_LEFT, REAR_RIGHT],
        5 => &[FRONT_LEFT, FRONT_RIGHT, REAR_LEFT, REAR_RIGHT, FRONT_CENTER],
        6 => &[FRONT_LEFT, FRONT_RIGHT, REAR_LEFT, REAR_RIGHT, FRONT_CENTER, LFE],
        7 => &[FRONT_LEFT, FRONT_RIGHT, REAR_LEFT, REAR_RIGHT, FRONT_CENTER, LFE, REAR_CENTER],
        _ => &[
            FRONT_LEFT,
            FRONT_RIGHT,
            REAR_LEFT,
            REAR_RIGHT,
            FRONT_CENTER,
            LFE,
            SIDE_LEFT,
            SIDE_RIGHT,
        ],
    };
    let n = usize::from(channels);
    let mut map: Vec<u8> = known.iter().copied().take(n).collect();
    map.extend((0..n.saturating_sub(map.len())).map(|i| AUX0 + i as u8));
    ChannelMap(map)
}

/// The side a position is heard from, for remixing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Left,
    Right,
    Center,
    Lfe,
}

fn side(p: u8) -> Side {
    use pos::*;
    match p {
        FRONT_LEFT | REAR_LEFT | FRONT_LEFT_OF_CENTER | SIDE_LEFT | TOP_FRONT_LEFT
        | TOP_REAR_LEFT => Side::Left,
        FRONT_RIGHT
        | REAR_RIGHT
        | FRONT_RIGHT_OF_CENTER
        | SIDE_RIGHT
        | TOP_FRONT_RIGHT
        | TOP_REAR_RIGHT => Side::Right,
        LFE => Side::Lfe,
        _ => Side::Center,
    }
}

/// The matrix that remixes frames of map `from` into frames of map `to`:
/// `m[d][s]`, the weight of source channel `s` in channel `d`.
///
/// A source channel whose position the destination has goes there alone.
/// Each other goes to the destination's channels of its side (left, right,
/// or, for a centre or mono one, every channel but the LFE), or, where
/// the destination has none of its side, to its centre channels, or else
/// to all of them; a centre channel goes at -3 dB, and an LFE channel only
/// to an LFE channel. Each destination channel's weights are then scaled
/// to sum to one, so a remix cannot clip.
pub fn remix_matrix(from: &ChannelMap, to: &ChannelMap) -> Vec<Vec<f32>> {
    let (from, to) = (&from.0, &to.0);
    let mut m = vec![vec![0.0f32; from.len()]; to.len()];
    if from == to {
        for (d, row) in m.iter_mut().enumerate() {
            row[d] = 1.0;
        }
        return m;
    }
    for (s, &p) in from.iter().enumerate() {
        if let Some(d) = to.iter().position(|&q| q == p) {
            m[d][s] = 1.0;
            continue;
        }
        let ps = side(p);
        let all = || (0..to.len()).collect::<Vec<usize>>();
        let of =
            |want: Side| -> Vec<usize> { (0..to.len()).filter(|&d| side(to[d]) == want).collect() };
        let (targets, weight) = match ps {
            Side::Lfe => (of(Side::Lfe), 1.0),
            Side::Center => {
                let ds: Vec<usize> = (0..to.len()).filter(|&d| side(to[d]) != Side::Lfe).collect();
                (if ds.is_empty() { all() } else { ds }, std::f32::consts::FRAC_1_SQRT_2)
            }
            side_of_p => {
                let mut ds = of(side_of_p);
                if ds.is_empty() {
                    ds = of(Side::Center);
                }
                if ds.is_empty() {
                    ds = all();
                }
                (ds, 1.0)
            }
        };
        for d in targets {
            m[d][s] += weight;
        }
    }
    for row in &mut m {
        let sum: f32 = row.iter().sum();
        if sum > 0.0 {
            for w in row.iter_mut() {
                *w /= sum;
            }
        }
    }
    m
}

/// A volume as a linear factor: PulseAudio's volumes are cubic
/// (`pa_sw_volume_to_linear`).
pub fn volume_linear(v: u32) -> f32 {
    let f = f64::from(v) / f64::from(crate::proto::VOLUME_NORM);
    (f * f * f) as f32
}

/// The format of sample spec `ss` with map `map`, as
/// `pa_format_info_from_sample_spec` makes it.
pub fn format_of(ss: &SampleSpec, map: &ChannelMap) -> FormatInfo {
    let mut props = Proplist::default();
    props.set("format.sample_format", &format!("\"{}\"", format_name(ss.format)));
    props.set("format.rate", &ss.rate.to_string());
    props.set("format.channels", &ss.channels.to_string());
    let names: Vec<String> = map.0.iter().map(|&p| position_name(p)).collect();
    props.set("format.channel_map", &format!("\"{}\"", names.join(",")));
    FormatInfo { encoding: crate::proto::ENCODING_PCM, props }
}

/// The first value of a format property (a JSON value as PulseAudio
/// writes it: a number, a string, or an array of either), unquoted.
fn first_value(json: &str) -> Option<String> {
    let v = json.trim();
    let v = match v.strip_prefix('[') {
        Some(list) => list.split(',').next()?.trim().trim_end_matches(']').trim(),
        None => v,
    };
    let v = v.strip_prefix('"').map_or(v, |s| s.strip_suffix('"').unwrap_or(s));
    (!v.is_empty()).then(|| v.to_string())
}

/// The sample spec and map a PCM format gives, each property it leaves out
/// (or gives as a range) taken from `fallback`'s.
pub fn spec_of_format(
    f: &FormatInfo,
    fallback: (&SampleSpec, &ChannelMap),
) -> Option<(SampleSpec, ChannelMap)> {
    if f.encoding != crate::proto::ENCODING_PCM {
        return None;
    }
    let prop = |k: &str| f.props.get(k).and_then(first_value);
    let format = match prop("format.sample_format") {
        Some(name) => parse_format(&name)?,
        None => fallback.0.format,
    };
    let rate = prop("format.rate").and_then(|r| r.parse().ok()).unwrap_or(fallback.0.rate);
    let channels =
        prop("format.channels").and_then(|c| c.parse().ok()).unwrap_or(fallback.0.channels);
    let map = match prop("format.channel_map") {
        Some(names) => ChannelMap(names.split(',').map(parse_position).collect::<Option<_>>()?),
        None if channels == fallback.0.channels => fallback.1.clone(),
        None => default_map(channels),
    };
    let ss = SampleSpec { format, channels, rate };
    (spec_valid(&ss) && map.0.len() == usize::from(channels)).then_some((ss, map))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every format reads back what it wrote, within its precision.
    #[test]
    fn formats_round_trip() {
        let samples = [0.0f32, 0.5, -0.5, 0.25, -1.0, 0.999];
        for f in 0..13u8 {
            let mut bytes = Vec::new();
            encode(f, &samples, &mut bytes);
            assert_eq!(bytes.len(), samples.len() * sample_size(f).unwrap(), "{}", format_name(f));
            let mut back = Vec::new();
            decode(f, &bytes, &mut back);
            let tolerance = match f {
                format::U8 => 1.0 / 64.0,
                format::ALAW | format::ULAW => 1.0 / 32.0,
                _ => 1.0 / 16_384.0,
            };
            for (a, b) in samples.iter().zip(&back) {
                assert!((a - b).abs() <= tolerance, "{}: {a} came back {b}", format_name(f));
            }
        }
        // A clipped sample stays at its format's end.
        let mut bytes = Vec::new();
        encode(format::S16LE, &[2.0, -2.0], &mut bytes);
        assert_eq!(bytes, [0xff, 0x7f, 0x00, 0x80]);
    }

    /// Each G.711 code decodes to a sample that encodes to it again (µ-law's
    /// negative zero to its positive one).
    #[test]
    fn g711_codes_round_trip() {
        for c in 0..=255u8 {
            assert_eq!(s16_to_alaw(alaw_to_s16(c)), c, "A-law {c:#x}");
            let want = if c == 0x7f { 0xff } else { c };
            assert_eq!(s16_to_ulaw(ulaw_to_s16(c)), want, "µ-law {c:#x}");
        }
        assert_eq!(ulaw_to_s16(0x80), 32_124);
        assert_eq!(alaw_to_s16(0xaa), 32_256);
    }

    #[test]
    fn format_names() {
        assert_eq!(parse_format("s16le"), Some(format::S16LE));
        assert_eq!(parse_format("S16NE"), Some(format::S16LE));
        assert_eq!(parse_format("float32ne"), Some(format::FLOAT32LE));
        assert_eq!(parse_format("s24-32le"), Some(format::S24_32LE));
        assert_eq!(parse_format("ulaw"), Some(format::ULAW));
        assert_eq!(parse_format("mp3"), None);
        assert_eq!(parse_position("front-left"), Some(pos::FRONT_LEFT));
        assert_eq!(parse_position("aux3"), Some(pos::AUX0 + 3));
        assert_eq!(position_name(pos::TOP_REAR_CENTER), "top-rear-center");
    }

    /// Mono plays on both sides; stereo becomes mono at half each; 5.1's
    /// centre and rears join the fronts and its LFE goes; the same map is
    /// left as it is.
    #[test]
    fn remixing() {
        let stereo = default_map(2);
        assert_eq!(remix_matrix(&default_map(1), &stereo), vec![vec![1.0], vec![1.0]]);
        assert_eq!(remix_matrix(&stereo, &default_map(1)), vec![vec![0.5, 0.5]]);
        assert_eq!(remix_matrix(&stereo, &stereo), vec![vec![1.0, 0.0], vec![0.0, 1.0]]);
        let m = remix_matrix(&default_map(6), &stereo);
        // FL FR RL RR FC LFE
        let c = std::f32::consts::FRAC_1_SQRT_2;
        let sum = 2.0 + c;
        let want_left = [1.0 / sum, 0.0, 1.0 / sum, 0.0, c / sum, 0.0];
        for (got, want) in m[0].iter().zip(want_left) {
            assert!((got - want).abs() < 1e-6, "{:?}", m[0]);
        }
        assert_eq!(m[1][5], 0.0);
        // Stereo onto 5.1: the fronts only.
        let up = remix_matrix(&stereo, &default_map(6));
        assert_eq!(up[0], [1.0, 0.0]);
        assert_eq!(up[4], [0.0, 0.0]);
    }

    #[test]
    fn volumes_are_cubic() {
        assert_eq!(volume_linear(crate::proto::VOLUME_NORM), 1.0);
        assert_eq!(volume_linear(0), 0.0);
        assert!((volume_linear(crate::proto::VOLUME_NORM / 2) - 0.125).abs() < 1e-6);
    }

    /// A PCM format's properties give its spec; those it leaves out are the
    /// fallback's.
    #[test]
    fn formats_as_specs() {
        let ss = SampleSpec { format: format::S16LE, channels: 2, rate: 44_100 };
        let map = default_map(2);
        let f = format_of(&ss, &map);
        assert_eq!(f.props.get("format.sample_format"), Some("\"s16le\""));
        assert_eq!(f.props.get("format.channel_map"), Some("\"front-left,front-right\""));
        let fallback = SampleSpec { format: format::FLOAT32LE, channels: 1, rate: 48_000 };
        let mono = default_map(1);
        assert_eq!(spec_of_format(&f, (&fallback, &mono)), Some((ss, map)));
        let mut bare = FormatInfo { encoding: crate::proto::ENCODING_PCM, ..Default::default() };
        assert_eq!(spec_of_format(&bare, (&fallback, &mono)), Some((fallback, mono.clone())));
        bare.props.set("format.rate", "[ 22050, 44100 ]");
        assert_eq!(spec_of_format(&bare, (&fallback, &mono)).map(|s| s.0.rate), Some(22_050));
        bare.encoding = 2;
        assert_eq!(spec_of_format(&bare, (&fallback, &mono)), None);
    }
}
