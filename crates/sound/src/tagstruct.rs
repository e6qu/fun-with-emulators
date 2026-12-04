//! A packet's payload: a *tag structure*, a sequence of values each led by
//! a byte naming its type, integers big-endian (`src/pulsecore/tagstruct.c`
//! of PulseAudio's sources is the reference).
//!
//! | tag | value |
//! |---|---|
//! | `t` | a string, NUL-terminated; `N` a null string |
//! | `L` | `u32` |
//! | `B` | `u8` |
//! | `R`, `r` | `u64`, `i64` |
//! | `a` | a sample spec: format `u8`, channels `u8`, rate `u32` |
//! | `x` | bytes: their length `u32`, then them |
//! | `1`, `0` | true, false |
//! | `T` | a time: seconds `u32`, microseconds `u32` |
//! | `U` | microseconds, `u64` |
//! | `m` | a channel map: its length `u8`, a position `u8` each |
//! | `v` | a volume per channel: its length `u8`, a `u32` each |
//! | `V` | a volume, `u32` |
//! | `P` | a property list: (`t` key, `L` length, `x` value) each, ended by `N` |
//! | `f` | a format: `B` encoding, `P` properties |

use std::collections::BTreeMap;

/// A sample spec (`pa_sample_spec`): a format (`crate::sample::Format`'s
/// number), channels and rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SampleSpec {
    pub format: u8,
    pub channels: u8,
    pub rate: u32,
}

/// A channel map: a position (`crate::sample::pos`) per channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelMap(pub Vec<u8>);

/// A volume per channel, [`crate::proto::VOLUME_NORM`] for 100%.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CVolume(pub Vec<u32>);

impl CVolume {
    /// 100% on `channels` channels.
    pub fn norm(channels: usize) -> CVolume {
        CVolume(vec![crate::proto::VOLUME_NORM; channels])
    }
}

/// A property list: values by key, a string's with its NUL.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proplist(pub BTreeMap<String, Vec<u8>>);

impl Proplist {
    /// The string value of `key`, if it has one.
    pub fn get(&self, key: &str) -> Option<&str> {
        let v = self.0.get(key)?;
        std::str::from_utf8(v.strip_suffix(&[0])?).ok()
    }

    /// Set `key` to the string `value`.
    pub fn set(&mut self, key: &str, value: &str) {
        let mut v = value.as_bytes().to_vec();
        v.push(0);
        self.0.insert(key.to_string(), v);
    }

    /// Apply `other` as update mode `mode` ([`crate::proto::UPDATE_SET`]:
    /// replace the whole list; `UPDATE_MERGE`: add keys not set;
    /// `UPDATE_REPLACE`: add and replace). Whether the mode is known.
    pub fn update(&mut self, mode: u32, other: Proplist) -> bool {
        match mode {
            crate::proto::UPDATE_SET => *self = other,
            crate::proto::UPDATE_MERGE => {
                for (k, v) in other.0 {
                    self.0.entry(k).or_insert(v);
                }
            }
            crate::proto::UPDATE_REPLACE => self.0.extend(other.0),
            _ => return false,
        }
        true
    }
}

/// A format (`pa_format_info`): an encoding and its properties.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FormatInfo {
    pub encoding: u8,
    pub props: Proplist,
}

/// A time as the protocol sends it: seconds and microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeval {
    pub sec: u32,
    pub usec: u32,
}

impl Timeval {
    /// The time now (`gettimeofday`'s).
    pub fn now() -> Timeval {
        let d =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        Timeval { sec: d.as_secs() as u32, usec: d.subsec_micros() }
    }
}

/// A tag structure that does not parse as its command's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

type R<T> = Result<T, Malformed>;

/// A tag structure read in order.
pub struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, at: 0 }
    }

    /// Whether every value has been read.
    pub fn eof(&self) -> bool {
        self.at >= self.data.len()
    }

    /// Nothing more to read, as a command's end.
    pub fn end(&self) -> R<()> {
        if self.eof() { Ok(()) } else { Err(Malformed) }
    }

    fn bytes(&mut self, n: usize) -> R<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Malformed)?;
        let b = self.data.get(self.at..end).ok_or(Malformed)?;
        self.at = end;
        Ok(b)
    }

    fn raw_u8(&mut self) -> R<u8> {
        Ok(self.bytes(1)?[0])
    }

    fn raw_u32(&mut self) -> R<u32> {
        Ok(u32::from_be_bytes(self.bytes(4)?.try_into().expect("four bytes")))
    }

    fn raw_u64(&mut self) -> R<u64> {
        let hi = self.raw_u32()?;
        Ok(u64::from(hi) << 32 | u64::from(self.raw_u32()?))
    }

    fn tag(&mut self, tag: u8) -> R<()> {
        if self.raw_u8()? == tag { Ok(()) } else { Err(Malformed) }
    }

    pub fn u32(&mut self) -> R<u32> {
        self.tag(b'L')?;
        self.raw_u32()
    }

    pub fn u8(&mut self) -> R<u8> {
        self.tag(b'B')?;
        self.raw_u8()
    }

    pub fn u64(&mut self) -> R<u64> {
        self.tag(b'R')?;
        self.raw_u64()
    }

    pub fn i64(&mut self) -> R<i64> {
        self.tag(b'r')?;
        Ok(self.raw_u64()? as i64)
    }

    pub fn usec(&mut self) -> R<u64> {
        self.tag(b'U')?;
        self.raw_u64()
    }

    pub fn volume(&mut self) -> R<u32> {
        self.tag(b'V')?;
        self.raw_u32()
    }

    pub fn bool(&mut self) -> R<bool> {
        match self.raw_u8()? {
            b'1' => Ok(true),
            b'0' => Ok(false),
            _ => Err(Malformed),
        }
    }

    /// A string, or `None` for a null one.
    pub fn string(&mut self) -> R<Option<String>> {
        if self.data.get(self.at) == Some(&b'N') {
            self.at += 1;
            return Ok(None);
        }
        self.tag(b't')?;
        let rest = &self.data[self.at..];
        let len = rest.iter().position(|&b| b == 0).ok_or(Malformed)?;
        let s = std::str::from_utf8(&rest[..len]).map_err(|_| Malformed)?.to_string();
        self.at += len + 1;
        Ok(Some(s))
    }

    pub fn arbitrary(&mut self) -> R<&'a [u8]> {
        self.tag(b'x')?;
        let len = self.raw_u32()? as usize;
        self.bytes(len)
    }

    pub fn sample_spec(&mut self) -> R<SampleSpec> {
        self.tag(b'a')?;
        Ok(SampleSpec { format: self.raw_u8()?, channels: self.raw_u8()?, rate: self.raw_u32()? })
    }

    pub fn channel_map(&mut self) -> R<ChannelMap> {
        self.tag(b'm')?;
        let n = self.raw_u8()?;
        if n > crate::proto::CHANNELS_MAX {
            return Err(Malformed);
        }
        Ok(ChannelMap(self.bytes(usize::from(n))?.to_vec()))
    }

    pub fn cvolume(&mut self) -> R<CVolume> {
        self.tag(b'v')?;
        let n = self.raw_u8()?;
        if n > crate::proto::CHANNELS_MAX {
            return Err(Malformed);
        }
        (0..n).map(|_| self.raw_u32()).collect::<R<Vec<u32>>>().map(CVolume)
    }

    pub fn timeval(&mut self) -> R<Timeval> {
        self.tag(b'T')?;
        Ok(Timeval { sec: self.raw_u32()?, usec: self.raw_u32()? })
    }

    pub fn proplist(&mut self) -> R<Proplist> {
        self.tag(b'P')?;
        let mut p = Proplist::default();
        while let Some(key) = self.string()? {
            let len = self.u32()? as usize;
            let value = self.arbitrary()?;
            if key.is_empty() || value.len() != len {
                return Err(Malformed);
            }
            p.0.insert(key, value.to_vec());
        }
        Ok(p)
    }

    pub fn format_info(&mut self) -> R<FormatInfo> {
        self.tag(b'f')?;
        Ok(FormatInfo { encoding: self.u8()?, props: self.proplist()? })
    }
}

/// A tag structure written in order.
#[derive(Default)]
pub struct Writer {
    pub data: Vec<u8>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer::default()
    }

    /// A command's or reply's start: its number and tag.
    pub fn command(command: u32, tag: u32) -> Writer {
        let mut w = Writer::new();
        w.u32(command).u32(tag);
        w
    }

    pub fn u32(&mut self, v: u32) -> &mut Writer {
        self.data.push(b'L');
        self.data.extend(v.to_be_bytes());
        self
    }

    pub fn u8(&mut self, v: u8) -> &mut Writer {
        self.data.extend([b'B', v]);
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Writer {
        self.data.push(b'R');
        self.data.extend(v.to_be_bytes());
        self
    }

    pub fn i64(&mut self, v: i64) -> &mut Writer {
        self.data.push(b'r');
        self.data.extend(v.to_be_bytes());
        self
    }

    pub fn usec(&mut self, v: u64) -> &mut Writer {
        self.data.push(b'U');
        self.data.extend(v.to_be_bytes());
        self
    }

    pub fn volume(&mut self, v: u32) -> &mut Writer {
        self.data.push(b'V');
        self.data.extend(v.to_be_bytes());
        self
    }

    pub fn bool(&mut self, v: bool) -> &mut Writer {
        self.data.push(if v { b'1' } else { b'0' });
        self
    }

    pub fn string(&mut self, s: Option<&str>) -> &mut Writer {
        match s {
            Some(s) => {
                self.data.push(b't');
                self.data.extend(s.as_bytes());
                self.data.push(0);
            }
            None => self.data.push(b'N'),
        }
        self
    }

    pub fn arbitrary(&mut self, b: &[u8]) -> &mut Writer {
        self.data.push(b'x');
        self.data.extend((b.len() as u32).to_be_bytes());
        self.data.extend(b);
        self
    }

    pub fn sample_spec(&mut self, ss: &SampleSpec) -> &mut Writer {
        self.data.extend([b'a', ss.format, ss.channels]);
        self.data.extend(ss.rate.to_be_bytes());
        self
    }

    pub fn channel_map(&mut self, map: &ChannelMap) -> &mut Writer {
        self.data.extend([b'm', map.0.len() as u8]);
        self.data.extend(&map.0);
        self
    }

    pub fn cvolume(&mut self, v: &CVolume) -> &mut Writer {
        self.data.extend([b'v', v.0.len() as u8]);
        for x in &v.0 {
            self.data.extend(x.to_be_bytes());
        }
        self
    }

    pub fn timeval(&mut self, t: Timeval) -> &mut Writer {
        self.data.push(b'T');
        self.data.extend(t.sec.to_be_bytes());
        self.data.extend(t.usec.to_be_bytes());
        self
    }

    pub fn proplist(&mut self, p: &Proplist) -> &mut Writer {
        self.data.push(b'P');
        for (k, v) in &p.0 {
            self.string(Some(k)).u32(v.len() as u32).arbitrary(v);
        }
        self.string(None)
    }

    pub fn format_info(&mut self, f: &FormatInfo) -> &mut Writer {
        self.data.push(b'f');
        self.u8(f.encoding).proplist(&f.props)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each type written reads back as it was, and its bytes are
    /// PulseAudio's.
    #[test]
    fn values_read_back_as_written() {
        let mut p = Proplist::default();
        p.set("application.name", "paplay");
        p.0.insert("bin".into(), vec![1, 2, 3]);
        let ss = SampleSpec { format: 3, channels: 2, rate: 44_100 };
        let map = ChannelMap(vec![1, 2]);
        let vol = CVolume(vec![0x1_0000, 0x8000]);
        let f = FormatInfo { encoding: 1, props: p.clone() };
        let t = Timeval { sec: 7, usec: 999_999 };
        let mut w = Writer::new();
        w.u32(0xdead_beef).u8(9).u64(1 << 40).i64(-5).usec(123).volume(0x1_0000);
        w.bool(true).bool(false).string(Some("fwe")).string(None).string(Some(""));
        w.arbitrary(&[4, 5]).sample_spec(&ss).channel_map(&map).cvolume(&vol);
        w.timeval(t).proplist(&p).format_info(&f);
        let mut r = Reader::new(&w.data);
        assert_eq!(r.u32(), Ok(0xdead_beef));
        assert_eq!(r.u8(), Ok(9));
        assert_eq!(r.u64(), Ok(1 << 40));
        assert_eq!(r.i64(), Ok(-5));
        assert_eq!(r.usec(), Ok(123));
        assert_eq!(r.volume(), Ok(0x1_0000));
        assert_eq!((r.bool(), r.bool()), (Ok(true), Ok(false)));
        assert_eq!(r.string(), Ok(Some("fwe".into())));
        assert_eq!(r.string(), Ok(None));
        assert_eq!(r.string(), Ok(Some(String::new())));
        assert_eq!(r.arbitrary(), Ok(&[4u8, 5][..]));
        assert_eq!(r.sample_spec(), Ok(ss));
        assert_eq!(r.channel_map(), Ok(map));
        assert_eq!(r.cvolume(), Ok(vol));
        assert_eq!(r.timeval(), Ok(t));
        assert_eq!(r.proplist(), Ok(p.clone()));
        assert_eq!(r.format_info(), Ok(f));
        assert!(r.eof());
        assert_eq!(p.get("application.name"), Some("paplay"));
        assert_eq!(p.get("bin"), None);
        // PulseAudio's bytes: a u32, a string, a sample spec.
        let mut w = Writer::new();
        w.u32(8).string(Some("ab")).sample_spec(&ss);
        assert_eq!(w.data, b"L\0\0\0\x08tab\0a\x03\x02\0\0\xac\x44");
    }

    /// A value of another type, or one cut short, does not read.
    #[test]
    fn a_wrong_or_short_value_does_not_read() {
        let mut w = Writer::new();
        w.u32(1);
        assert_eq!(Reader::new(&w.data).u8(), Err(Malformed));
        assert_eq!(Reader::new(&w.data[..3]).u32(), Err(Malformed));
        assert_eq!(Reader::new(b"tab").string(), Err(Malformed));
        assert_eq!(Reader::new(b"x\0\0\0\x09ab").arbitrary(), Err(Malformed));
        // A channel map longer than PulseAudio's longest.
        assert_eq!(Reader::new(b"m\x21").channel_map(), Err(Malformed));
        let mut r = Reader::new(&w.data);
        assert_eq!(r.end(), Err(Malformed));
        r.u32().unwrap();
        assert_eq!(r.end(), Ok(()));
    }

    /// An update sets, merges or replaces as its mode says.
    #[test]
    fn property_list_updates() {
        let mut a = Proplist::default();
        a.set("k", "1");
        a.set("old", "x");
        let mut b = Proplist::default();
        b.set("k", "2");
        b.set("new", "y");
        let mut merged = a.clone();
        assert!(merged.update(crate::proto::UPDATE_MERGE, b.clone()));
        assert_eq!((merged.get("k"), merged.get("new")), (Some("1"), Some("y")));
        let mut replaced = a.clone();
        assert!(replaced.update(crate::proto::UPDATE_REPLACE, b.clone()));
        assert_eq!((replaced.get("k"), replaced.get("old")), (Some("2"), Some("x")));
        let mut set = a.clone();
        assert!(set.update(crate::proto::UPDATE_SET, b.clone()));
        assert_eq!(set, b);
        assert!(!a.update(7, b));
    }
}
