//! The server at work, as a PulseAudio client sees it: a client of the
//! native protocol, in the test, talks to a server on a thread of its own
//! with none of the Mac's devices open (so the sink keeps time by the
//! host's clock and nothing plays on the Mac's speakers), and listens to
//! what the sink plays through its monitor.
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this file's comments are to be interpreted as described
//! in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all
//! capitals, as shown here.

use fwe_sound::frame::{self, Frame};
use fwe_sound::proto::{self, cmd, err, sub};
use fwe_sound::sample::{self, format};
use fwe_sound::server::{self, Options};
use fwe_sound::tagstruct::{CVolume, ChannelMap, Proplist, Reader, SampleSpec, Timeval, Writer};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// A server of its own for a test, in a directory of its own: its socket
/// and its test interface's.
struct Served {
    dir: PathBuf,
}

impl Served {
    fn start() -> Served {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fwe-sound-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (socket, control) = (dir.join("native"), dir.join("control"));
        let (ready_tx, ready) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            server::run(&socket, &control, Options { devices: false }, &|| false).unwrap();
        });
        ready.recv().unwrap();
        let s = Served { dir };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !(s.socket().exists() && s.dir.join("control").exists()) {
            assert!(Instant::now() < deadline, "the server did not start");
            std::thread::yield_now();
        }
        s
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("native")
    }

    /// A command of the test interface, and its answer.
    fn control(&self, line: &str) -> String {
        let mut s = UnixStream::connect(self.dir.join("control")).unwrap();
        s.write_all(format!("{line}\n").as_bytes()).unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).unwrap();
        answer
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A packet the server sent of its own accord: its command and the rest.
struct Event {
    command: u32,
    body: Vec<u8>,
}

/// A client of the native protocol.
struct Client {
    s: UnixStream,
    input: Vec<u8>,
    tag: u32,
    index: u32,
    events: Vec<Event>,
    /// Replies not yet taken, by tag.
    replies: BTreeMap<u32, Vec<u8>>,
    /// Sound received for each record stream.
    recorded: BTreeMap<u32, Vec<u8>>,
}

/// A reply's or event's body, read past its command and tag.
fn body(payload: &[u8]) -> Reader<'_> {
    let mut r = Reader::new(payload);
    r.u32().unwrap();
    r.u32().unwrap();
    r
}

impl Client {
    /// Connect, authenticate and name the client.
    fn connect(served: &Served, name: &str) -> Client {
        let s = UnixStream::connect(served.socket()).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        let mut c = Client {
            s,
            input: Vec::new(),
            tag: 0,
            index: 0,
            events: Vec::new(),
            replies: BTreeMap::new(),
            recorded: BTreeMap::new(),
        };
        let reply = c
            .call(cmd::AUTH, |w| {
                // As libpulse asks: shared memory and memfds offered.
                w.u32(proto::VERSION | 0x8000_0000 | 0x4000_0000);
                w.arbitrary(&[0x5a; proto::COOKIE_LEN]);
            })
            .unwrap();
        // Protocol 35, with neither shared memory nor memfds.
        assert_eq!(body(&reply).u32().unwrap(), proto::VERSION);
        let mut props = Proplist::default();
        props.set("application.name", name);
        let reply = c.call(cmd::SET_CLIENT_NAME, |w| {
            w.proplist(&props);
        });
        c.index = body(&reply.unwrap()).u32().unwrap();
        c
    }

    /// Read what the server sent within `wait`: replies returned by tag,
    /// events and sound kept.
    fn pump(&mut self, wait: Duration) {
        let deadline = Instant::now() + wait;
        loop {
            let mut buf = [0u8; 65536];
            match self.s.read(&mut buf) {
                Ok(0) => panic!("the server closed the connection"),
                Ok(n) => self.input.extend_from_slice(&buf[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => panic!("read: {e}"),
            }
            while let Some((f, n)) = frame::next(&self.input).unwrap() {
                self.input.drain(..n);
                match f {
                    Frame::Packet(p) => {
                        let mut r = Reader::new(&p);
                        let command = r.u32().unwrap();
                        let tag = r.u32().unwrap();
                        if command == cmd::REPLY || command == cmd::ERROR {
                            self.replies.insert(tag, p);
                        } else {
                            self.events.push(Event { command, body: p[10..].to_vec() });
                        }
                    }
                    Frame::Block { channel, data, .. } => {
                        self.recorded.entry(channel).or_default().extend(data);
                    }
                }
            }
            if Instant::now() >= deadline {
                return;
            }
        }
    }

    fn send(&mut self, w: &Writer) {
        let mut out = Vec::new();
        frame::packet(&mut out, &w.data);
        self.s.write_all(&out).unwrap();
    }

    /// Send a command and wait for its answer: the reply, or the error's
    /// code.
    fn call(&mut self, command: u32, build: impl FnOnce(&mut Writer)) -> Result<Vec<u8>, u32> {
        let tag = self.tag;
        self.tag += 1;
        let mut w = Writer::command(command, tag);
        build(&mut w);
        self.send(&w);
        self.answer(tag, Duration::from_secs(10)).expect("an answer")
    }

    /// Wait up to `wait` for the answer of tag `tag`.
    fn answer(&mut self, tag: u32, wait: Duration) -> Option<Result<Vec<u8>, u32>> {
        let deadline = Instant::now() + wait;
        loop {
            self.pump(Duration::ZERO);
            if let Some(p) = self.replies.remove(&tag) {
                let mut r = Reader::new(&p);
                return Some(if r.u32().unwrap() == cmd::ERROR {
                    r.u32().unwrap();
                    Err(r.u32().unwrap())
                } else {
                    Ok(p)
                });
            }
            if Instant::now() >= deadline {
                return None;
            }
        }
    }

    /// Wait up to `wait` for an event `want` accepts, taking it.
    fn event(&mut self, wait: Duration, want: impl Fn(&Event) -> bool) -> Option<Event> {
        let deadline = Instant::now() + wait;
        loop {
            if let Some(i) = self.events.iter().position(&want) {
                return Some(self.events.remove(i));
            }
            if Instant::now() >= deadline {
                return None;
            }
            self.pump(Duration::ZERO);
        }
    }

    /// Read for `wait`, answering the server's requests for stream
    /// `ch`'s sound with `source`'s.
    fn feed(&mut self, ch: u32, wait: Duration, source: &mut dyn FnMut(usize) -> Vec<u8>) {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            self.pump(Duration::ZERO);
            let requests: Vec<usize> = self
                .events
                .iter()
                .filter(|e| e.command == cmd::REQUEST)
                .map(|e| {
                    let mut r = Reader::new(&e.body);
                    (r.u32().unwrap(), r.u32().unwrap())
                })
                .filter(|&(c, _)| c == ch)
                .map(|(_, n)| n as usize)
                .collect();
            self.events.retain(|e| e.command != cmd::REQUEST);
            for n in requests {
                let data = source(n);
                if !data.is_empty() {
                    self.write(ch, &data);
                }
            }
        }
    }

    /// Sound for stream `ch`.
    fn write(&mut self, ch: u32, data: &[u8]) {
        let mut out = Vec::new();
        frame::block_at(&mut out, ch, 0, proto::seek::RELATIVE, data);
        self.s.write_all(&out).unwrap();
    }

    /// A playback stream of `ss` on the sink, as `pa_stream_connect_playback`
    /// asks for one: its channel, sink input index and the bytes it misses.
    fn playback(&mut self, ss: SampleSpec, corked: bool, volume: Option<u32>) -> (u32, u32, u32) {
        let map = sample::default_map(ss.channels);
        let reply = self
            .call(cmd::CREATE_PLAYBACK_STREAM, |w| {
                w.sample_spec(&ss).channel_map(&map).u32(proto::INVALID).string(None);
                w.u32(u32::MAX).bool(corked).u32(u32::MAX).u32(u32::MAX).u32(u32::MAX);
                w.u32(0);
                let v = volume.unwrap_or(proto::VOLUME_NORM);
                w.cvolume(&CVolume(vec![v; usize::from(ss.channels)]));
                for _ in 0..7 {
                    w.bool(false);
                }
                let mut props = Proplist::default();
                props.set("media.name", "tone");
                w.bool(false).bool(false).proplist(&props);
                w.bool(volume.is_some()).bool(false); // volume_set, early_requests
                w.bool(false).bool(false).bool(false); // muted_set, dont_inhibit, fail_on_suspend
                w.bool(false).bool(false); // relative_volume, passthrough
                w.u8(0); // formats
            })
            .unwrap();
        let mut r = body(&reply);
        let (ch, index, missing) = (r.u32().unwrap(), r.u32().unwrap(), r.u32().unwrap());
        let (_maxlength, tlength, _prebuf, minreq) =
            (r.u32().unwrap(), r.u32().unwrap(), r.u32().unwrap(), r.u32().unwrap());
        assert!(minreq > 0 && tlength > minreq);
        assert_eq!(r.sample_spec().unwrap(), ss);
        assert_eq!(r.channel_map().unwrap(), map);
        assert_eq!(r.u32().unwrap(), 0);
        assert_eq!(r.string().unwrap().as_deref(), Some(server::SINK));
        assert!(!r.bool().unwrap());
        r.usec().unwrap();
        r.format_info().unwrap();
        r.end().unwrap();
        assert_eq!(missing, tlength);
        (ch, index, missing)
    }

    /// A record stream of `ss` on source `source`, its fragments of
    /// `fragsize` bytes: its channel.
    fn record(&mut self, ss: SampleSpec, source: &str, fragsize: u32) -> u32 {
        let map = sample::default_map(ss.channels);
        let reply = self
            .call(cmd::CREATE_RECORD_STREAM, |w| {
                w.sample_spec(&ss).channel_map(&map).u32(proto::INVALID);
                w.string(Some(source)).u32(u32::MAX).bool(false).u32(fragsize);
                for _ in 0..7 {
                    w.bool(false);
                }
                w.bool(false).bool(true).proplist(&Proplist::default());
                w.u32(proto::INVALID).bool(false).bool(false).bool(false);
                w.u8(0).cvolume(&CVolume::norm(usize::from(ss.channels)));
                w.bool(false).bool(false).bool(false).bool(false).bool(false);
            })
            .unwrap();
        let mut r = body(&reply);
        let ch = r.u32().unwrap();
        r.u32().unwrap();
        r.u32().unwrap();
        let frag = r.u32().unwrap();
        assert!(frag > 0 && (frag as usize).is_multiple_of(sample::frame_size(&ss)));
        assert_eq!(r.sample_spec().unwrap(), ss);
        assert_eq!(r.channel_map().unwrap(), map);
        r.u32().unwrap();
        let name = r.string().unwrap().unwrap();
        assert!(name == source || source == server::SINK);
        r.bool().unwrap();
        r.usec().unwrap();
        r.format_info().unwrap();
        r.end().unwrap();
        ch
    }

    /// A playback stream's latency reply: whether it plays, its write and
    /// read indexes.
    fn latency(&mut self, ch: u32) -> (bool, i64, i64) {
        let reply = self
            .call(cmd::GET_PLAYBACK_LATENCY, |w| {
                w.u32(ch).timeval(Timeval::now());
            })
            .unwrap();
        let mut r = body(&reply);
        r.usec().unwrap();
        r.usec().unwrap();
        let playing = r.bool().unwrap();
        r.timeval().unwrap();
        r.timeval().unwrap();
        let (write, read) = (r.i64().unwrap(), r.i64().unwrap());
        r.u64().unwrap();
        r.u64().unwrap();
        r.end().unwrap();
        (playing, write, read)
    }
}

/// `frames` frames of a sine of `hz` at `rate` and amplitude `amp`, of
/// `channels` channels, in format `f`.
fn tone(f: u8, rate: u32, channels: u8, hz: f64, amp: f64, from: usize, frames: usize) -> Vec<u8> {
    let mut samples = Vec::with_capacity(frames * usize::from(channels));
    for i in from..from + frames {
        let x = (amp * (2.0 * std::f64::consts::PI * hz * i as f64 / f64::from(rate)).sin()) as f32;
        samples.extend(std::iter::repeat_n(x, usize::from(channels)));
    }
    let mut out = Vec::new();
    sample::encode(f, &samples, &mut out);
    out
}

/// A tone source for [`Client::feed`]: it keeps count of the frames given.
fn tone_source(ss: SampleSpec, hz: f64, amp: f64) -> impl FnMut(usize) -> Vec<u8> {
    let mut at = 0;
    move |bytes| {
        let frames = bytes / sample::frame_size(&ss);
        let out = tone(ss.format, ss.rate, ss.channels, hz, amp, at, frames);
        at += frames;
        out
    }
}

/// The samples of the first channel of `bytes` (signed 16-bit), as floats.
fn first_channel(bytes: &[u8], channels: usize) -> Vec<f32> {
    let mut all = Vec::new();
    sample::decode(format::S16LE, bytes, &mut all);
    all.chunks_exact(channels).map(|f| f[0]).collect()
}

/// The longest stretch of sound in `x` (samples above a floor), its
/// peak and its frequency at `rate`, measured by its zero crossings.
/// The silent stretches (each over a millisecond at `rate`) inside the
/// loud part of `x`, as (start, frames): what a failed measure of a tone
/// shows, a gap played as silence (an underrun) or none.
fn gaps(x: &[f32], rate: u32) -> Vec<(usize, usize)> {
    let first = x.iter().position(|v| v.abs() > 0.01).unwrap_or(0);
    let last = x.iter().rposition(|v| v.abs() > 0.01).unwrap_or(0);
    let mut out = Vec::new();
    let mut run = None;
    for (i, v) in x.iter().enumerate().take(last).skip(first) {
        match (v.abs() <= 0.01, run) {
            (true, None) => run = Some(i),
            (false, Some(s)) => {
                if i - s > rate as usize / 1000 {
                    out.push((s, i - s));
                }
                run = None;
            }
            _ => {}
        }
    }
    out
}

fn measure(x: &[f32], rate: u32) -> (usize, f32, f64) {
    let loud: Vec<bool> = x.iter().map(|v| v.abs() > 0.01).collect();
    // The stretch: from the first loud sample to the last, of runs no
    // more than a few milliseconds apart.
    let first = loud.iter().position(|&l| l).unwrap_or(0);
    let last = loud.iter().rposition(|&l| l).unwrap_or(0);
    if last <= first {
        return (0, 0.0, 0.0);
    }
    // Skip the converters' ramps at the ends.
    let skip = (last - first) / 10;
    let s = &x[first + skip..last - skip];
    let peak = s.iter().fold(0f32, |m, v| m.max(v.abs()));
    let crossings = s.windows(2).filter(|w| (w[0] < 0.0) != (w[1] < 0.0)).count();
    let hz = crossings as f64 / 2.0 / (s.len() as f64 / f64::from(rate));
    (last - first, peak, hz)
}

#[test]
fn a_client_connects_and_lists_what_the_server_has() {
    let served = Served::start();
    let mut c = Client::connect(&served, "lister");
    let reply = c.call(cmd::GET_SERVER_INFO, |_| {}).unwrap();
    let mut r = body(&reply);
    assert_eq!(r.string().unwrap().as_deref(), Some("PulseAudio (on fwe)"));
    assert_eq!(r.string().unwrap().as_deref(), Some("17.0"));
    r.string().unwrap();
    r.string().unwrap();
    assert_eq!(r.sample_spec().unwrap(), server::sink_spec());
    assert_eq!(r.string().unwrap().as_deref(), Some(server::SINK));
    assert_eq!(r.string().unwrap().as_deref(), Some(server::INPUT));
    r.u32().unwrap();
    assert_eq!(r.channel_map().unwrap(), sample::default_map(2));
    r.end().unwrap();

    // One sink, two sources, as many as pactl reads.
    let reply = c.call(cmd::GET_SINK_INFO_LIST, |_| {}).unwrap();
    let mut r = body(&reply);
    assert_eq!(r.u32().unwrap(), 0);
    assert_eq!(r.string().unwrap().as_deref(), Some(server::SINK));
    let reply = c.call(cmd::GET_SOURCE_INFO_LIST, |_| {}).unwrap();
    let mut r = body(&reply);
    let mut names = Vec::new();
    while !r.eof() {
        r.u32().unwrap();
        names.push(r.string().unwrap().unwrap());
        r.string().unwrap();
        r.sample_spec().unwrap();
        r.channel_map().unwrap();
        r.u32().unwrap();
        r.cvolume().unwrap();
        r.bool().unwrap();
        r.u32().unwrap();
        r.string().unwrap();
        r.usec().unwrap();
        r.string().unwrap();
        r.u32().unwrap();
        r.proplist().unwrap();
        r.usec().unwrap();
        r.volume().unwrap();
        r.u32().unwrap();
        r.u32().unwrap();
        r.u32().unwrap();
        assert_eq!(r.u32().unwrap(), 0);
        r.string().unwrap();
        assert_eq!(r.u8().unwrap(), 1);
        r.format_info().unwrap();
    }
    assert_eq!(names, [server::MONITOR, server::INPUT]);

    let reply = c.call(cmd::LOOKUP_SOURCE, |w| {
        w.string(Some("@DEFAULT_MONITOR@"));
    });
    assert_eq!(body(&reply.unwrap()).u32().unwrap(), 0);
    let reply = c.call(cmd::LOOKUP_SINK, |w| {
        w.string(Some("nonesuch"));
    });
    assert_eq!(reply, Err(err::NOENTITY));

    let index = c.index;
    let reply = c.call(cmd::GET_CLIENT_INFO, |w| {
        w.u32(index);
    });
    let reply = reply.unwrap();
    let mut r = body(&reply);
    assert_eq!(r.u32().unwrap(), c.index);
    assert_eq!(r.string().unwrap().as_deref(), Some("lister"));

    // No modules or cards: empty lists.
    for list in [cmd::GET_MODULE_INFO_LIST, cmd::GET_CARD_INFO_LIST, cmd::GET_SAMPLE_INFO_LIST] {
        let reply = c.call(list, |_| {}).unwrap();
        assert!(body(&reply).eof());
    }
    // An extension is refused, a module not loaded, an unknown command
    // answered: the connection lives on.
    let reply = c.call(cmd::EXTENSION, |w| {
        w.u32(proto::INVALID).string(Some("module-stream-restore")).u32(0);
    });
    assert_eq!(reply, Err(err::NOEXTENSION));
    let reply = c.call(cmd::LOAD_MODULE, |w| {
        w.string(Some("module-null-sink")).string(Some(""));
    });
    assert_eq!(reply, Err(err::NOTSUPPORTED));
    assert_eq!(c.call(1000, |_| {}), Err(err::NOTSUPPORTED));
    let reply = c.call(cmd::STAT, |_| {}).unwrap();
    assert_eq!(body(&reply).u32().unwrap(), 0);
}

/// A tone played (float, 22050 Hz, stereo) is what a recorder of the
/// monitor (16-bit, 44100 Hz, mono) hears: its pitch and its level.
#[test]
fn a_tone_played_is_heard_on_the_monitor() {
    let served = Served::start();
    let mut c = Client::connect(&served, "player");
    let rec_ss = SampleSpec { format: format::S16LE, channels: 1, rate: 44_100 };
    let rch = c.record(rec_ss, server::MONITOR, 882);
    let ss = SampleSpec { format: format::FLOAT32LE, channels: 2, rate: 22_050 };
    let (ch, _, missing) = c.playback(ss, false, None);
    let mut source = tone_source(ss, 1000.0, 0.5);
    let first = source(missing as usize);
    c.write(ch, &first);
    c.feed(ch, Duration::from_millis(600), &mut source);

    // The stream plays: STARTED said, its read index moving.
    assert!(c.event(Duration::ZERO, |e| e.command == cmd::STARTED).is_some());
    let (playing, write, read) = c.latency(ch);
    assert!(playing);
    assert!(read > 0 && read <= write, "read {read} write {write}");

    let got = first_channel(c.recorded.get(&rch).expect("recorded sound"), 1);
    let (len, peak, hz) = measure(&got, 44_100);
    assert!(len > 44_100 / 4, "heard {len} frames");
    assert!((peak - 0.5).abs() < 0.03, "peak {peak}");
    assert!((hz - 1000.0).abs() < 15.0, "{hz} Hz");

    let reply = c.call(cmd::GET_RECORD_LATENCY, |w| {
        w.u32(rch).timeval(Timeval::now());
    });
    let reply = reply.unwrap();
    let mut r = body(&reply);
    r.usec().unwrap();
    r.usec().unwrap();
    assert!(r.bool().unwrap());
    r.timeval().unwrap();
    r.timeval().unwrap();
    let (made, sent) = (r.i64().unwrap(), r.i64().unwrap());
    assert!(sent > 0 && made >= sent);

    c.call(cmd::DELETE_PLAYBACK_STREAM, |w| {
        w.u32(ch);
    })
    .unwrap();
    c.call(cmd::DELETE_RECORD_STREAM, |w| {
        w.u32(rch);
    })
    .unwrap();
}

/// Volumes: a stream's at half (linear) is heard at half; the sink muted
/// is silence on its monitor.
#[test]
fn volumes_and_mutes() {
    let served = Served::start();
    let mut c = Client::connect(&served, "volumes");
    let rec_ss = SampleSpec { format: format::S16LE, channels: 2, rate: 48_000 };
    let rch = c.record(rec_ss, server::SINK, 960);
    let ss = SampleSpec { format: format::S16LE, channels: 2, rate: 48_000 };
    // Cubic: (v / NORM)^3 = 0.5.
    let half = (f64::from(proto::VOLUME_NORM) * 0.5f64.cbrt()).round() as u32;
    let (ch, index, missing) = c.playback(ss, false, Some(half));
    let mut source = tone_source(ss, 500.0, 0.8);
    let first = source(missing as usize);
    c.write(ch, &first);
    c.feed(ch, Duration::from_millis(500), &mut source);
    let got = first_channel(&c.recorded.remove(&rch).unwrap_or_default(), 2);
    let (len, peak, _) = measure(&got, 48_000);
    assert!(len > 48_000 / 4, "heard {len} frames");
    assert!((peak - 0.4).abs() < 0.03, "peak {peak}");

    // Full volume now, the sink muted: silence.
    c.call(cmd::SET_SINK_INPUT_VOLUME, |w| {
        w.u32(index).cvolume(&CVolume(vec![proto::VOLUME_NORM]));
    })
    .unwrap();
    c.call(cmd::SET_SINK_MUTE, |w| {
        w.u32(proto::INVALID).string(Some(server::SINK)).bool(true);
    })
    .unwrap();
    c.feed(ch, Duration::from_millis(100), &mut source);
    c.recorded.remove(&rch);
    c.feed(ch, Duration::from_millis(300), &mut source);
    let got = first_channel(&c.recorded.remove(&rch).unwrap_or_default(), 2);
    assert!(got.len() > 48_000 / 10);
    assert!(got.iter().all(|&x| x == 0.0));

    // Unmuted: full volume.
    c.call(cmd::SET_SINK_MUTE, |w| {
        w.u32(0).string(None).bool(false);
    })
    .unwrap();
    c.feed(ch, Duration::from_millis(100), &mut source);
    c.recorded.remove(&rch);
    c.feed(ch, Duration::from_millis(300), &mut source);
    let got = first_channel(&c.recorded.remove(&rch).unwrap_or_default(), 2);
    let peak = got.iter().fold(0f32, |m, v| m.max(v.abs()));
    assert!((peak - 0.8).abs() < 0.03, "peak {peak}");

    // A volume of the wrong channels is refused.
    let reply = c.call(cmd::SET_SINK_INPUT_VOLUME, |w| {
        w.u32(index).cvolume(&CVolume(vec![proto::VOLUME_NORM; 3]));
    });
    assert_eq!(reply, Err(err::INVALID));
}

/// Corked, a stream does not play; uncorked it starts; a drain is
/// answered once it has played out, an underflow said when it runs dry,
/// a flush drops what is queued.
#[test]
fn cork_drain_flush_and_underflow() {
    let served = Served::start();
    let mut c = Client::connect(&served, "corker");
    let ss = SampleSpec { format: format::S16LE, channels: 2, rate: 48_000 };
    let (ch, _, _) = c.playback(ss, true, None);
    // A fifth of a second, which fills the prebuffer.
    let data = tone(ss.format, ss.rate, 2, 440.0, 0.5, 0, 48_000 / 5);
    c.write(ch, &data);
    c.feed(ch, Duration::from_millis(150), &mut |_| Vec::new());
    let (playing, write, read) = c.latency(ch);
    assert!(!playing);
    assert_eq!((write, read), (data.len() as i64, 0));

    c.call(cmd::CORK_PLAYBACK_STREAM, |w| {
        w.u32(ch).bool(false);
    })
    .unwrap();
    // Prebuffering asks for more than a fifth of a second: it starts on
    // a trigger.
    c.call(cmd::TRIGGER_PLAYBACK_STREAM, |w| {
        w.u32(ch);
    })
    .unwrap();
    assert!(c.event(Duration::from_secs(2), |e| e.command == cmd::STARTED).is_some());
    let started = Instant::now();
    let tag = c.tag;
    c.tag += 1;
    let mut w = Writer::command(cmd::DRAIN_PLAYBACK_STREAM, tag);
    w.u32(ch);
    c.send(&w);
    assert_eq!(c.answer(tag, Duration::from_secs(5)).expect("drained").map(|_| ()), Ok(()));
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(120), "drained in {took:?}");
    let (_, write, read) = c.latency(ch);
    assert!(read >= write, "read {read} write {write}");
    // A drain answered is no underflow.
    assert!(c.event(Duration::ZERO, |e| e.command == cmd::UNDERFLOW).is_none());

    // More, which plays out: an underflow.
    let more = tone(ss.format, ss.rate, 2, 440.0, 0.5, 0, 48_000 / 10);
    c.write(ch, &more);
    c.call(cmd::TRIGGER_PLAYBACK_STREAM, |w| {
        w.u32(ch);
    })
    .unwrap();
    let e = c.event(Duration::from_secs(2), |e| e.command == cmd::UNDERFLOW).expect("underflow");
    let mut r = Reader::new(&e.body);
    assert_eq!(r.u32().unwrap(), ch);
    assert!(r.i64().unwrap() >= write + more.len() as i64);

    // Corked and filled, then flushed: nothing queued, the write index
    // back at the read index.
    c.call(cmd::CORK_PLAYBACK_STREAM, |w| {
        w.u32(ch).bool(true);
    })
    .unwrap();
    c.write(ch, &data);
    let (_, write, read) = c.latency(ch);
    assert_eq!(write - read, data.len() as i64);
    c.call(cmd::FLUSH_PLAYBACK_STREAM, |w| {
        w.u32(ch);
    })
    .unwrap();
    let (_, write, read2) = c.latency(ch);
    assert_eq!((write, read2), (read, read));
    // Deleted with a drain waiting (corked, it cannot play out): the
    // drain fails.
    c.write(ch, &data);
    let tag = c.tag;
    c.tag += 1;
    let mut w = Writer::command(cmd::DRAIN_PLAYBACK_STREAM, tag);
    w.u32(ch);
    c.send(&w);
    assert!(c.answer(tag, Duration::from_millis(200)).is_none());
    let reply = c.call(cmd::DELETE_PLAYBACK_STREAM, |w| {
        w.u32(ch);
    });
    assert!(reply.is_ok());
    assert_eq!(c.answer(tag, Duration::from_secs(1)), Some(Err(err::NOENTITY)));
}

/// A subscriber hears of clients and streams coming and going.
#[test]
fn subscription_events() {
    let served = Served::start();
    let mut watcher = Client::connect(&served, "watcher");
    watcher
        .call(cmd::SUBSCRIBE, |w| {
            w.u32(sub::MASK_ALL);
        })
        .unwrap();
    let event = |e: &Event, kind: u32| {
        let mut r = Reader::new(&e.body);
        e.command == cmd::SUBSCRIBE_EVENT && r.u32().unwrap() == kind
    };
    let mut c = Client::connect(&served, "comer");
    let e = watcher.event(Duration::from_secs(2), |e| event(e, sub::CLIENT | sub::NEW));
    assert!(e.is_some());
    let ss = SampleSpec { format: format::U8, channels: 1, rate: 8000 };
    let (_, index, _) = c.playback(ss, true, None);
    let e = watcher.event(Duration::from_secs(2), |e| event(e, sub::SINK_INPUT | sub::NEW));
    let e = e.expect("a new sink input");
    let mut r = Reader::new(&e.body);
    r.u32().unwrap();
    assert_eq!(r.u32().unwrap(), index);
    c.call(cmd::SET_SINK_VOLUME, |w| {
        w.u32(0).string(None).cvolume(&CVolume(vec![proto::VOLUME_NORM / 2]));
    })
    .unwrap();
    assert!(watcher.event(Duration::from_secs(2), |e| event(e, sub::SINK | sub::CHANGE)).is_some());
    drop(c);
    let e = watcher.event(Duration::from_secs(2), |e| event(e, sub::SINK_INPUT | sub::REMOVE));
    assert!(e.is_some());
    assert!(
        watcher.event(Duration::from_secs(2), |e| event(e, sub::CLIENT | sub::REMOVE)).is_some()
    );
    // Only what was subscribed to.
    watcher
        .call(cmd::SUBSCRIBE, |w| {
            w.u32(1 << sub::SINK);
        })
        .unwrap();
    let _other = Client::connect(&served, "unheard");
    assert!(
        watcher.event(Duration::from_millis(200), |e| event(e, sub::CLIENT | sub::NEW)).is_none()
    );
}

/// A sample uploaded to the cache plays on the sink when asked.
#[test]
fn the_sample_cache() {
    let served = Served::start();
    let mut c = Client::connect(&served, "sampler");
    let rec_ss = SampleSpec { format: format::S16LE, channels: 1, rate: 48_000 };
    let rch = c.record(rec_ss, server::MONITOR, 480);
    let ss = SampleSpec { format: format::S16LE, channels: 1, rate: 44_100 };
    let data = tone(ss.format, ss.rate, 1, 440.0, 0.5, 0, 44_100 / 5);
    let reply = c
        .call(cmd::CREATE_UPLOAD_STREAM, |w| {
            w.string(Some("bell")).sample_spec(&ss).channel_map(&ChannelMap(vec![0]));
            w.u32(data.len() as u32).proplist(&Proplist::default());
        })
        .unwrap();
    let mut r = body(&reply);
    let ch = r.u32().unwrap();
    assert_eq!(r.u32().unwrap(), data.len() as u32);
    c.write(ch, &data);
    c.call(cmd::FINISH_UPLOAD_STREAM, |w| {
        w.u32(ch);
    })
    .unwrap();
    let reply = c.call(cmd::GET_SAMPLE_INFO_LIST, |_| {}).unwrap();
    let mut r = body(&reply);
    r.u32().unwrap();
    assert_eq!(r.string().unwrap().as_deref(), Some("bell"));

    c.recorded.clear();
    let reply = c.call(cmd::PLAY_SAMPLE, |w| {
        w.u32(proto::INVALID).string(None).u32(proto::INVALID).string(Some("bell"));
        w.proplist(&Proplist::default());
    });
    body(&reply.unwrap()).u32().unwrap();
    c.feed(0, Duration::from_millis(500), &mut |_| Vec::new());
    let got = first_channel(&c.recorded.remove(&rch).unwrap_or_default(), 1);
    let (len, peak, hz) = measure(&got, 48_000);
    assert!(len.abs_diff(48_000 / 5) < 48_000 / 50, "heard {len} frames");
    assert!((peak - 0.5).abs() < 0.03, "peak {peak}");
    assert!((hz - 440.0).abs() < 10.0, "{hz} Hz");

    c.call(cmd::REMOVE_SAMPLE, |w| {
        w.string(Some("bell"));
    })
    .unwrap();
    let reply = c.call(cmd::PLAY_SAMPLE, |w| {
        w.u32(proto::INVALID).string(None).u32(proto::INVALID).string(Some("bell"));
        w.proplist(&Proplist::default());
    });
    assert_eq!(reply, Err(err::NOENTITY));
}

/// The test interface records what the sink plays and lists streams.
#[test]
fn the_test_interface() {
    let served = Served::start();
    let file = served.dir.join("recorded.raw");
    assert_eq!(served.control(&format!("record {}", file.display())), "ok\n");
    let mut c = Client::connect(&served, "interfaced");
    let ss = SampleSpec { format: format::S32LE, channels: 2, rate: 96_000 };
    let (ch, index, missing) = c.playback(ss, false, None);
    let mut source = tone_source(ss, 2000.0, 0.25);
    let first = source(missing as usize);
    c.write(ch, &first);
    c.feed(ch, Duration::from_millis(400), &mut source);
    // A second recording beside the first: mono at 48 kHz.
    let second = served.dir.join("second.raw");
    assert_eq!(served.control(&format!("record {} 48000 1", second.display())), "ok\n");
    c.feed(ch, Duration::from_millis(200), &mut source);
    let stopped = served.control(&format!("stop {}", second.display()));
    let frames: usize = stopped.trim().strip_prefix("ok ").unwrap().parse().unwrap();
    assert_eq!(std::fs::read(&second).unwrap().len(), frames * 2);
    let got = first_channel(&std::fs::read(&second).unwrap(), 1);
    let (len, peak, hz) = measure(&got, 48_000);
    assert!((peak - 0.25).abs() < 0.02, "peak {peak}");
    assert!(
        (hz - 2000.0).abs() < 30.0,
        "{hz} Hz over {len} of {} frames; silent stretches (start, frames): {:?}",
        got.len(),
        gaps(&got, 48_000)
    );
    let streams = served.control("streams");
    assert!(
        streams.contains(&format!(
            "playback {index} client {} [interfaced] s32le 96000 Hz 2 ch running",
            c.index
        )),
        "{streams}"
    );
    assert!(served.control("status").starts_with("output clock input none"));
    let stopped = served.control(&format!("stop {}", file.display()));
    let frames: usize = stopped.trim().strip_prefix("ok ").unwrap().parse().unwrap();
    let bytes = std::fs::read(&file).unwrap();
    assert_eq!(bytes.len(), frames * 4);
    let (len, peak, hz) = measure(&first_channel(&bytes, 2), 44_100);
    assert!(len > 44_100 / 5, "heard {len} frames");
    assert!((peak - 0.25).abs() < 0.02, "peak {peak}");
    assert!((hz - 2000.0).abs() < 30.0, "{hz} Hz");
    let again = served.control(&format!("stop {}", file.display()));
    assert_eq!(again, format!("error: {}: not recording\n", file.display()));
    assert!(served.control("nonesuch").starts_with("error:"));
    assert_eq!(served.control("record /tmp/x 44100 two"), "error: no such format\n");
}

/// What does not parse ends the connection, as PulseAudio ends it.
#[test]
fn a_broken_command_ends_the_connection() {
    let served = Served::start();
    let mut c = Client::connect(&served, "breaker");
    let mut w = Writer::command(cmd::GET_SINK_INFO, 99);
    w.u32(0); // no name follows
    c.send(&w);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = [0u8; 64];
    loop {
        match c.s.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => panic!("an answer to a broken command"),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                assert!(Instant::now() < deadline, "the connection lives on");
            }
            Err(_) => break,
        }
    }
    // An unauthenticated client is refused anything but AUTH.
    let mut s = UnixStream::connect(served.socket()).unwrap();
    let mut out = Vec::new();
    frame::packet(&mut out, &Writer::command(cmd::GET_SERVER_INFO, 1).data);
    s.write_all(&out).unwrap();
    let mut got = Vec::new();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    while frame::next(&got).unwrap().is_none() {
        let mut b = [0u8; 256];
        let n = s.read(&mut b).unwrap();
        assert!(n > 0);
        got.extend_from_slice(&b[..n]);
    }
    let (f, _) = frame::next(&got).unwrap().unwrap();
    let Frame::Packet(p) = f else { panic!("a packet") };
    let mut r = Reader::new(&p);
    assert_eq!(
        (r.u32().unwrap(), r.u32().unwrap(), r.u32().unwrap()),
        (cmd::ERROR, 1, err::ACCESS)
    );
}
