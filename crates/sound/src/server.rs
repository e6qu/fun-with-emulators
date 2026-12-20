//! The server: its clients' connections, their streams, the commands they
//! send, and the sink's mixing on each tick ([`crate::engine`]).
//!
//! It has one sink, `fwe`, the Mac's output, and two sources: the sink's
//! monitor, `fwe.monitor`, exactly what the sink plays, and `fwe.input`,
//! the Mac's input. Their format is the engine's (32-bit float stereo at
//! 48 kHz). A stream of any format PulseAudio has, of any rate and of up
//! to 32 channels, is converted: playback is decoded, its volume applied,
//! remixed to the sink's channels ([`sample::remix_matrix`]) and resampled
//! to its rate ([`crate::resample`]); recording the other way round. The
//! sink's volume applies to the mix, so to the monitor as well.
//!
//! A client is any process that connects to the socket, which is in the
//! user's private directory: its `AUTH` is accepted with any cookie. No
//! shared memory or memfd is offered, so all sound travels over the
//! socket; descriptors a client sends (fwe's bundle of its credentials)
//! are closed as they arrive.
//!
//! The commands are PulseAudio's ([`crate::proto::cmd`]), each answered as
//! PulseAudio's server answers it; a command it has no counterpart for
//! (modules, cards, ports, extensions) is answered with an error, so no
//! client waits. A command that does not parse breaks the protocol: the
//! connection ends, as PulseAudio ends it.

use crate::engine::{self, Engine};
use crate::frame::{self, Frame};
use crate::proto::{self, cmd, err, sub};
use crate::queue::{Attr, Queue};
use crate::resample::Resampler;
use crate::sample::{self, format};
use crate::tagstruct::{
    CVolume, ChannelMap, FormatInfo, Malformed, Proplist, Reader, SampleSpec, Timeval, Writer,
};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

/// The sink's and sources' names and indexes.
pub const SINK: &str = "fwe";
pub const MONITOR: &str = "fwe.monitor";
pub const INPUT: &str = "fwe.input";
const SOURCE_NAMES: [&str; 2] = [MONITOR, INPUT];

/// The sink's (and sources') sample spec and channel map.
pub fn sink_spec() -> SampleSpec {
    SampleSpec { format: format::FLOAT32LE, channels: engine::CHANNELS as u8, rate: engine::RATE }
}

fn sink_map() -> ChannelMap {
    sample::default_map(engine::CHANNELS as u8)
}

/// PulseAudio's defaults: a stream's buffer at most 4 MiB, its target
/// length two seconds, its requests at most 20 ms, a recorder's fragments
/// two seconds.
const MAX_QUEUE: u32 = 4 << 20;
const DEFAULT_TLENGTH_USEC: u64 = 2_000_000;
const DEFAULT_PROCESS_USEC: u64 = 20_000;
const DEFAULT_FRAGSIZE_USEC: u64 = 2_000_000;

/// The sink's latency for a stream's buffer: what the output keeps queued.
const SINK_LATENCY_USEC: u64 = engine::TARGET_MS as u64 * 1000;

/// The latencies a source takes from its recorders: a tick to 2 s.
const SOURCE_LATENCY_MIN_USEC: u64 = 10_000;
const SOURCE_LATENCY_MAX_USEC: u64 = 2_000_000;

/// The most a connection's unsent output holds before a recorder's sound
/// waits (and, past its `maxlength`, is dropped).
const OUTPUT_MAX: usize = 4 << 20;

/// How often a server with no client asks whether to end: soon after fwe
/// is upgraded, so the new program serves.
const IDLE_CHECK: Duration = Duration::from_secs(5);

/// How a command went wrong: it broke the protocol (the connection ends),
/// or it is answered with an error.
#[derive(Debug)]
enum Fail {
    Protocol,
    Error(u32),
}

impl From<Malformed> for Fail {
    fn from(_: Malformed) -> Fail {
        Fail::Protocol
    }
}

/// A command's answer.
enum Answer {
    /// A reply with no more than its tag.
    Ack,
    /// A reply with what was written after its command and tag.
    Reply(Writer),
    /// None yet (a drain, acknowledged once its stream has played).
    Later,
}

fn reply(tag: u32) -> Writer {
    Writer::command(cmd::REPLY, tag)
}

/// A volume and a mute.
#[derive(Clone)]
struct Level {
    volume: CVolume,
    muted: bool,
}

impl Level {
    fn norm(channels: usize) -> Level {
        Level { volume: CVolume::norm(channels), muted: false }
    }

    /// Each channel's linear gain.
    fn gains(&self, channels: usize) -> Vec<f32> {
        (0..channels)
            .map(|c| {
                if self.muted {
                    0.0
                } else {
                    let v = self.volume.0.get(c).or(self.volume.0.first());
                    v.map_or(1.0, |&v| sample::volume_linear(v))
                }
            })
            .collect()
    }

    /// Set to `v`: one channel's volume is every channel's.
    fn set(&mut self, v: CVolume, channels: usize) -> Result<(), Fail> {
        if v.0.iter().any(|&x| x > proto::VOLUME_MAX) {
            return Err(Fail::Error(err::INVALID));
        }
        self.volume = match v.0.len() {
            1 => CVolume(vec![v.0[0]; channels]),
            n if n == channels => v,
            _ => return Err(Fail::Error(err::INVALID)),
        };
        Ok(())
    }
}

/// A playback stream's conversion to the sink: decode, volume, remix,
/// resample; the sink's frames made and not yet mixed.
struct ToSink {
    matrix: Vec<Vec<f32>>,
    resampler: Resampler,
    ready: Vec<f32>,
}

impl ToSink {
    fn new(ss: &SampleSpec, map: &ChannelMap) -> ToSink {
        ToSink {
            matrix: sample::remix_matrix(map, &sink_map()),
            resampler: Resampler::new(engine::CHANNELS, ss.rate, engine::RATE),
            ready: Vec::new(),
        }
    }
}

/// A playback stream (a *sink input*).
struct Playback {
    index: u32,
    spec: SampleSpec,
    map: ChannelMap,
    format: FormatInfo,
    level: Level,
    props: Proplist,
    corked: bool,
    queue: Queue,
    /// The attributes asked for, and how: kept for a change of rate.
    adjust_latency: bool,
    early_requests: bool,
    configured_usec: u64,
    conv: ToSink,
    /// Whether it is read empty (an underflow said), and the bytes of
    /// silence and of sound since it last played or stopped.
    is_underrun: bool,
    underrun_for: u64,
    playing_for: u64,
    /// Drains waiting for it to play out: their tags.
    drains: Vec<u32>,
    /// What its log of a gap in its sound says: when it was last asked
    /// for bytes, when its last bytes came, the bytes asked for and not
    /// yet sent, and what those were where it last ran out while playing.
    asked: Option<Instant>,
    fed: Option<Instant>,
    owed: u64,
    ran_out: Option<RanOut>,
}

/// Where a playing stream ran out of sound: when, the bytes it had asked
/// for and not been sent, and how long before it had last asked and been
/// sent bytes.
struct RanOut {
    at: Instant,
    owed: u64,
    asked: Option<Duration>,
    fed: Option<Duration>,
}

/// A record stream (a *source output*).
struct Record {
    index: u32,
    source: usize,
    direct_on: Option<u32>,
    spec: SampleSpec,
    map: ChannelMap,
    format: FormatInfo,
    level: Level,
    props: Proplist,
    corked: bool,
    maxlength: u32,
    fragsize: u32,
    configured_usec: u64,
    adjust_latency: bool,
    early_requests: bool,
    matrix: Vec<Vec<f32>>,
    resampler: Resampler,
    /// Bytes made and not yet sent, and the counts of bytes made and sent.
    pending: Vec<u8>,
    made: i64,
    sent: i64,
}

/// A sample being uploaded.
struct Upload {
    name: String,
    spec: SampleSpec,
    map: ChannelMap,
    length: usize,
    data: Vec<u8>,
    props: Proplist,
}

/// A sample in the cache.
struct Sample {
    index: u32,
    name: String,
    spec: SampleSpec,
    map: ChannelMap,
    data: Vec<u8>,
    props: Proplist,
}

/// A sample playing (a sink input of no client): its frames, converted to
/// the sink's, and how far it has played.
struct Play {
    index: u32,
    name: String,
    spec: SampleSpec,
    map: ChannelMap,
    props: Proplist,
    frames: Vec<f32>,
    at: usize,
}

/// A client's connection.
struct Conn {
    stream: UnixStream,
    index: u32,
    version: u32,
    authorized: bool,
    props: Proplist,
    input: Vec<u8>,
    output: Vec<u8>,
    sent: usize,
    subscription: u32,
    playback: BTreeMap<u32, Playback>,
    uploads: BTreeMap<u32, Upload>,
    record: BTreeMap<u32, Record>,
    next_output: u32,
    next_record: u32,
    dead: bool,
}

impl Conn {
    fn packet(&mut self, w: &Writer) {
        frame::packet(&mut self.output, &w.data);
    }

    /// Send what is queued, as far as the socket takes it.
    fn flush(&mut self) {
        while self.sent < self.output.len() {
            match (&self.stream).write(&self.output[self.sent..]) {
                Ok(0) => {
                    self.dead = true;
                    break;
                }
                Ok(n) => self.sent += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    self.dead = true;
                    break;
                }
            }
        }
        if self.sent == self.output.len() {
            self.output.clear();
            self.sent = 0;
        } else if self.sent > 1 << 16 {
            self.output.drain(..self.sent);
            self.sent = 0;
        }
    }

    /// Stream `p` is gone with drains waiting: each fails, as PulseAudio's
    /// do.
    fn drains_fail(&mut self, p: &Playback) {
        for &tag in &p.drains {
            let mut w = Writer::command(cmd::ERROR, tag);
            w.u32(err::NOENTITY);
            self.packet(&w);
        }
    }

    fn unsent(&self) -> usize {
        self.output.len() - self.sent
    }

    fn app_name(&self) -> Option<&str> {
        self.props.get("application.name")
    }
}

/// The test interface's recording of the monitor: its file, its spec, its
/// conversion and how many frames it has written.
struct Recorder {
    file: std::fs::File,
    spec: SampleSpec,
    matrix: Vec<Vec<f32>>,
    resampler: Resampler,
    frames: u64,
}

/// The server's state.
pub struct Server {
    conns: BTreeMap<u32, Conn>,
    next_client: u32,
    next_sink_input: u32,
    next_source_output: u32,
    next_sample: u32,
    sink: Level,
    sources: [Level; 2],
    default_sink: String,
    default_source: String,
    samples: Vec<Sample>,
    plays: Vec<Play>,
    engine: Engine,
    /// The test interface's recordings of the monitor, by their files.
    recorders: BTreeMap<String, Recorder>,
    /// Subscription events to send: each its facility and type, and index.
    events: Vec<(u32, u32)>,
    cookie: u32,
    /// When the sink next mixes, while it runs.
    next_tick: Option<Instant>,
}

/// The server's options.
pub struct Options {
    /// Whether it opens the Mac's devices (a server of the tests' opens
    /// none and keeps time by the host's clock).
    pub devices: bool,
}

impl Server {
    pub fn new(options: Options) -> Server {
        let cookie = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |d| d.subsec_nanos() ^ std::process::id());
        Server {
            conns: BTreeMap::new(),
            next_client: 0,
            next_sink_input: 0,
            next_source_output: 0,
            next_sample: 0,
            sink: Level::norm(engine::CHANNELS),
            sources: [Level::norm(engine::CHANNELS), Level::norm(engine::CHANNELS)],
            default_sink: SINK.into(),
            default_source: INPUT.into(),
            samples: Vec::new(),
            plays: Vec::new(),
            engine: Engine::new(options.devices),
            recorders: BTreeMap::new(),
            events: Vec::new(),
            cookie,
            next_tick: None,
        }
    }

    // --- connections -------------------------------------------------

    fn accept(&mut self, stream: UnixStream) {
        if stream.set_nonblocking(true).is_err() {
            return;
        }
        let index = self.next_client;
        self.next_client += 1;
        self.conns.insert(
            index,
            Conn {
                stream,
                index,
                version: 0,
                authorized: false,
                props: Proplist::default(),
                input: Vec::new(),
                output: Vec::new(),
                sent: 0,
                subscription: 0,
                playback: BTreeMap::new(),
                uploads: BTreeMap::new(),
                record: BTreeMap::new(),
                next_output: 0,
                next_record: 0,
                dead: false,
            },
        );
    }

    /// Read what client `ci` sent, and serve each whole frame of it.
    fn readable(&mut self, ci: u32) {
        let Some(c) = self.conns.get_mut(&ci) else { return };
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match recv(c.stream.as_raw_fd(), &mut buf) {
                Ok(0) => {
                    c.dead = true;
                    break;
                }
                Ok(n) => c.input.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    c.dead = true;
                    break;
                }
            }
        }
        let mut input = std::mem::take(&mut c.input);
        let mut at = 0;
        loop {
            match frame::next(&input[at..]) {
                Ok(Some((f, n))) => {
                    at += n;
                    if let Err(Fail::Protocol) = self.serve(ci, f) {
                        if let Some(c) = self.conns.get_mut(&ci) {
                            c.dead = true;
                        }
                        break;
                    }
                    self.after_command();
                }
                Ok(None) => break,
                Err(frame::Broken(why)) => {
                    eprintln!("fwe-sound: client {ci}: {why}");
                    if let Some(c) = self.conns.get_mut(&ci) {
                        c.dead = true;
                    }
                    break;
                }
            }
        }
        input.drain(..at);
        if let Some(c) = self.conns.get_mut(&ci) {
            c.input = input;
        }
    }

    /// Client `ci` is gone: its streams with it.
    fn remove(&mut self, ci: u32) {
        let Some(c) = self.conns.remove(&ci) else { return };
        for p in c.playback.values() {
            self.events.push((sub::SINK_INPUT | sub::REMOVE, p.index));
        }
        for r in c.record.values() {
            self.events.push((sub::SOURCE_OUTPUT | sub::REMOVE, r.index));
        }
        if c.authorized {
            self.events.push((sub::CLIENT | sub::REMOVE, c.index));
        }
        // A stream recording only another client's stream goes with it.
        let gone: Vec<u32> = c.playback.values().map(|p| p.index).collect();
        self.kill_direct(&gone);
        self.dispatch_events();
    }

    /// The record streams recording only sink inputs `gone`: killed.
    fn kill_direct(&mut self, gone: &[u32]) {
        for c in self.conns.values_mut() {
            let dead: Vec<u32> = c
                .record
                .iter()
                .filter(|(_, r)| r.direct_on.is_some_and(|i| gone.contains(&i)))
                .map(|(&ch, _)| ch)
                .collect();
            for ch in dead {
                let r = c.record.remove(&ch).expect("listed");
                let mut w = Writer::command(cmd::RECORD_STREAM_KILLED, proto::INVALID);
                w.u32(ch);
                c.packet(&w);
                self.events.push((sub::SOURCE_OUTPUT | sub::REMOVE, r.index));
            }
        }
    }

    /// Send each queued subscription event to the clients subscribed to
    /// its facility.
    fn dispatch_events(&mut self) {
        for (event, index) in std::mem::take(&mut self.events) {
            let facility = event & 0x0f;
            for c in self.conns.values_mut() {
                if c.subscription & (1 << facility) != 0 {
                    let mut w = Writer::command(cmd::SUBSCRIBE_EVENT, proto::INVALID);
                    w.u32(event).u32(index);
                    c.packet(&w);
                }
            }
        }
    }

    /// After a command: its events sent, and each stream asked for what it
    /// misses.
    fn after_command(&mut self) {
        self.dispatch_events();
        self.request_all();
    }

    fn request_all(&mut self) {
        for c in self.conns.values_mut() {
            let mut out = Vec::new();
            for (&ch, p) in c.playback.iter_mut() {
                let m = p.queue.pop_missing();
                if m > 0 {
                    p.asked = Some(Instant::now());
                    p.owed += u64::from(m);
                    let mut w = Writer::command(cmd::REQUEST, proto::INVALID);
                    w.u32(ch).u32(m);
                    out.push(w);
                }
            }
            for w in out {
                c.packet(&w);
            }
        }
    }

    // --- frames and commands -----------------------------------------

    fn serve(&mut self, ci: u32, f: Frame) -> Result<(), Fail> {
        match f {
            Frame::Packet(payload) => {
                let mut r = Reader::new(&payload);
                let command = r.u32()?;
                let tag = r.u32()?;
                let authorized = self.conns.get(&ci).is_some_and(|c| c.authorized);
                let answer = if command == cmd::AUTH {
                    self.auth(ci, &mut r)
                } else if !authorized {
                    Err(Fail::Error(err::ACCESS))
                } else {
                    self.command(ci, command, tag, &mut r)
                };
                let w = match answer {
                    Ok(Answer::Ack) => reply(tag),
                    Ok(Answer::Reply(w)) => {
                        let mut out = reply(tag);
                        out.data.extend(w.data);
                        out
                    }
                    Ok(Answer::Later) => return Ok(()),
                    Err(Fail::Error(e)) => {
                        let mut w = Writer::command(cmd::ERROR, tag);
                        w.u32(e);
                        w
                    }
                    Err(Fail::Protocol) => {
                        eprintln!("fwe-sound: client {ci}: command {command} broke the protocol");
                        return Err(Fail::Protocol);
                    }
                };
                if let Some(c) = self.conns.get_mut(&ci) {
                    c.packet(&w);
                }
                Ok(())
            }
            Frame::Block { channel, offset, seek, data } => {
                self.block(ci, channel, offset, seek, &data);
                Ok(())
            }
        }
    }

    /// Sound from client `ci` for its stream of `channel`.
    fn block(&mut self, ci: u32, channel: u32, offset: i64, seek: u32, data: &[u8]) {
        let Some(c) = self.conns.get_mut(&ci) else { return };
        if !c.authorized {
            return;
        }
        if let Some(u) = c.uploads.get_mut(&channel) {
            let room = u.length - u.data.len();
            u.data.extend_from_slice(&data[..data.len().min(room)]);
            return;
        }
        let Some(p) = c.playback.get_mut(&channel) else { return };
        if !data.len().is_multiple_of(sample::frame_size(&p.spec)) {
            return;
        }
        p.fed = Some(Instant::now());
        p.owed = p.owed.saturating_sub(data.len() as u64);
        if seek != proto::seek::RELATIVE || offset != 0 {
            p.queue.seek(offset, seek, seek == proto::seek::RELATIVE);
        }
        if p.queue.push(data).is_err() {
            let mut w = Writer::command(cmd::OVERFLOW, proto::INVALID);
            w.u32(channel);
            c.packet(&w);
        }
    }

    fn auth(&mut self, ci: u32, r: &mut Reader) -> Result<Answer, Fail> {
        let version = r.u32()?;
        r.arbitrary()?;
        r.end()?;
        let c = self.conns.get_mut(&ci).expect("served");
        let version = version & proto::VERSION_MASK;
        if version < proto::OLDEST {
            return Err(Fail::Error(err::VERSION));
        }
        c.version = version;
        if !c.authorized {
            c.authorized = true;
            self.events.push((sub::CLIENT | sub::NEW, ci));
        }
        // No shared memory, no memfds.
        let mut w = Writer::new();
        w.u32(proto::VERSION);
        Ok(Answer::Reply(w))
    }

    fn version(&self, ci: u32) -> u32 {
        self.conns.get(&ci).map_or(proto::VERSION, |c| c.version)
    }

    fn command(&mut self, ci: u32, command: u32, tag: u32, r: &mut Reader) -> Result<Answer, Fail> {
        match command {
            cmd::SET_CLIENT_NAME => {
                let props = r.proplist()?;
                r.end()?;
                let c = self.conns.get_mut(&ci).expect("served");
                c.props.update(proto::UPDATE_REPLACE, props);
                self.events.push((sub::CLIENT | sub::CHANGE, ci));
                let mut w = Writer::new();
                w.u32(ci);
                Ok(Answer::Reply(w))
            }
            cmd::CREATE_PLAYBACK_STREAM => self.create_playback(ci, r),
            cmd::CREATE_RECORD_STREAM => self.create_record(ci, r),
            cmd::DELETE_PLAYBACK_STREAM | cmd::DELETE_RECORD_STREAM | cmd::DELETE_UPLOAD_STREAM => {
                let ch = r.u32()?;
                r.end()?;
                self.delete_stream(ci, command, ch)
            }
            cmd::EXIT => {
                r.end()?;
                Err(Fail::Error(err::ACCESS))
            }
            cmd::LOOKUP_SINK | cmd::LOOKUP_SOURCE => {
                let name = r.string()?;
                r.end()?;
                let name = name.ok_or(Fail::Error(err::INVALID))?;
                let index = if command == cmd::LOOKUP_SINK {
                    self.sink_by(proto::INVALID, Some(&name)).map(|()| 0)
                } else {
                    self.source_by(proto::INVALID, Some(&name)).map(|s| s as u32)
                }?;
                let mut w = Writer::new();
                w.u32(index);
                Ok(Answer::Reply(w))
            }
            cmd::DRAIN_PLAYBACK_STREAM => {
                let ch = r.u32()?;
                r.end()?;
                let p = self.playback(ci, ch)?;
                p.queue.prebuf_disable();
                if p.queue.readable() {
                    p.drains.push(tag);
                    Ok(Answer::Later)
                } else {
                    Ok(Answer::Ack)
                }
            }
            cmd::STAT => {
                r.end()?;
                let cached: usize = self.samples.iter().map(|s| s.data.len()).sum();
                let mut w = Writer::new();
                w.u32(0).u32(0).u32(0).u32(0).u32(cached as u32);
                Ok(Answer::Reply(w))
            }
            cmd::GET_PLAYBACK_LATENCY => {
                let ch = r.u32()?;
                let local = r.timeval()?;
                r.end()?;
                let version = self.version(ci);
                let sink_running = self.engine_running();
                let latency = self.engine.latency_usec();
                let p = self.playback(ci, ch)?;
                let rendered = (p.conv.ready.len() / engine::CHANNELS) as u64 * 1_000_000
                    / u64::from(engine::RATE);
                let mut w = Writer::new();
                w.usec(latency + rendered).usec(0);
                w.bool(p.playing_for > 0 && sink_running && !p.corked);
                w.timeval(local).timeval(Timeval::now());
                w.i64(p.queue.write_index()).i64(p.queue.read_index());
                if version >= 13 {
                    w.u64(p.underrun_for).u64(p.playing_for);
                }
                Ok(Answer::Reply(w))
            }
            cmd::GET_RECORD_LATENCY => {
                let ch = r.u32()?;
                let local = r.timeval()?;
                r.end()?;
                let latency = self.engine.latency_usec();
                let c = self.conns.get(&ci).expect("served");
                let rec = c.record.get(&ch).ok_or(Fail::Error(err::NOENTITY))?;
                let monitor = if rec.source == 0 { latency } else { 0 };
                let unsent = sample::bytes_to_usec(c.unsent() as u64, &rec.spec);
                let mut w = Writer::new();
                w.usec(monitor).usec(unsent).bool(!rec.corked);
                w.timeval(local).timeval(Timeval::now());
                w.i64(rec.made).i64(rec.sent);
                Ok(Answer::Reply(w))
            }
            cmd::CREATE_UPLOAD_STREAM => self.create_upload(ci, r),
            cmd::FINISH_UPLOAD_STREAM => {
                let ch = r.u32()?;
                r.end()?;
                self.finish_upload(ci, ch)
            }
            cmd::PLAY_SAMPLE => self.play_sample(ci, r),
            cmd::REMOVE_SAMPLE => {
                let name = r.string()?.ok_or(Fail::Error(err::INVALID))?;
                r.end()?;
                let i = self
                    .samples
                    .iter()
                    .position(|s| s.name == name)
                    .ok_or(Fail::Error(err::NOENTITY))?;
                let s = self.samples.remove(i);
                self.events.push((sub::SAMPLE_CACHE | sub::REMOVE, s.index));
                Ok(Answer::Ack)
            }
            cmd::GET_SERVER_INFO => {
                r.end()?;
                Ok(Answer::Reply(self.server_info(ci)))
            }
            cmd::GET_SINK_INFO
            | cmd::GET_SOURCE_INFO
            | cmd::GET_MODULE_INFO
            | cmd::GET_CLIENT_INFO
            | cmd::GET_SINK_INPUT_INFO
            | cmd::GET_SOURCE_OUTPUT_INFO
            | cmd::GET_SAMPLE_INFO
            | cmd::GET_CARD_INFO => self.get_info(ci, command, r),
            cmd::GET_SINK_INFO_LIST
            | cmd::GET_SOURCE_INFO_LIST
            | cmd::GET_MODULE_INFO_LIST
            | cmd::GET_CLIENT_INFO_LIST
            | cmd::GET_SINK_INPUT_INFO_LIST
            | cmd::GET_SOURCE_OUTPUT_INFO_LIST
            | cmd::GET_SAMPLE_INFO_LIST
            | cmd::GET_CARD_INFO_LIST => {
                r.end()?;
                Ok(Answer::Reply(self.info_list(ci, command)))
            }
            cmd::SUBSCRIBE => {
                let mask = r.u32()?;
                r.end()?;
                if mask & !sub::MASK_ALL != 0 {
                    return Err(Fail::Error(err::INVALID));
                }
                self.conns.get_mut(&ci).expect("served").subscription = mask;
                Ok(Answer::Ack)
            }
            cmd::SET_SINK_VOLUME
            | cmd::SET_SOURCE_VOLUME
            | cmd::SET_SINK_INPUT_VOLUME
            | cmd::SET_SOURCE_OUTPUT_VOLUME => {
                let index = r.u32()?;
                let name = if matches!(command, cmd::SET_SINK_VOLUME | cmd::SET_SOURCE_VOLUME) {
                    r.string()?
                } else {
                    None
                };
                let volume = r.cvolume()?;
                r.end()?;
                self.set_level(command, index, name.as_deref(), |l, ch| l.set(volume.clone(), ch))
            }
            cmd::SET_SINK_MUTE
            | cmd::SET_SOURCE_MUTE
            | cmd::SET_SINK_INPUT_MUTE
            | cmd::SET_SOURCE_OUTPUT_MUTE => {
                let index = r.u32()?;
                let name = if matches!(command, cmd::SET_SINK_MUTE | cmd::SET_SOURCE_MUTE) {
                    r.string()?
                } else {
                    None
                };
                let mute = r.bool()?;
                r.end()?;
                self.set_level(command, index, name.as_deref(), |l, _| {
                    l.muted = mute;
                    Ok(())
                })
            }
            cmd::CORK_PLAYBACK_STREAM => {
                let ch = r.u32()?;
                let cork = r.bool()?;
                r.end()?;
                let p = self.playback(ci, ch)?;
                let changed = p.corked != cork;
                p.corked = cork;
                if cork {
                    p.is_underrun = true;
                } else if p.drains.is_empty() {
                    p.queue.prebuf_force();
                }
                let index = p.index;
                if changed {
                    self.events.push((sub::SINK_INPUT | sub::CHANGE, index));
                }
                Ok(Answer::Ack)
            }
            cmd::FLUSH_PLAYBACK_STREAM
            | cmd::TRIGGER_PLAYBACK_STREAM
            | cmd::PREBUF_PLAYBACK_STREAM => {
                let ch = r.u32()?;
                r.end()?;
                let p = self.playback(ci, ch)?;
                match command {
                    cmd::FLUSH_PLAYBACK_STREAM => p.queue.flush_write(),
                    cmd::TRIGGER_PLAYBACK_STREAM => p.queue.prebuf_disable(),
                    _ => p.queue.prebuf_force(),
                }
                Ok(Answer::Ack)
            }
            cmd::CORK_RECORD_STREAM => {
                let ch = r.u32()?;
                let cork = r.bool()?;
                r.end()?;
                let rec = self.record(ci, ch)?;
                let changed = rec.corked != cork;
                rec.corked = cork;
                let index = rec.index;
                if changed {
                    self.events.push((sub::SOURCE_OUTPUT | sub::CHANGE, index));
                }
                Ok(Answer::Ack)
            }
            cmd::FLUSH_RECORD_STREAM => {
                let ch = r.u32()?;
                r.end()?;
                let rec = self.record(ci, ch)?;
                rec.sent += rec.pending.len() as i64;
                rec.pending.clear();
                Ok(Answer::Ack)
            }
            cmd::SET_DEFAULT_SINK | cmd::SET_DEFAULT_SOURCE => {
                let name = r.string()?;
                r.end()?;
                if command == cmd::SET_DEFAULT_SINK {
                    if name.as_deref() != Some("@NONE@") {
                        self.sink_by(proto::INVALID, name.as_deref())?;
                    }
                } else if name.as_deref() == Some("@NONE@") {
                    self.default_source = INPUT.into();
                } else {
                    let s = self.source_by(proto::INVALID, name.as_deref())?;
                    self.default_source = SOURCE_NAMES[s].into();
                }
                self.events.push((sub::SERVER | sub::CHANGE, proto::INVALID));
                Ok(Answer::Ack)
            }
            cmd::SET_PLAYBACK_STREAM_NAME | cmd::SET_RECORD_STREAM_NAME => {
                let ch = r.u32()?;
                let name = r.string()?.ok_or(Fail::Error(err::INVALID))?;
                r.end()?;
                let (props, event) = if command == cmd::SET_PLAYBACK_STREAM_NAME {
                    let p = self.playback(ci, ch)?;
                    (&mut p.props, (sub::SINK_INPUT | sub::CHANGE, p.index))
                } else {
                    let rec = self.record(ci, ch)?;
                    (&mut rec.props, (sub::SOURCE_OUTPUT | sub::CHANGE, rec.index))
                };
                props.set("media.name", &name);
                self.events.push(event);
                Ok(Answer::Ack)
            }
            cmd::KILL_CLIENT | cmd::KILL_SINK_INPUT | cmd::KILL_SOURCE_OUTPUT => {
                let index = r.u32()?;
                r.end()?;
                self.kill(command, index)?;
                Ok(Answer::Ack)
            }
            cmd::UPDATE_CLIENT_PROPLIST
            | cmd::UPDATE_PLAYBACK_STREAM_PROPLIST
            | cmd::UPDATE_RECORD_STREAM_PROPLIST => {
                let ch = if command == cmd::UPDATE_CLIENT_PROPLIST { 0 } else { r.u32()? };
                let mode = r.u32()?;
                let update = r.proplist()?;
                r.end()?;
                if !matches!(mode, proto::UPDATE_SET | proto::UPDATE_MERGE | proto::UPDATE_REPLACE)
                {
                    return Err(Fail::Error(err::INVALID));
                }
                let (props, event) = self.proplist_of(ci, command, ch)?;
                props.update(mode, update);
                self.events.push(event);
                Ok(Answer::Ack)
            }
            cmd::REMOVE_CLIENT_PROPLIST
            | cmd::REMOVE_PLAYBACK_STREAM_PROPLIST
            | cmd::REMOVE_RECORD_STREAM_PROPLIST => {
                let ch = if command == cmd::REMOVE_CLIENT_PROPLIST { 0 } else { r.u32()? };
                let mut keys = Vec::new();
                while let Some(k) = r.string()? {
                    keys.push(k);
                }
                r.end()?;
                let (props, event) = self.proplist_of(ci, command, ch)?;
                let before = props.0.len();
                for k in keys {
                    props.0.remove(&k);
                }
                if props.0.len() != before {
                    self.events.push(event);
                }
                Ok(Answer::Ack)
            }
            cmd::SET_PLAYBACK_STREAM_BUFFER_ATTR => {
                let ch = r.u32()?;
                let req = Attr {
                    maxlength: r.u32()?,
                    tlength: r.u32()?,
                    prebuf: r.u32()?,
                    minreq: r.u32()?,
                };
                let version = self.version(ci);
                let adjust = if version >= 13 { r.bool()? } else { false };
                let early = if version >= 14 { r.bool()? } else { false };
                r.end()?;
                let p = self.playback(ci, ch)?;
                p.adjust_latency = adjust;
                p.early_requests = early;
                let (attr, configured) = playback_attr(req, &p.spec, adjust, early);
                p.queue.apply(attr);
                p.configured_usec = configured;
                let a = p.queue.attr();
                let mut w = Writer::new();
                w.u32(a.maxlength).u32(a.tlength).u32(a.prebuf).u32(a.minreq);
                if version >= 13 {
                    w.usec(configured);
                }
                Ok(Answer::Reply(w))
            }
            cmd::SET_RECORD_STREAM_BUFFER_ATTR => {
                let ch = r.u32()?;
                let maxlength = r.u32()?;
                let fragsize = r.u32()?;
                let version = self.version(ci);
                let adjust = if version >= 13 { r.bool()? } else { false };
                let early = if version >= 14 { r.bool()? } else { false };
                r.end()?;
                let rec = self.record(ci, ch)?;
                rec.adjust_latency = adjust;
                rec.early_requests = early;
                let (m, f, configured) = record_attr(maxlength, fragsize, &rec.spec, adjust, early);
                rec.maxlength = m;
                rec.fragsize = f;
                rec.configured_usec = configured;
                let mut w = Writer::new();
                w.u32(m).u32(f);
                if version >= 13 {
                    w.usec(configured);
                }
                Ok(Answer::Reply(w))
            }
            cmd::UPDATE_PLAYBACK_STREAM_SAMPLE_RATE | cmd::UPDATE_RECORD_STREAM_SAMPLE_RATE => {
                let ch = r.u32()?;
                let rate = r.u32()?;
                r.end()?;
                if !(1..=proto::RATE_MAX).contains(&rate) {
                    return Err(Fail::Error(err::INVALID));
                }
                if command == cmd::UPDATE_PLAYBACK_STREAM_SAMPLE_RATE {
                    let p = self.playback(ci, ch)?;
                    p.spec.rate = rate;
                    p.conv.resampler.set_rates(rate, engine::RATE);
                } else {
                    let rec = self.record(ci, ch)?;
                    rec.spec.rate = rate;
                    rec.resampler.set_rates(engine::RATE, rate);
                }
                Ok(Answer::Ack)
            }
            cmd::MOVE_SINK_INPUT | cmd::MOVE_SOURCE_OUTPUT => {
                let index = r.u32()?;
                let device = r.u32()?;
                let name = r.string()?;
                r.end()?;
                if index == proto::INVALID || (device == proto::INVALID) == name.is_none() {
                    return Err(Fail::Error(err::INVALID));
                }
                if command == cmd::MOVE_SINK_INPUT {
                    self.sink_by(device, name.as_deref())?;
                    let exists =
                        self.conns.values().any(|c| c.playback.values().any(|p| p.index == index))
                            || self.plays.iter().any(|p| p.index == index);
                    if !exists {
                        return Err(Fail::Error(err::NOENTITY));
                    }
                } else {
                    let source = self.source_by(device, name.as_deref())?;
                    let rec = self
                        .conns
                        .values_mut()
                        .flat_map(|c| c.record.values_mut())
                        .find(|r| r.index == index)
                        .ok_or(Fail::Error(err::NOENTITY))?;
                    rec.source = source;
                    self.events.push((sub::SOURCE_OUTPUT | sub::CHANGE, index));
                }
                Ok(Answer::Ack)
            }
            cmd::SUSPEND_SINK | cmd::SUSPEND_SOURCE => {
                let index = r.u32()?;
                let name = r.string()?;
                let _suspend = r.bool()?;
                r.end()?;
                if (index == proto::INVALID) == name.is_none() {
                    return Err(Fail::Error(err::INVALID));
                }
                // Every sink or source ("" for all of them), or the one named:
                // the devices open and close as streams need them, so a
                // suspension changes nothing.
                if name.as_deref() != Some("") {
                    if command == cmd::SUSPEND_SINK {
                        self.sink_by(index, name.as_deref())?;
                    } else {
                        self.source_by(index, name.as_deref())?;
                    }
                }
                Ok(Answer::Ack)
            }
            cmd::EXTENSION => {
                let index = r.u32()?;
                let name = r.string()?;
                if (index == proto::INVALID) == name.is_none() {
                    return Err(Fail::Error(err::INVALID));
                }
                // No modules, so no extensions; what follows is the
                // extension's own, not read.
                Err(Fail::Error(err::NOEXTENSION))
            }
            cmd::ADD_AUTOLOAD
            | cmd::REMOVE_AUTOLOAD
            | cmd::GET_AUTOLOAD_INFO
            | cmd::GET_AUTOLOAD_INFO_LIST => Err(Fail::Error(err::OBSOLETE)),
            cmd::SET_CARD_PROFILE
            | cmd::SET_SINK_PORT
            | cmd::SET_SOURCE_PORT
            | cmd::SET_PORT_LATENCY_OFFSET
            | cmd::UNLOAD_MODULE
            | cmd::SEND_OBJECT_MESSAGE => Err(Fail::Error(err::NOENTITY)),
            _ => Err(Fail::Error(err::NOTSUPPORTED)),
        }
    }

    // --- lookups -----------------------------------------------------

    /// The sink by index or name (the only one: `fwe`).
    fn sink_by(&self, index: u32, name: Option<&str>) -> Result<(), Fail> {
        if index != proto::INVALID && name.is_some() {
            return Err(Fail::Error(err::INVALID));
        }
        let ok = match name {
            Some(n) => n == SINK || n == "@DEFAULT_SINK@" || n == self.default_sink,
            None => index == proto::INVALID || index == 0,
        };
        if ok { Ok(()) } else { Err(Fail::Error(err::NOENTITY)) }
    }

    /// A source by index or name: the monitor (0, also by the sink's name)
    /// or the input (1); neither given, the default.
    fn source_by(&self, index: u32, name: Option<&str>) -> Result<usize, Fail> {
        if index != proto::INVALID && name.is_some() {
            return Err(Fail::Error(err::INVALID));
        }
        let default = SOURCE_NAMES.iter().position(|&n| n == self.default_source).unwrap_or(1);
        match name {
            Some(MONITOR) | Some("@DEFAULT_MONITOR@") | Some(SINK) => Ok(0),
            Some(INPUT) => Ok(1),
            Some("@DEFAULT_SOURCE@") => Ok(default),
            Some(_) => Err(Fail::Error(err::NOENTITY)),
            None if index == proto::INVALID => Ok(default),
            None if index < 2 => Ok(index as usize),
            None => Err(Fail::Error(err::NOENTITY)),
        }
    }

    fn playback(&mut self, ci: u32, ch: u32) -> Result<&mut Playback, Fail> {
        self.conns
            .get_mut(&ci)
            .and_then(|c| c.playback.get_mut(&ch))
            .ok_or(Fail::Error(err::NOENTITY))
    }

    fn record(&mut self, ci: u32, ch: u32) -> Result<&mut Record, Fail> {
        self.conns
            .get_mut(&ci)
            .and_then(|c| c.record.get_mut(&ch))
            .ok_or(Fail::Error(err::NOENTITY))
    }

    /// The property list command `command` changes, and the event its
    /// change makes.
    fn proplist_of(
        &mut self,
        ci: u32,
        command: u32,
        ch: u32,
    ) -> Result<(&mut Proplist, (u32, u32)), Fail> {
        match command {
            cmd::UPDATE_PLAYBACK_STREAM_PROPLIST | cmd::REMOVE_PLAYBACK_STREAM_PROPLIST => {
                let p = self.playback(ci, ch)?;
                Ok((&mut p.props, (sub::SINK_INPUT | sub::CHANGE, p.index)))
            }
            cmd::UPDATE_RECORD_STREAM_PROPLIST | cmd::REMOVE_RECORD_STREAM_PROPLIST => {
                let r = self.record(ci, ch)?;
                Ok((&mut r.props, (sub::SOURCE_OUTPUT | sub::CHANGE, r.index)))
            }
            _ => {
                let c = self.conns.get_mut(&ci).expect("served");
                Ok((&mut c.props, (sub::CLIENT | sub::CHANGE, ci)))
            }
        }
    }

    /// Change the level of what command `command` names (by `index`, or
    /// for a sink or source by `name`) with `change`.
    fn set_level(
        &mut self,
        command: u32,
        index: u32,
        name: Option<&str>,
        change: impl FnOnce(&mut Level, usize) -> Result<(), Fail>,
    ) -> Result<Answer, Fail> {
        match command {
            cmd::SET_SINK_VOLUME | cmd::SET_SINK_MUTE => {
                if (index == proto::INVALID) == name.is_none() {
                    return Err(Fail::Error(err::INVALID));
                }
                self.sink_by(index, name)?;
                change(&mut self.sink, engine::CHANNELS)?;
                self.events.push((sub::SINK | sub::CHANGE, 0));
            }
            cmd::SET_SOURCE_VOLUME | cmd::SET_SOURCE_MUTE => {
                if (index == proto::INVALID) == name.is_none() {
                    return Err(Fail::Error(err::INVALID));
                }
                let s = self.source_by(index, name)?;
                change(&mut self.sources[s], engine::CHANNELS)?;
                self.events.push((sub::SOURCE | sub::CHANGE, s as u32));
            }
            cmd::SET_SINK_INPUT_VOLUME | cmd::SET_SINK_INPUT_MUTE => {
                let p = self
                    .conns
                    .values_mut()
                    .flat_map(|c| c.playback.values_mut())
                    .find(|p| p.index == index)
                    .ok_or(Fail::Error(err::NOENTITY))?;
                let channels = usize::from(p.spec.channels);
                change(&mut p.level, channels)?;
                self.events.push((sub::SINK_INPUT | sub::CHANGE, index));
            }
            _ => {
                let r = self
                    .conns
                    .values_mut()
                    .flat_map(|c| c.record.values_mut())
                    .find(|r| r.index == index)
                    .ok_or(Fail::Error(err::NOENTITY))?;
                let channels = usize::from(r.spec.channels);
                change(&mut r.level, channels)?;
                self.events.push((sub::SOURCE_OUTPUT | sub::CHANGE, index));
            }
        }
        Ok(Answer::Ack)
    }

    /// Kill a client, a sink input or a source output.
    fn kill(&mut self, command: u32, index: u32) -> Result<(), Fail> {
        match command {
            cmd::KILL_CLIENT => {
                let c = self.conns.get_mut(&index).ok_or(Fail::Error(err::NOENTITY))?;
                c.dead = true;
            }
            cmd::KILL_SINK_INPUT => {
                if let Some(i) = self.plays.iter().position(|p| p.index == index) {
                    self.plays.remove(i);
                } else {
                    let (c, ch) = self
                        .conns
                        .values_mut()
                        .find_map(|c| {
                            let ch = c.playback.iter().find(|(_, p)| p.index == index)?.0;
                            Some((c.index, *ch))
                        })
                        .ok_or(Fail::Error(err::NOENTITY))?;
                    let c = self.conns.get_mut(&c).expect("found");
                    let p = c.playback.remove(&ch).expect("found");
                    c.drains_fail(&p);
                    let mut w = Writer::command(cmd::PLAYBACK_STREAM_KILLED, proto::INVALID);
                    w.u32(ch);
                    c.packet(&w);
                }
                self.events.push((sub::SINK_INPUT | sub::REMOVE, index));
                self.kill_direct(&[index]);
            }
            _ => {
                let (c, ch) = self
                    .conns
                    .values()
                    .find_map(|c| {
                        let ch = c.record.iter().find(|(_, r)| r.index == index)?.0;
                        Some((c.index, *ch))
                    })
                    .ok_or(Fail::Error(err::NOENTITY))?;
                let c = self.conns.get_mut(&c).expect("found");
                c.record.remove(&ch);
                let mut w = Writer::command(cmd::RECORD_STREAM_KILLED, proto::INVALID);
                w.u32(ch);
                c.packet(&w);
                self.events.push((sub::SOURCE_OUTPUT | sub::REMOVE, index));
            }
        }
        Ok(())
    }

    // --- streams -------------------------------------------------------

    /// The flags of a stream's request after its channel map: no remap, no
    /// remix, fix format, fix rate, fix channels, no move, variable rate.
    fn flags(r: &mut Reader) -> Result<[bool; 7], Fail> {
        let mut f = [false; 7];
        for b in &mut f {
            *b = r.bool()?;
        }
        Ok(f)
    }

    /// A stream's spec and map: those asked for, or, given formats, the
    /// first PCM one's; each of format, rate and channels the sink's where
    /// its flag asks.
    fn stream_spec(
        ss: SampleSpec,
        map: ChannelMap,
        formats: &[FormatInfo],
        fix: [bool; 3],
    ) -> Result<(SampleSpec, ChannelMap), Fail> {
        let (mut ss, mut map) = if formats.is_empty() {
            if !sample::spec_valid(&ss)
                || !sample::map_valid(&map)
                || map.0.len() != usize::from(ss.channels)
            {
                return Err(Fail::Error(err::INVALID));
            }
            (ss, map)
        } else {
            let fallback = (sink_spec(), sink_map());
            formats
                .iter()
                .find_map(|f| sample::spec_of_format(f, (&fallback.0, &fallback.1)))
                .ok_or(Fail::Error(err::NOTSUPPORTED))?
        };
        let sink = sink_spec();
        if fix[0] {
            ss.format = sink.format;
        }
        if fix[1] {
            ss.rate = sink.rate;
        }
        if fix[2] {
            ss.channels = sink.channels;
            map = sink_map();
        }
        Ok((ss, map))
    }

    fn create_playback(&mut self, ci: u32, r: &mut Reader) -> Result<Answer, Fail> {
        let version = self.version(ci);
        let ss = r.sample_spec()?;
        let map = r.channel_map()?;
        let sink_index = r.u32()?;
        let sink_name = r.string()?;
        let maxlength = r.u32()?;
        let corked = r.bool()?;
        let tlength = r.u32()?;
        let prebuf = r.u32()?;
        let minreq = r.u32()?;
        // (A stream of a sync group plays as any other, on its own.)
        let _syncid = r.u32()?;
        let volume = r.cvolume()?;
        let flags = Self::flags(r)?;
        let muted = r.bool()?;
        let adjust_latency = r.bool()?;
        let mut props = r.proplist()?;
        let (mut volume_set, mut early_requests, mut muted_set) = (true, false, muted);
        if version >= 14 {
            volume_set = r.bool()?;
            early_requests = r.bool()?;
        }
        if version >= 15 {
            muted_set = r.bool()?;
            let _dont_inhibit_auto_suspend = r.bool()?;
            let _fail_on_suspend = r.bool()?;
        }
        if version >= 17 {
            let _relative_volume = r.bool()?;
        }
        if version >= 18 {
            let _passthrough = r.bool()?;
        }
        let mut formats = Vec::new();
        if version >= 21 {
            for _ in 0..r.u8()? {
                formats.push(r.format_info()?);
            }
        }
        r.end()?;
        self.sink_by(sink_index, sink_name.as_deref())?;
        if volume.0.iter().any(|&v| v > proto::VOLUME_MAX)
            || (formats.is_empty() && volume.0.len() != usize::from(ss.channels))
        {
            return Err(Fail::Error(err::INVALID));
        }
        let (ss, map) = Self::stream_spec(ss, map, &formats, [flags[2], flags[3], flags[4]])?;
        let channels = usize::from(ss.channels);
        let mut level = Level::norm(channels);
        if volume_set && level.set(volume, channels).is_err() {
            level = Level::norm(channels);
        }
        level.muted = muted_set && muted;
        let req = Attr { maxlength, tlength, prebuf, minreq };
        let (attr, configured_usec) = playback_attr(req, &ss, adjust_latency, early_requests);
        let silence = silence_frame(&ss);
        let mut queue = Queue::new(sample::frame_size(&ss), silence, attr);
        let missing = queue.pop_missing();
        let a = queue.attr();
        let index = self.next_sink_input;
        self.next_sink_input += 1;
        let format = sample::format_of(&ss, &map);
        let c = self.conns.get_mut(&ci).expect("served");
        merge_client_props(&mut props, &c.props);
        let ch = c.next_output;
        c.next_output += 1;
        let p = Playback {
            index,
            spec: ss,
            map: map.clone(),
            format: format.clone(),
            level,
            props,
            corked,
            queue,
            adjust_latency,
            early_requests,
            configured_usec,
            conv: ToSink::new(&ss, &map),
            is_underrun: true,
            underrun_for: u64::MAX,
            playing_for: 0,
            drains: Vec::new(),
            asked: Some(Instant::now()),
            fed: None,
            owed: u64::from(missing),
            ran_out: None,
        };
        c.playback.insert(ch, p);
        self.events.push((sub::SINK_INPUT | sub::NEW, index));
        let mut w = Writer::new();
        w.u32(ch).u32(index).u32(missing);
        w.u32(a.maxlength).u32(a.tlength).u32(a.prebuf).u32(a.minreq);
        w.sample_spec(&ss).channel_map(&map).u32(0).string(Some(SINK)).bool(false);
        w.usec(configured_usec);
        if version >= 21 {
            w.format_info(&format);
        }
        Ok(Answer::Reply(w))
    }

    fn create_record(&mut self, ci: u32, r: &mut Reader) -> Result<Answer, Fail> {
        let version = self.version(ci);
        let ss = r.sample_spec()?;
        let map = r.channel_map()?;
        let source_index = r.u32()?;
        let source_name = r.string()?;
        let maxlength = r.u32()?;
        let corked = r.bool()?;
        let fragsize = r.u32()?;
        let flags = Self::flags(r)?;
        let peak_detect = r.bool()?;
        let adjust_latency = r.bool()?;
        let mut props = r.proplist()?;
        let direct_on = r.u32()?;
        let early_requests = if version >= 14 { r.bool()? } else { false };
        if version >= 15 {
            let _dont_inhibit_auto_suspend = r.bool()?;
            let _fail_on_suspend = r.bool()?;
        }
        let mut formats = Vec::new();
        let mut volume = None;
        let mut muted = false;
        if version >= 22 {
            for _ in 0..r.u8()? {
                formats.push(r.format_info()?);
            }
            let v = r.cvolume()?;
            muted = r.bool()?;
            let volume_set = r.bool()?;
            let muted_set = r.bool()?;
            let _relative_volume = r.bool()?;
            let _passthrough = r.bool()?;
            muted &= muted_set;
            if volume_set {
                volume = Some(v);
            }
        }
        r.end()?;
        let source = self.source_by(source_index, source_name.as_deref())?;
        let direct_on = (direct_on != proto::INVALID).then_some(direct_on);
        if let Some(i) = direct_on {
            let exists = self.conns.values().any(|c| c.playback.values().any(|p| p.index == i));
            if !exists {
                return Err(Fail::Error(err::NOENTITY));
            }
        }
        let (ss, map) = Self::stream_spec(ss, map, &formats, [flags[2], flags[3], flags[4]])?;
        let channels = usize::from(ss.channels);
        let mut level = Level::norm(channels);
        if let Some(v) = volume
            && level.set(v, channels).is_err()
        {
            level = Level::norm(channels);
        }
        level.muted = muted;
        let (maxlength, fragsize, configured_usec) =
            record_attr(maxlength, fragsize, &ss, adjust_latency, early_requests);
        let index = self.next_source_output;
        self.next_source_output += 1;
        let format = sample::format_of(&ss, &map);
        let resampler = if peak_detect {
            Resampler::peaks(channels, engine::RATE, ss.rate)
        } else {
            Resampler::new(channels, engine::RATE, ss.rate)
        };
        let c = self.conns.get_mut(&ci).expect("served");
        merge_client_props(&mut props, &c.props);
        let ch = c.next_record;
        c.next_record += 1;
        let rec = Record {
            index,
            source,
            direct_on,
            spec: ss,
            map: map.clone(),
            format: format.clone(),
            level,
            props,
            corked,
            maxlength,
            fragsize,
            configured_usec,
            adjust_latency,
            early_requests,
            matrix: sample::remix_matrix(&sink_map(), &map),
            resampler,
            pending: Vec::new(),
            made: 0,
            sent: 0,
        };
        c.record.insert(ch, rec);
        self.events.push((sub::SOURCE_OUTPUT | sub::NEW, index));
        let mut w = Writer::new();
        w.u32(ch).u32(index).u32(maxlength).u32(fragsize);
        w.sample_spec(&ss).channel_map(&map).u32(source as u32);
        w.string(Some(SOURCE_NAMES[source])).bool(false).usec(configured_usec);
        if version >= 22 {
            w.format_info(&format);
        }
        Ok(Answer::Reply(w))
    }

    fn delete_stream(&mut self, ci: u32, command: u32, ch: u32) -> Result<Answer, Fail> {
        let c = self.conns.get_mut(&ci).expect("served");
        match command {
            cmd::DELETE_PLAYBACK_STREAM => {
                let p = c.playback.remove(&ch).ok_or(Fail::Error(err::NOENTITY))?;
                c.drains_fail(&p);
                self.events.push((sub::SINK_INPUT | sub::REMOVE, p.index));
                self.kill_direct(&[p.index]);
            }
            cmd::DELETE_RECORD_STREAM => {
                let r = c.record.remove(&ch).ok_or(Fail::Error(err::NOENTITY))?;
                self.events.push((sub::SOURCE_OUTPUT | sub::REMOVE, r.index));
            }
            _ => {
                c.uploads.remove(&ch).ok_or(Fail::Error(err::NOENTITY))?;
            }
        }
        Ok(Answer::Ack)
    }

    fn create_upload(&mut self, ci: u32, r: &mut Reader) -> Result<Answer, Fail> {
        let name = r.string()?;
        let ss = r.sample_spec()?;
        let map = r.channel_map()?;
        let length = r.u32()?;
        let props = r.proplist()?;
        r.end()?;
        if !sample::spec_valid(&ss)
            || !sample::map_valid(&map)
            || map.0.len() != usize::from(ss.channels)
        {
            return Err(Fail::Error(err::INVALID));
        }
        if length == 0 || !(length as usize).is_multiple_of(sample::frame_size(&ss)) {
            return Err(Fail::Error(err::INVALID));
        }
        if length as usize > frame::MAX_PAYLOAD {
            return Err(Fail::Error(err::TOOLARGE));
        }
        let name = name
            .or_else(|| props.get("event.id").map(str::to_string))
            .or_else(|| props.get("media.name").map(str::to_string))
            .filter(|n| !n.is_empty())
            .ok_or(Fail::Error(err::INVALID))?;
        let c = self.conns.get_mut(&ci).expect("served");
        let ch = c.next_output;
        c.next_output += 1;
        c.uploads.insert(
            ch,
            Upload { name, spec: ss, map, length: length as usize, data: Vec::new(), props },
        );
        let mut w = Writer::new();
        w.u32(ch).u32(length);
        Ok(Answer::Reply(w))
    }

    fn finish_upload(&mut self, ci: u32, ch: u32) -> Result<Answer, Fail> {
        let c = self.conns.get_mut(&ci).expect("served");
        let u = c.uploads.remove(&ch).ok_or(Fail::Error(err::NOENTITY))?;
        if u.data.is_empty() {
            return Err(Fail::Error(err::TOOLARGE));
        }
        let mut data = u.data;
        let fs = sample::frame_size(&u.spec);
        data.truncate(data.len() / fs * fs);
        let (index, kind) = match self.samples.iter_mut().find(|s| s.name == u.name) {
            Some(s) => {
                (s.spec, s.map, s.data, s.props) = (u.spec, u.map, data, u.props);
                (s.index, sub::CHANGE)
            }
            None => {
                let index = self.next_sample;
                self.next_sample += 1;
                self.samples.push(Sample {
                    index,
                    name: u.name,
                    spec: u.spec,
                    map: u.map,
                    data,
                    props: u.props,
                });
                (index, sub::NEW)
            }
        };
        self.events.push((sub::SAMPLE_CACHE | kind, index));
        Ok(Answer::Ack)
    }

    fn play_sample(&mut self, ci: u32, r: &mut Reader) -> Result<Answer, Fail> {
        let sink_index = r.u32()?;
        let sink_name = r.string()?;
        let volume = r.u32()?;
        let name = r.string()?.ok_or(Fail::Error(err::INVALID))?;
        let mut props = r.proplist()?;
        r.end()?;
        self.sink_by(sink_index, sink_name.as_deref())?;
        let s = self.samples.iter().find(|s| s.name == name).ok_or(Fail::Error(err::NOENTITY))?;
        let gain = if volume == proto::INVALID { 1.0 } else { sample::volume_linear(volume) };
        let mut decoded = Vec::new();
        sample::decode(s.spec.format, &s.data, &mut decoded);
        decoded.iter_mut().for_each(|x| *x *= gain);
        let stereo = engine::remix(&decoded, &sample::remix_matrix(&s.map, &sink_map()));
        let mut frames = Vec::new();
        let mut rs = Resampler::new(engine::CHANNELS, s.spec.rate, engine::RATE);
        rs.process(&stereo, &mut frames);
        // The converter's tail, flushed with silence.
        let tail = rs.needed(1).max(1) + 64;
        rs.process(&vec![0.0; tail * engine::CHANNELS], &mut frames);
        let (spec, map) = (s.spec, s.map.clone());
        if let Some(c) = self.conns.get(&ci) {
            merge_client_props(&mut props, &c.props);
        }
        props.set("media.name", &name);
        let index = self.next_sink_input;
        self.next_sink_input += 1;
        self.plays.push(Play { index, name, spec, map, props, frames, at: 0 });
        self.events.push((sub::SINK_INPUT | sub::NEW, index));
        let mut w = Writer::new();
        w.u32(index);
        Ok(Answer::Reply(w))
    }

    // --- information ---------------------------------------------------

    fn server_info(&self, ci: u32) -> Writer {
        let mut w = Writer::new();
        w.string(Some("PulseAudio (on fwe)")).string(Some("17.0"));
        w.string(Some(&user_name())).string(Some(&host_name()));
        w.sample_spec(&sink_spec()).string(Some(&self.default_sink));
        w.string(Some(&self.default_source)).u32(self.cookie);
        if self.version(ci) >= 15 {
            w.channel_map(&sink_map());
        }
        w
    }

    fn engine_running(&self) -> bool {
        self.next_tick.is_some()
    }

    fn state(&self) -> u32 {
        if self.engine_running() { proto::STATE_RUNNING } else { proto::STATE_IDLE }
    }

    fn sink_info(&self, w: &mut Writer, v: u32) {
        let mut props = Proplist::default();
        props.set("device.description", "The Mac's sound output");
        props.set("device.class", "sound");
        props.set("device.api", "coreaudio");
        props.set("device.icon_name", "audio-card");
        let latency = self.engine.latency_usec();
        w.u32(0).string(Some(SINK)).string(props.get("device.description"));
        w.sample_spec(&sink_spec()).channel_map(&sink_map()).u32(proto::INVALID);
        w.cvolume(&self.sink.volume).bool(self.sink.muted).u32(0).string(Some(MONITOR));
        w.usec(latency).string(Some("fwe-sound")).u32(proto::DEVICE_FLAGS);
        w.proplist(&props).usec(SINK_LATENCY_USEC);
        if v >= 15 {
            w.volume(proto::VOLUME_NORM).u32(self.state()).u32(proto::VOLUME_NORM + 1);
            w.u32(proto::INVALID);
        }
        if v >= 16 {
            w.u32(0).string(None);
        }
        if v >= 21 {
            w.u8(1).format_info(&pcm_format());
        }
    }

    fn source_info(&self, w: &mut Writer, v: u32, s: usize) {
        let mut props = Proplist::default();
        let (desc, class) = if s == 0 {
            ("Monitor of the Mac's sound output", "monitor")
        } else {
            ("The Mac's sound input", "sound")
        };
        props.set("device.description", desc);
        props.set("device.class", class);
        props.set("device.api", "coreaudio");
        let level = &self.sources[s];
        let latency = if s == 0 { self.engine.latency_usec() } else { 0 };
        w.u32(s as u32).string(Some(SOURCE_NAMES[s])).string(Some(desc));
        w.sample_spec(&sink_spec()).channel_map(&sink_map()).u32(proto::INVALID);
        w.cvolume(&level.volume).bool(level.muted);
        if s == 0 {
            w.u32(0).string(Some(SINK));
        } else {
            w.u32(proto::INVALID).string(None);
        }
        w.usec(latency).string(Some("fwe-sound")).u32(proto::DEVICE_FLAGS);
        w.proplist(&props).usec(SOURCE_LATENCY_MIN_USEC);
        if v >= 15 {
            w.volume(proto::VOLUME_NORM).u32(self.state()).u32(proto::VOLUME_NORM + 1);
            w.u32(proto::INVALID);
        }
        if v >= 16 {
            w.u32(0).string(None);
        }
        if v >= 22 {
            w.u8(1).format_info(&pcm_format());
        }
    }

    fn client_info(w: &mut Writer, v: u32, c: &Conn) {
        w.u32(c.index).string(Some(c.app_name().unwrap_or("(null)")));
        w.u32(proto::INVALID).string(Some("protocol-native.c"));
        if v >= 13 {
            w.proplist(&c.props);
        }
    }

    fn sink_input_info(&self, w: &mut Writer, v: u32, client: u32, p: &Playback) {
        let buffer = sample::bytes_to_usec(p.queue.length(), &p.spec);
        let info = SinkInputInfo {
            index: p.index,
            client,
            spec: &p.spec,
            map: &p.map,
            volume: &p.level.volume,
            muted: p.level.muted,
            props: &p.props,
            corked: p.corked,
            format: &p.format,
            buffer,
            method: p.conv.resampler.method(),
        };
        self.write_sink_input(w, v, &info);
    }

    fn play_info(&self, w: &mut Writer, v: u32, p: &Play) {
        let volume = CVolume::norm(usize::from(p.spec.channels));
        let format = sample::format_of(&p.spec, &p.map);
        let left = ((p.frames.len() / engine::CHANNELS).saturating_sub(p.at)) as u64 * 1_000_000
            / u64::from(engine::RATE);
        let info = SinkInputInfo {
            index: p.index,
            client: proto::INVALID,
            spec: &p.spec,
            map: &p.map,
            volume: &volume,
            muted: false,
            props: &p.props,
            corked: false,
            format: &format,
            buffer: left,
            method: if p.spec.rate == engine::RATE { "copy" } else { "fwe-sinc" },
        };
        self.write_sink_input(w, v, &info);
    }

    fn write_sink_input(&self, w: &mut Writer, v: u32, i: &SinkInputInfo) {
        w.u32(i.index).string(Some(i.props.get("media.name").unwrap_or("(null)")));
        w.u32(proto::INVALID).u32(i.client).u32(0);
        w.sample_spec(i.spec).channel_map(i.map).cvolume(i.volume);
        w.usec(i.buffer).usec(self.engine.latency_usec());
        w.string(Some(i.method)).string(Some("protocol-native.c"));
        w.bool(i.muted);
        if v >= 13 {
            w.proplist(i.props);
        }
        if v >= 19 {
            w.bool(i.corked);
        }
        if v >= 20 {
            w.bool(true).bool(true);
        }
        if v >= 21 {
            w.format_info(i.format);
        }
    }

    fn source_output_info(w: &mut Writer, v: u32, client: u32, r: &Record) {
        w.u32(r.index).string(Some(r.props.get("media.name").unwrap_or("(null)")));
        w.u32(proto::INVALID).u32(client).u32(r.source as u32);
        w.sample_spec(&r.spec).channel_map(&r.map);
        w.usec(sample::bytes_to_usec(r.pending.len() as u64, &r.spec)).usec(0);
        w.string(Some(r.resampler.method())).string(Some("protocol-native.c"));
        if v >= 13 {
            w.proplist(&r.props);
        }
        if v >= 19 {
            w.bool(r.corked);
        }
        if v >= 22 {
            w.cvolume(&r.level.volume).bool(r.level.muted).bool(true).bool(true);
            w.format_info(&r.format);
        }
    }

    fn sample_info(w: &mut Writer, v: u32, s: &Sample) {
        let duration = sample::bytes_to_usec(s.data.len() as u64, &s.spec);
        w.u32(s.index).string(Some(&s.name)).cvolume(&CVolume(Vec::new())).usec(duration);
        w.sample_spec(&s.spec).channel_map(&s.map).u32(s.data.len() as u32);
        w.bool(false).string(None);
        if v >= 13 {
            w.proplist(&s.props);
        }
    }

    fn get_info(&mut self, ci: u32, command: u32, r: &mut Reader) -> Result<Answer, Fail> {
        let index = r.u32()?;
        let by_index_only = matches!(
            command,
            cmd::GET_CLIENT_INFO
                | cmd::GET_MODULE_INFO
                | cmd::GET_SINK_INPUT_INFO
                | cmd::GET_SOURCE_OUTPUT_INFO
        );
        let name = if by_index_only { None } else { r.string()? };
        r.end()?;
        if index != proto::INVALID && name.is_some() {
            return Err(Fail::Error(err::INVALID));
        }
        let v = self.version(ci);
        let mut w = Writer::new();
        let none = Fail::Error(err::NOENTITY);
        match command {
            cmd::GET_SINK_INFO => {
                self.sink_by(index, name.as_deref())?;
                self.sink_info(&mut w, v);
            }
            cmd::GET_SOURCE_INFO => {
                let s = self.source_by(index, name.as_deref())?;
                self.source_info(&mut w, v, s);
            }
            cmd::GET_CLIENT_INFO => {
                let c = self.conns.get(&index).filter(|c| c.authorized).ok_or(none)?;
                Self::client_info(&mut w, v, c);
            }
            cmd::GET_SINK_INPUT_INFO => {
                if let Some(p) = self.plays.iter().find(|p| p.index == index) {
                    self.play_info(&mut w, v, p);
                } else {
                    let (client, p) = self
                        .conns
                        .values()
                        .find_map(|c| {
                            Some((c.index, c.playback.values().find(|p| p.index == index)?))
                        })
                        .ok_or(none)?;
                    self.sink_input_info(&mut w, v, client, p);
                }
            }
            cmd::GET_SOURCE_OUTPUT_INFO => {
                let (client, rec) = self
                    .conns
                    .values()
                    .find_map(|c| Some((c.index, c.record.values().find(|r| r.index == index)?)))
                    .ok_or(none)?;
                Self::source_output_info(&mut w, v, client, rec);
            }
            cmd::GET_SAMPLE_INFO => {
                let s = self
                    .samples
                    .iter()
                    .find(|s| s.index == index || name.as_deref() == Some(s.name.as_str()))
                    .ok_or(none)?;
                Self::sample_info(&mut w, v, s);
            }
            // No modules and no cards.
            _ => return Err(none),
        }
        Ok(Answer::Reply(w))
    }

    fn info_list(&self, ci: u32, command: u32) -> Writer {
        let v = self.version(ci);
        let mut w = Writer::new();
        match command {
            cmd::GET_SINK_INFO_LIST => self.sink_info(&mut w, v),
            cmd::GET_SOURCE_INFO_LIST => {
                self.source_info(&mut w, v, 0);
                self.source_info(&mut w, v, 1);
            }
            cmd::GET_CLIENT_INFO_LIST => {
                for c in self.conns.values().filter(|c| c.authorized) {
                    Self::client_info(&mut w, v, c);
                }
            }
            cmd::GET_SINK_INPUT_INFO_LIST => {
                for c in self.conns.values() {
                    for p in c.playback.values() {
                        self.sink_input_info(&mut w, v, c.index, p);
                    }
                }
                for p in &self.plays {
                    self.play_info(&mut w, v, p);
                }
            }
            cmd::GET_SOURCE_OUTPUT_INFO_LIST => {
                for c in self.conns.values() {
                    for r in c.record.values() {
                        Self::source_output_info(&mut w, v, c.index, r);
                    }
                }
            }
            cmd::GET_SAMPLE_INFO_LIST => {
                for s in &self.samples {
                    Self::sample_info(&mut w, v, s);
                }
            }
            // No modules and no cards.
            _ => {}
        }
        w
    }

    // --- the sink's tick -----------------------------------------------

    /// Whether anything plays (so the sink and the output run).
    fn playing(&self) -> bool {
        !self.plays.is_empty()
            || self.conns.values().any(|c| c.playback.values().any(|p| !p.corked))
    }

    /// Whether anything records from source `s`.
    fn recording(&self, s: usize) -> bool {
        (s == 0 && !self.recorders.is_empty())
            || self.conns.values().any(|c| {
                c.record.values().any(|r| !r.corked && r.source == s && r.direct_on.is_none())
            })
    }

    fn active(&self) -> bool {
        self.playing()
            || self.recording(0)
            || self.recording(1)
            || self.conns.values().any(|c| c.record.values().any(|r| !r.corked))
    }

    /// Start or stop the sink's ticks as streams need them.
    fn schedule(&mut self, now: Instant) {
        match (self.active(), self.next_tick) {
            (true, None) => self.next_tick = Some(now + engine::TICK),
            (false, Some(_)) => {
                self.next_tick = None;
                self.engine.stop(now);
            }
            _ => {}
        }
    }

    /// The sink's tick: mix what is due, hand it to the output and the
    /// monitor's recorders, the input's frames to its recorders; then each
    /// stream's events and requests.
    fn tick(&mut self, now: Instant) {
        let playing = self.playing();
        let n = self.engine.due(now, playing);
        let mut mix = vec![0f32; n * engine::CHANNELS];
        let mut direct: Vec<(u32, Vec<f32>)> = Vec::new();
        let wanted: Vec<u32> = self
            .conns
            .values()
            .flat_map(|c| c.record.values().filter(|r| !r.corked).filter_map(|r| r.direct_on))
            .collect();
        for c in self.conns.values_mut() {
            let mut packets = Vec::new();
            for (&ch, p) in c.playback.iter_mut() {
                if p.corked || n == 0 {
                    continue;
                }
                let frames = render(p, ch, n, c.version, now, &mut packets);
                for (m, x) in mix.iter_mut().zip(&frames) {
                    *m += x;
                }
                if wanted.contains(&p.index) {
                    direct.push((p.index, frames));
                }
            }
            for w in packets {
                c.packet(&w);
            }
        }
        let mut done = Vec::new();
        for p in &mut self.plays {
            let have = p.frames.len() / engine::CHANNELS - p.at;
            let take = have.min(n);
            let from = &p.frames[p.at * engine::CHANNELS..(p.at + take) * engine::CHANNELS];
            for (m, x) in mix.iter_mut().zip(from) {
                *m += x;
            }
            p.at += take;
            if p.at * engine::CHANNELS >= p.frames.len() {
                done.push(p.index);
            }
        }
        self.plays.retain(|p| !done.contains(&p.index));
        for index in done {
            self.events.push((sub::SINK_INPUT | sub::REMOVE, index));
        }
        let gains = self.sink.gains(engine::CHANNELS);
        for (i, x) in mix.iter_mut().enumerate() {
            *x *= gains[i % engine::CHANNELS];
        }
        self.engine.play(&mix);
        for rec in self.recorders.values_mut() {
            rec.write(&mix);
        }
        let mut input = Vec::new();
        let recording_input = self.recording(1);
        self.engine.input(now, recording_input, n, &mut input);
        let source_gains =
            [self.sources[0].gains(engine::CHANNELS), self.sources[1].gains(engine::CHANNELS)];
        for c in self.conns.values_mut() {
            let mut packets = Vec::new();
            for (&ch, r) in c.record.iter_mut() {
                if r.corked {
                    continue;
                }
                let frames = match r.direct_on {
                    Some(i) => match direct.iter().find(|(d, _)| *d == i) {
                        Some((_, f)) => f.as_slice(),
                        None => continue,
                    },
                    None if r.source == 0 => mix.as_slice(),
                    None => input.as_slice(),
                };
                let gains = if r.direct_on.is_some() {
                    vec![1.0; engine::CHANNELS]
                } else {
                    source_gains[r.source].clone()
                };
                r.feed(frames, &gains);
                let room = OUTPUT_MAX.saturating_sub(c.output.len() - c.sent);
                r.send(ch, room, &mut packets);
            }
            for p in packets {
                c.output.extend(p);
            }
        }
        self.dispatch_events();
        self.request_all();
        for c in self.conns.values_mut() {
            c.flush();
        }
    }

    // --- the test interface ---------------------------------------------

    /// A command of the test interface, and its answer.
    fn control(&mut self, line: &str, now: Instant) -> String {
        let words: Vec<&str> = line.split_whitespace().collect();
        let answer = match words.as_slice() {
            ["record", file, rest @ ..] if rest.len() <= 2 => {
                let rate = rest.first().map_or(Ok(44_100u32), |r| r.parse());
                let channels = rest.get(1).map_or(Ok(2u8), |c| c.parse());
                let (Ok(rate), Ok(channels)) = (rate, channels) else {
                    return "error: no such format\n".into();
                };
                let spec = SampleSpec { format: format::S16LE, channels, rate };
                if !sample::spec_valid(&spec) || channels > 8 {
                    return "error: no such format\n".into();
                }
                if self.recorders.contains_key(*file) {
                    return format!("error: {file}: recording already\n");
                }
                match std::fs::File::create(file) {
                    Ok(f) => {
                        let map = sample::default_map(channels);
                        let recorder = Recorder {
                            file: f,
                            spec,
                            matrix: sample::remix_matrix(&sink_map(), &map),
                            resampler: Resampler::new(usize::from(channels), engine::RATE, rate),
                            frames: 0,
                        };
                        self.recorders.insert(file.to_string(), recorder);
                        "ok\n".to_string()
                    }
                    Err(e) => format!("error: {file}: {e}\n"),
                }
            }
            ["stop", file] => match self.recorders.remove(*file) {
                Some(r) => format!("ok {}\n", r.frames),
                None => format!("error: {file}: not recording\n"),
            },
            ["streams"] => {
                let mut out = String::new();
                for c in self.conns.values() {
                    let app = c.app_name().unwrap_or("(null)");
                    for p in c.playback.values() {
                        out += &format!(
                            "playback {} client {} [{app}] {} {} Hz {} ch {}\n",
                            p.index,
                            c.index,
                            sample::format_name(p.spec.format),
                            p.spec.rate,
                            p.spec.channels,
                            if p.corked { "corked" } else { "running" }
                        );
                    }
                    for r in c.record.values() {
                        out += &format!(
                            "record {} client {} [{app}] {} {} {} Hz {} ch {}\n",
                            r.index,
                            c.index,
                            SOURCE_NAMES[r.source],
                            sample::format_name(r.spec.format),
                            r.spec.rate,
                            r.spec.channels,
                            if r.corked { "corked" } else { "running" }
                        );
                    }
                }
                for p in &self.plays {
                    out += &format!("sample {} [{}]\n", p.index, p.name);
                }
                out
            }
            ["status"] => format!("{}\n", self.engine.status()),
            _ => format!("error: unknown command {line:?}\n"),
        };
        self.schedule(now);
        answer
    }
}

/// What a sink input's information shows.
struct SinkInputInfo<'a> {
    index: u32,
    client: u32,
    spec: &'a SampleSpec,
    map: &'a ChannelMap,
    volume: &'a CVolume,
    muted: bool,
    props: &'a Proplist,
    corked: bool,
    format: &'a FormatInfo,
    buffer: u64,
    method: &'static str,
}

impl Recorder {
    fn write(&mut self, frames: &[f32]) {
        let remixed = engine::remix(frames, &self.matrix);
        let mut out = Vec::new();
        self.resampler.process(&remixed, &mut out);
        let mut bytes = Vec::new();
        sample::encode(self.spec.format, &out, &mut bytes);
        self.frames += (out.len() / usize::from(self.spec.channels)) as u64;
        if let Err(e) = self.file.write_all(&bytes) {
            eprintln!("fwe-sound: the recording: {e}");
        }
    }
}

impl Record {
    /// Source frames `frames` (the sink's format) for it: converted and
    /// queued, past `maxlength` dropped.
    fn feed(&mut self, frames: &[f32], source_gains: &[f32]) {
        let remixed = engine::remix(frames, &self.matrix);
        let mut out = Vec::new();
        self.resampler.process(&remixed, &mut out);
        let channels = usize::from(self.spec.channels);
        let gains = self.level.gains(channels);
        // A source's gain is its stereo pair's; a stream of other channels
        // takes their mean.
        let source = source_gains.iter().sum::<f32>() / source_gains.len().max(1) as f32;
        for frame in out.chunks_exact_mut(channels) {
            for (x, g) in frame.iter_mut().zip(&gains) {
                *x *= g * source;
            }
        }
        let mut bytes = Vec::new();
        sample::encode(self.spec.format, &out, &mut bytes);
        let room = (self.maxlength as usize).saturating_sub(self.pending.len());
        let fs = sample::frame_size(&self.spec);
        let keep = bytes.len().min(room / fs * fs);
        self.pending.extend_from_slice(&bytes[..keep]);
        self.made += bytes.len() as i64;
        // What did not fit is dropped: counted as sent, as never to come.
        self.sent += (bytes.len() - keep) as i64;
    }

    /// Its whole fragments, as memory block frames appended to `packets`,
    /// as far as `room` bytes of the connection's output allow.
    fn send(&mut self, ch: u32, room: usize, packets: &mut Vec<Vec<u8>>) {
        let frag = (self.fragsize as usize).max(1);
        let whole = self.pending.len() / frag * frag;
        let n = whole.min(room / frag * frag);
        if n == 0 {
            return;
        }
        let mut out = Vec::with_capacity(n + 64);
        frame::blocks(&mut out, ch, &self.pending[..n], sample::frame_size(&self.spec));
        self.pending.drain(..n);
        self.sent += n as i64;
        packets.push(out);
    }
}

/// Render `n` of the sink's frames of playback stream `p` (its channel
/// `ch`, its client of protocol `version`) at `now`: what its queue
/// gives, converted, silence where it has none; the events of its
/// starting, running empty and draining appended to `packets`. A stream
/// that plays on after running out while it played has the gap logged,
/// with what it had been asked for and sent.
fn render(
    p: &mut Playback,
    ch: u32,
    n: usize,
    version: u32,
    now: Instant,
    packets: &mut Vec<Writer>,
) -> Vec<f32> {
    let channels = usize::from(p.spec.channels);
    let fs = sample::frame_size(&p.spec);
    while p.conv.ready.len() < n * engine::CHANNELS {
        let want_out = n - p.conv.ready.len() / engine::CHANNELS;
        let need = p.conv.resampler.needed(want_out).max(1);
        let mut bytes = Vec::new();
        let mut got = 0usize;
        let mut silence_from_queue = 0usize;
        while got < need {
            if !p.queue.readable() {
                if !p.drains.is_empty() {
                    // Played out: its drains are done.
                    for tag in std::mem::take(&mut p.drains) {
                        packets.push(reply(tag));
                    }
                } else if !p.is_underrun {
                    if p.playing_for > 0 {
                        p.ran_out = Some(RanOut {
                            at: now,
                            owed: p.owed,
                            asked: p.asked.map(|t| now.saturating_duration_since(t)),
                            fed: p.fed.map(|t| now.saturating_duration_since(t)),
                        });
                    }
                    let mut w = Writer::command(cmd::UNDERFLOW, proto::INVALID);
                    w.u32(ch);
                    if version >= 23 {
                        w.i64(p.queue.read_index());
                    }
                    packets.push(w);
                }
                p.is_underrun = true;
                if p.queue.attr().prebuf == 0 {
                    // No prebuffering: time goes on through the gap.
                    let before = bytes.len();
                    p.queue.take((need - got) * fs, &mut bytes);
                    let t = (bytes.len() - before) / fs;
                    silence_from_queue += t;
                    got += t;
                }
                break;
            }
            p.is_underrun = false;
            let before = bytes.len();
            let t = p.queue.take((need - got) * fs, &mut bytes) / fs;
            if t == 0 {
                break;
            }
            let real = t;
            if let Some(out) = p.ran_out.take() {
                log_gap(p, &out, now);
            }
            if p.underrun_for > 0 {
                let mut w = Writer::command(cmd::STARTED, proto::INVALID);
                w.u32(ch);
                packets.push(w);
            }
            p.underrun_for = 0;
            p.playing_for += (bytes.len() - before) as u64;
            got += real;
        }
        let silent = need - got + silence_from_queue;
        if silent > 0 {
            p.underrun_for = p.underrun_for.saturating_add((silent * fs) as u64);
            p.playing_for = 0;
        }
        let mut decoded = Vec::with_capacity(need * channels);
        sample::decode(p.spec.format, &bytes, &mut decoded);
        decoded.resize(need * channels, 0.0);
        let gains = p.level.gains(channels);
        for frame in decoded.chunks_exact_mut(channels) {
            for (x, g) in frame.iter_mut().zip(&gains) {
                *x *= g;
            }
        }
        let stereo = engine::remix(&decoded, &p.conv.matrix);
        p.conv.resampler.process(&stereo, &mut p.conv.ready);
    }
    let out: Vec<f32> = p.conv.ready.drain(..n * engine::CHANNELS).collect();
    out
}

/// The log of stream `p`'s gap in its sound, which ran out as `out` says
/// and plays on at `now`.
fn log_gap(p: &Playback, out: &RanOut, now: Instant) {
    let ms = |d: Option<Duration>| d.map_or("never".into(), |d| format!("{} ms", d.as_millis()));
    let a = p.queue.attr();
    let of = |bytes: u32| sample::bytes_to_usec(u64::from(bytes), &p.spec) / 1000;
    eprintln!(
        "fwe-sound: sink input {}: {} ms of silence, its sound having run out while it played; \
         it was then owed {} bytes ({} ms) of those asked for, last asked for {} and last sent \
         {} before; its buffer: tlength {} ms, prebuf {} ms, minreq {} ms",
        p.index,
        now.saturating_duration_since(out.at).as_millis(),
        out.owed,
        sample::bytes_to_usec(out.owed, &p.spec) / 1000,
        ms(out.asked),
        ms(out.fed),
        of(a.tlength),
        of(a.prebuf),
        of(a.minreq),
    );
}

/// A frame of silence in `ss`'s format.
fn silence_frame(ss: &SampleSpec) -> Vec<u8> {
    let mut out = Vec::new();
    sample::encode(ss.format, &vec![0.0; usize::from(ss.channels)], &mut out);
    out
}

/// A format of PCM and no properties, as a sink or source lists it.
fn pcm_format() -> FormatInfo {
    FormatInfo { encoding: proto::ENCODING_PCM, props: Proplist::default() }
}

/// A stream's properties take its client's application and process
/// properties it does not set itself, as PulseAudio's do.
fn merge_client_props(props: &mut Proplist, client: &Proplist) {
    for (k, v) in &client.0 {
        if k.starts_with("application.") {
            props.0.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
}

/// A playback stream's buffer attributes for those asked, `req`, as
/// PulseAudio's `fix_playback_buffer_attr` makes them (its sink's latency
/// [`SINK_LATENCY_USEC`]), and the sink latency it is configured with.
fn playback_attr(req: Attr, ss: &SampleSpec, adjust: bool, early: bool) -> (Attr, u64) {
    let fs = sample::frame_size(ss) as u32;
    let mut a = req;
    if a.maxlength == u32::MAX || a.maxlength > MAX_QUEUE {
        a.maxlength = MAX_QUEUE;
    }
    if a.maxlength == 0 {
        a.maxlength = fs;
    }
    if a.tlength == u32::MAX {
        a.tlength = sample::usec_to_bytes_round_up(DEFAULT_TLENGTH_USEC, ss) as u32;
    }
    if a.tlength == 0 {
        a.tlength = fs;
    }
    a.tlength = a.tlength.min(a.maxlength);
    if a.minreq == u32::MAX {
        let process = sample::usec_to_bytes_round_up(DEFAULT_PROCESS_USEC, ss) as u32;
        let m = a.tlength / 4;
        a.minreq = process.min(m - m % fs);
    }
    if a.minreq == 0 {
        a.minreq = fs;
    }
    if a.tlength < a.minreq + fs {
        a.tlength = a.minreq + fs;
    }
    let mut tlength_usec = sample::bytes_to_usec(u64::from(a.tlength), ss);
    let minreq_usec = sample::bytes_to_usec(u64::from(a.minreq), ss);
    let orig_tlength_usec = tlength_usec;
    // The sink's latency is its own, whatever is asked of it.
    let configured = SINK_LATENCY_USEC;
    if !early && adjust && tlength_usec >= configured {
        tlength_usec -= configured;
    }
    if tlength_usec < configured + 2 * minreq_usec {
        tlength_usec = configured + 2 * minreq_usec;
    }
    if sample::usec_to_bytes_round_up(orig_tlength_usec, ss)
        != sample::usec_to_bytes_round_up(tlength_usec, ss)
    {
        a.tlength = sample::usec_to_bytes_round_up(tlength_usec, ss) as u32;
    }
    if a.minreq == 0 {
        a.minreq = fs;
        a.tlength += fs * 2;
    }
    if a.tlength <= a.minreq {
        a.tlength = a.minreq * 2 + fs;
    }
    let max_prebuf = a.tlength + fs - a.minreq;
    if a.prebuf == u32::MAX || a.prebuf > max_prebuf {
        a.prebuf = max_prebuf;
    }
    (a, configured)
}

/// A record stream's `maxlength`, `fragsize` and configured latency for
/// those asked, as PulseAudio's `fix_record_buffer_attr_pre` and `_post`
/// make them (its source taking any latency from a tick to 2 s).
fn record_attr(
    maxlength: u32,
    fragsize: u32,
    ss: &SampleSpec,
    adjust: bool,
    early: bool,
) -> (u32, u32, u64) {
    let fs = sample::frame_size(ss) as u32;
    let mut maxlength =
        if maxlength == u32::MAX || maxlength > MAX_QUEUE { MAX_QUEUE } else { maxlength };
    if maxlength == 0 {
        maxlength = fs;
    }
    let mut fragsize = if fragsize == u32::MAX {
        sample::usec_to_bytes(DEFAULT_FRAGSIZE_USEC, ss) as u32
    } else {
        fragsize
    };
    if fragsize == 0 {
        fragsize = fs;
    }
    let fragsize_usec = sample::bytes_to_usec(u64::from(fragsize), ss);
    let configured = if adjust || early {
        fragsize_usec.clamp(SOURCE_LATENCY_MIN_USEC, SOURCE_LATENCY_MAX_USEC)
    } else {
        0
    };
    if adjust && !early && configured != fragsize_usec {
        fragsize = sample::usec_to_bytes(configured, ss) as u32;
    }
    fragsize = (fragsize / fs * fs).max(fs).min(maxlength);
    (maxlength, fragsize, configured)
}

/// The Mac user's name.
fn user_name() -> String {
    // SAFETY: [ffi] getpwuid's record, read at once, on the server's only
    // thread that asks.
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if pw.is_null() || (*pw).pw_name.is_null() {
            return "fwe".into();
        }
        std::ffi::CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned()
    }
}

/// The Mac's host name.
fn host_name() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: [ffi] a buffer of its length; the host NUL-terminates what fits.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
        return "localhost".into();
    }
    String::from_utf8_lossy(buf.split(|&b| b == 0).next().unwrap_or_default()).into_owned()
}

/// Receive bytes on socket `fd` into `buf`, closing any descriptors that
/// come with them (fwe's bundle of a client's credentials, its lifeline).
fn recv(fd: i32, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut control = [0u64; 64];
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // SAFETY: [ptr] zeroed bytes are a valid `msghdr`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    // SAFETY: [ffi] a message header of a buffer and a control buffer of the
    // lengths given.
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: [ffi] the control messages the host wrote into the buffer, walked
    // with the host's own macros.
    unsafe {
        let mut cm = libc::CMSG_FIRSTHDR(&msg);
        while !cm.is_null() {
            if (*cm).cmsg_level == libc::SOL_SOCKET && (*cm).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cm).cast::<i32>();
                let len = (*cm).cmsg_len as usize - (data as usize - cm as usize);
                for i in 0..len / 4 {
                    drop(OwnedFd::from_raw_fd(data.add(i).read_unaligned()));
                }
            }
            cm = libc::CMSG_NXTHDR(&msg, cm);
        }
    }
    Ok(n as usize)
}

/// Serve PulseAudio clients at `socket` and the test interface at
/// `control` until, with no client connected, `ends` says to end (the
/// sockets are removed first).
///
/// The test interface: a connection to `control` sends one command line
/// and reads the answer, until the server closes it:
/// - `record FILE [RATE [CHANNELS]]`: record what the sink plays (its
///   monitor) to FILE, raw signed 16-bit little-endian frames at RATE Hz
///   (44100) of CHANNELS channels (2), from now on (recordings to
///   different files run side by side);
/// - `stop FILE`: stop recording to FILE: `ok FRAMES`, the frames
///   written;
/// - `streams`: a line for each stream: `playback INDEX client CLIENT
///   [APP] FORMAT RATE Hz CHANNELS ch corked|running`, `record INDEX
///   client CLIENT [APP] SOURCE FORMAT RATE Hz CHANNELS ch
///   corked|running`, `sample INDEX [NAME]`;
/// - `status`: `output device|clock input device|none latency N us`.
///
/// Each other answers `ok`, or a line that starts `error:`.
pub fn run(
    socket: &Path,
    control: &Path,
    options: Options,
    ends: &dyn Fn() -> bool,
) -> Result<(), String> {
    let listener = listen(socket)?;
    let control_listener = listen(control)?;
    let mut server = Server::new(options);
    loop {
        let pollfd = |fd: i32, events: i16| libc::pollfd { fd, events, revents: 0 };
        let mut fds = vec![
            pollfd(listener.as_raw_fd(), libc::POLLIN),
            pollfd(control_listener.as_raw_fd(), libc::POLLIN),
        ];
        let order: Vec<u32> = server.conns.keys().copied().collect();
        for ci in &order {
            let c = &server.conns[ci];
            let events = if c.unsent() > 0 { libc::POLLIN | libc::POLLOUT } else { libc::POLLIN };
            fds.push(pollfd(c.stream.as_raw_fd(), events));
        }
        let idle = server.conns.is_empty();
        let timeout = match server.next_tick {
            Some(at) => {
                let left = at.saturating_duration_since(Instant::now());
                left.as_millis().min(i32::MAX as u128) as i32
            }
            None if idle => IDLE_CHECK.as_millis() as i32,
            None => -1,
        };
        // SAFETY: [ffi] as many pollfds as the count says.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll: {e}"));
        }
        let now = Instant::now();
        if n == 0 && idle && server.next_tick.is_none() && ends() {
            let _ = std::fs::remove_file(socket);
            let _ = std::fs::remove_file(control);
            return Ok(());
        }
        if fds[0].revents != 0 {
            while let Ok((stream, _)) = listener.accept() {
                server.accept(stream);
            }
        }
        if fds[1].revents != 0 {
            while let Ok((stream, _)) = control_listener.accept() {
                serve_control(&mut server, stream, now);
            }
        }
        for (i, ci) in order.iter().enumerate() {
            let revents = fds[2 + i].revents;
            if revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                server.readable(*ci);
            }
        }
        let dead: Vec<u32> = server.conns.iter().filter(|(_, c)| c.dead).map(|(&i, _)| i).collect();
        for ci in dead {
            server.remove(ci);
        }
        server.schedule(now);
        if server.next_tick.is_some_and(|at| at <= now) {
            server.tick(now);
            let next = server.next_tick.map_or(now, |t| t + engine::TICK);
            server.next_tick = Some(if next <= now { now + engine::TICK } else { next });
        }
        for c in server.conns.values_mut() {
            c.flush();
        }
        let dead: Vec<u32> = server.conns.iter().filter(|(_, c)| c.dead).map(|(&i, _)| i).collect();
        for ci in dead {
            server.remove(ci);
        }
        server.schedule(now);
    }
}

/// A socket listening at `path`, which appears there only once it
/// listens (bound under another name and renamed), so that a client that
/// finds it is not refused.
fn listen(path: &Path) -> Result<UnixListener, String> {
    let mut bound = path.as_os_str().to_owned();
    bound.push(".new");
    let bound = Path::new(&bound);
    let _ = std::fs::remove_file(bound);
    let at = |e: std::io::Error| format!("{}: {e}", path.display());
    let listener = UnixListener::bind(bound).map_err(at)?;
    listener.set_nonblocking(true).map_err(at)?;
    std::fs::rename(bound, path).map_err(at)?;
    Ok(listener)
}

/// One command on a connection to the test interface, answered.
fn serve_control(server: &mut Server, stream: UnixStream, now: Instant) {
    use std::io::BufRead;
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut line = String::new();
    let mut reader = std::io::BufReader::new(&stream);
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let answer = server.control(line.trim_end(), now);
    let _ = (&stream).write_all(answer.as_bytes());
}
