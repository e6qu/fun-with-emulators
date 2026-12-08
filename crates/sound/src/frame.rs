//! The frames a connection carries (`src/pulsecore/pstream.c` of
//! PulseAudio's sources is the reference): each a descriptor of five
//! big-endian words (the payload's length, a channel, a 64-bit offset in
//! two words, flags), then the payload. Channel `!0` carries a *packet*, a
//! command's tag structure ([`crate::tagstruct`]), with no flags. Any
//! other carries a *memory block* of a stream's sound: the channel is the
//! stream's, and the offset and the flags' low byte say where it goes
//! (a seek, [`crate::proto::seek`]). The flags' top byte would mark blocks
//! in shared memory, which fwe's server never offers.

/// A descriptor's length.
pub const DESCRIPTOR: usize = 20;

/// The longest payload: 16 MiB, as PulseAudio's (a sample uploaded in one
/// frame).
pub const MAX_PAYLOAD: usize = 16 << 20;

/// The flags' bits that name a seek mode, and those that would name
/// shared memory.
const SEEK_MASK: u32 = 0xff;
const SHM_MASK: u32 = 0xff00_0000;

/// A frame received.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    /// A command.
    Packet(Vec<u8>),
    /// Sound for the stream of `channel`, placed by `seek` and `offset`.
    Block { channel: u32, offset: i64, seek: u32, data: Vec<u8> },
}

/// A frame that breaks the protocol: the connection ends.
#[derive(Debug, PartialEq, Eq)]
pub struct Broken(pub &'static str);

/// The next whole frame at the start of `buf`, and its length; `None`
/// until it has all arrived.
pub fn next(buf: &[u8]) -> Result<Option<(Frame, usize)>, Broken> {
    let Some(d) = buf.get(..DESCRIPTOR) else { return Ok(None) };
    let word = |i: usize| u32::from_be_bytes(d[i * 4..i * 4 + 4].try_into().expect("four bytes"));
    let (len, channel, hi, lo, flags) = (word(0) as usize, word(1), word(2), word(3), word(4));
    if len == 0 || len > MAX_PAYLOAD {
        return Err(Broken("a frame of no or too long a payload"));
    }
    if flags & SHM_MASK != 0 {
        return Err(Broken("a frame in shared memory, which was not offered"));
    }
    let Some(payload) = buf.get(DESCRIPTOR..DESCRIPTOR + len) else { return Ok(None) };
    let frame = if channel == u32::MAX {
        if flags != 0 {
            return Err(Broken("a packet with flags"));
        }
        Frame::Packet(payload.to_vec())
    } else {
        let seek = flags & SEEK_MASK;
        if seek > crate::proto::seek::RELATIVE_END {
            return Err(Broken("a block of an unknown seek mode"));
        }
        let offset = (u64::from(hi) << 32 | u64::from(lo)) as i64;
        Frame::Block { channel, offset, seek, data: payload.to_vec() }
    };
    Ok(Some((frame, DESCRIPTOR + len)))
}

fn descriptor(out: &mut Vec<u8>, len: usize, channel: u32, offset: i64, flags: u32) {
    let offset = offset as u64;
    for w in [len as u32, channel, (offset >> 32) as u32, offset as u32, flags] {
        out.extend(w.to_be_bytes());
    }
}

/// A packet of tag structure `payload`, appended to `out`.
pub fn packet(out: &mut Vec<u8>, payload: &[u8]) {
    descriptor(out, payload.len(), u32::MAX, 0, 0);
    out.extend(payload);
}

/// The most a memory block frame of fwe's carries, as a PulseAudio
/// client's memory pool's blocks.
pub const BLOCK_MAX: usize = 64 * 1024;

/// Sound `data` for the stream of `channel`, after what was sent before
/// (seek relative, offset 0), appended to `out` in frames of at most
/// [`BLOCK_MAX`] bytes, each a whole number of `frame_size` frames.
pub fn blocks(out: &mut Vec<u8>, channel: u32, data: &[u8], frame_size: usize) {
    let most = (BLOCK_MAX / frame_size.max(1)).max(1) * frame_size.max(1);
    for chunk in data.chunks(most) {
        descriptor(out, chunk.len(), channel, 0, crate::proto::seek::RELATIVE);
        out.extend(chunk);
    }
}

/// A memory block frame for `channel` at `offset` by seek mode `seek`
/// (a client's, as the tests send it).
pub fn block_at(out: &mut Vec<u8>, channel: u32, offset: i64, seek: u32, data: &[u8]) {
    descriptor(out, data.len(), channel, offset, seek);
    out.extend(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Frames read back as written, each only once it has all arrived.
    #[test]
    fn frames_read_back_whole() {
        let mut out = Vec::new();
        packet(&mut out, b"Lpayload");
        block_at(&mut out, 3, -8, crate::proto::seek::RELATIVE_ON_READ, &[1, 2, 3, 4]);
        let (first, n) = next(&out).unwrap().unwrap();
        assert_eq!(first, Frame::Packet(b"Lpayload".to_vec()));
        assert_eq!(next(&out[..n - 1]), Ok(None));
        let (second, m) = next(&out[n..]).unwrap().unwrap();
        assert_eq!(
            second,
            Frame::Block { channel: 3, offset: -8, seek: 2, data: vec![1, 2, 3, 4] }
        );
        assert_eq!(n + m, out.len());
        assert_eq!(next(&out[..DESCRIPTOR - 1]), Ok(None));
    }

    /// A shared memory block, a packet with flags and an empty frame break
    /// the protocol.
    #[test]
    fn frames_that_break_the_protocol() {
        let mut out = Vec::new();
        descriptor(&mut out, 16, 1, 0, 0x8000_0000);
        assert!(next(&out).is_err());
        let mut out = Vec::new();
        descriptor(&mut out, 4, u32::MAX, 0, 1);
        out.extend([0; 4]);
        assert!(next(&out).is_err());
        let mut out = Vec::new();
        descriptor(&mut out, 0, u32::MAX, 0, 0);
        assert!(next(&out).is_err());
    }

    /// Sound goes in frames of whole sample frames, at most a block each.
    #[test]
    fn sound_goes_in_blocks_of_whole_frames() {
        let data = vec![7u8; 6 * 30_000];
        let mut out = Vec::new();
        blocks(&mut out, 5, &data, 6);
        let mut at = 0;
        let mut got = Vec::new();
        while let Some((Frame::Block { channel, data, .. }, n)) = next(&out[at..]).unwrap() {
            assert_eq!(channel, 5);
            assert_eq!(data.len() % 6, 0);
            assert!(data.len() <= BLOCK_MAX);
            got.extend(data);
            at += n;
        }
        assert_eq!(got, data);
    }
}
