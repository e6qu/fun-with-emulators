//! A playback stream's queue, as PulseAudio's `pa_memblockq` keeps one
//! (`src/pulsecore/memblockq.c`): bytes between a read index (what the
//! sink has taken) and a write index (where the client's next bytes go),
//! both counted from the stream's start.
//!
//! - **Buffer attributes** ([`Attr`]): at most `maxlength` bytes queued;
//!   the client is asked to keep `tlength` queued, in requests of at least
//!   `minreq`; playing starts (and starts again after an underrun) once
//!   `prebuf` bytes are queued.
//! - **Requests:** what the sink takes is *missing*; once that is
//!   `minreq` or more (or the queue is filling for its start), the client
//!   is asked for it ([`Queue::pop_missing`]).
//! - **Seeks:** a client writes at the write index, which it can move
//!   first: relative to itself, to an absolute index, relative to the read
//!   index or to the end of what is queued. A gap reads as silence; bytes
//!   written behind the read index are dropped.
//! - **Underruns:** with `prebuf` above zero, a queue read empty waits to
//!   hold `prebuf` again, and the read index stands still; with none, it
//!   reads on as silence, so time goes on.

use std::collections::VecDeque;

/// Buffer attributes, in bytes (`pa_buffer_attr`; a record stream's
/// `fragsize` is its own).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attr {
    pub maxlength: u32,
    pub tlength: u32,
    pub prebuf: u32,
    pub minreq: u32,
}

/// A write past `maxlength`: dropped.
#[derive(Debug, PartialEq, Eq)]
pub struct Overflow;

/// A playback stream's queue.
pub struct Queue {
    /// Bytes of a frame, and of a sample of silence.
    base: usize,
    silence: Vec<u8>,
    /// The bytes from `read` on (to `read + data.len()`).
    data: VecDeque<u8>,
    read: i64,
    write: i64,
    attr: Attr,
    in_prebuf: bool,
    missing: i64,
}

impl Queue {
    /// A queue of frames of `base` bytes, whose silence is `silence` (a
    /// frame's), with attributes `attr` made whole frames and consistent as
    /// PulseAudio's are.
    pub fn new(base: usize, silence: Vec<u8>, attr: Attr) -> Queue {
        let mut q = Queue {
            base: base.max(1),
            silence,
            data: VecDeque::new(),
            read: 0,
            write: 0,
            attr: Attr { maxlength: 0, tlength: 0, prebuf: 0, minreq: 0 },
            in_prebuf: true,
            missing: 0,
        };
        q.apply(attr);
        q
    }

    /// Take attributes `a`, made whole frames and consistent.
    pub fn apply(&mut self, a: Attr) {
        self.set_maxlength(a.maxlength);
        self.set_tlength(a.tlength);
        self.set_minreq(a.minreq);
        self.set_prebuf(a.prebuf);
    }

    pub fn attr(&self) -> Attr {
        self.attr
    }

    fn round_up(&self, n: u32) -> u32 {
        let b = self.base as u64;
        (u64::from(n).div_ceil(b) * b).min(u64::from(u32::MAX / b as u32 * b as u32)) as u32
    }

    fn set_maxlength(&mut self, m: u32) {
        let base = self.base as u32;
        self.attr.maxlength = self.round_up(m).max(base);
        if self.attr.tlength > self.attr.maxlength {
            self.set_tlength(self.attr.maxlength);
        }
    }

    fn set_tlength(&mut self, t: u32) {
        let t = if t == 0 || t == u32::MAX { self.attr.maxlength } else { t };
        let old = self.attr.tlength;
        self.attr.tlength = self.round_up(t).min(self.attr.maxlength);
        if self.attr.minreq > self.attr.tlength {
            self.set_minreq(self.attr.tlength);
        }
        if self.attr.prebuf > self.max_prebuf() {
            self.set_prebuf(self.max_prebuf());
        }
        self.missing += i64::from(self.attr.tlength) - i64::from(old);
    }

    fn set_minreq(&mut self, m: u32) {
        let base = self.base as u32;
        self.attr.minreq = (m / base * base).min(self.attr.tlength).max(base);
        if self.attr.prebuf > self.max_prebuf() {
            self.set_prebuf(self.max_prebuf());
        }
    }

    fn max_prebuf(&self) -> u32 {
        (self.attr.tlength + self.base as u32).saturating_sub(self.attr.minreq)
    }

    fn set_prebuf(&mut self, p: u32) {
        let base = self.base as u32;
        let p = if p == u32::MAX { self.max_prebuf() } else { p };
        let mut prebuf = self.round_up(p);
        if p > 0 && prebuf < base {
            prebuf = base;
        }
        self.attr.prebuf = prebuf.min(self.max_prebuf());
        if self.attr.prebuf == 0 || self.length() >= u64::from(self.attr.prebuf) {
            self.in_prebuf = false;
        }
    }

    /// The read and write indexes.
    pub fn read_index(&self) -> i64 {
        self.read
    }

    pub fn write_index(&self) -> i64 {
        self.write
    }

    /// The end of what is queued: past the last byte written, or the
    /// write index if a seek took it further.
    fn end(&self) -> i64 {
        (self.read + self.data.len() as i64).max(self.write)
    }

    /// Bytes queued (PulseAudio's length: from the read to the write index).
    pub fn length(&self) -> u64 {
        (self.write - self.read).max(0) as u64
    }

    /// Whether it waits to hold `prebuf` (not changing whether it does).
    pub fn prebuf_active(&self) -> bool {
        if self.in_prebuf {
            self.length() < u64::from(self.attr.prebuf)
        } else {
            self.attr.prebuf > 0 && self.read >= self.write
        }
    }

    /// Whether it has sound to give.
    pub fn readable(&self) -> bool {
        !self.prebuf_active() && self.length() > 0
    }

    /// Wait to hold `prebuf` again (a stream corked, or asked to).
    pub fn prebuf_force(&mut self) {
        if self.attr.prebuf > 0 {
            self.in_prebuf = true;
        }
    }

    /// Play what it holds, however little (drained, or triggered).
    pub fn prebuf_disable(&mut self) {
        self.in_prebuf = false;
    }

    /// Whether it waits for `prebuf`, starting or stopping waiting as what
    /// it holds says.
    fn update_prebuf(&mut self) -> bool {
        if self.in_prebuf {
            if self.length() < u64::from(self.attr.prebuf) {
                return true;
            }
            self.in_prebuf = false;
            false
        } else {
            if self.attr.prebuf > 0 && self.read >= self.write {
                self.in_prebuf = true;
                return true;
            }
            false
        }
    }

    /// Up to `max` bytes (whole frames) for the sink, appended to `out`:
    /// none while it waits for `prebuf`; what it holds, a gap's silence,
    /// or, with no `prebuf` and nothing queued, silence for all of `max`.
    /// The read index moves on by as many.
    pub fn take(&mut self, max: usize, out: &mut Vec<u8>) -> usize {
        let max = max / self.base * self.base;
        if max == 0 || self.update_prebuf() {
            return 0;
        }
        let n = if !self.data.is_empty() {
            let n = max.min(self.data.len());
            out.extend(self.data.drain(..n));
            n
        } else {
            // A gap the write index was moved past, or (no prebuf) nothing.
            let gap = (self.write - self.read).max(0) as usize;
            let n = if gap > 0 { max.min(gap) / self.base * self.base } else { max };
            let n = n.max(self.base.min(max));
            self.push_silence(out, n);
            n
        };
        self.read += n as i64;
        self.missing += n as i64;
        n
    }

    fn push_silence(&self, out: &mut Vec<u8>, n: usize) {
        out.extend(self.silence.iter().cycle().take(n));
    }

    /// Bytes `bytes` (whole frames) from the client, at the write index;
    /// past `maxlength` they are dropped ([`Overflow`]), and the write
    /// index moves past them all the same.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), Overflow> {
        let len = bytes.len() as i64;
        let end = self.read + self.data.len() as i64;
        if self.write + len > end.max(self.write)
            && self.write + len - self.read > i64::from(self.attr.maxlength)
        {
            self.write += len;
            return Err(Overflow);
        }
        let mut bytes = bytes;
        let mut at = self.write;
        if at < self.read {
            let skip = ((self.read - at) as usize).min(bytes.len());
            bytes = &bytes[skip..];
            at += skip as i64;
        }
        if !bytes.is_empty() {
            let offset = (at - self.read) as usize;
            if offset > self.data.len() {
                let gap = offset - self.data.len();
                let mut silence = Vec::with_capacity(gap);
                self.push_silence(&mut silence, gap);
                self.data.extend(silence);
            }
            for (offset, &b) in (offset..).zip(bytes) {
                if offset < self.data.len() {
                    self.data[offset] = b;
                } else {
                    self.data.push_back(b);
                }
            }
        }
        self.write += len;
        Ok(())
    }

    /// Move the write index by `offset` as seek mode `mode` says
    /// ([`crate::proto::seek`]); `account`, a relative seek's, as the
    /// client counts what it was asked for (others change what is missing).
    pub fn seek(&mut self, offset: i64, mode: u32, account: bool) {
        use crate::proto::seek::*;
        let old = self.write;
        self.write = match mode {
            ABSOLUTE => offset,
            RELATIVE_ON_READ => self.read + offset,
            RELATIVE_END => self.end() + offset,
            _ => self.write + offset,
        };
        if !account {
            self.missing -= self.write - old;
        }
    }

    /// Drop what is queued (a flush): the write index comes back to the
    /// read index, and it waits for `prebuf` again.
    pub fn flush_write(&mut self) {
        self.data.clear();
        let old = self.write;
        self.write = self.read;
        self.prebuf_force();
        self.missing -= self.write - old;
    }

    /// What the client is to be asked for now: what is missing, once that
    /// is at least `minreq` or the queue fills for its start (0: nothing).
    pub fn pop_missing(&mut self) -> u32 {
        if self.missing <= 0
            || (self.missing < i64::from(self.attr.minreq) && !self.prebuf_active())
        {
            return 0;
        }
        let m = self.missing.min(i64::from(u32::MAX)) as u32;
        self.missing = 0;
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(maxlength: u32, tlength: u32, prebuf: u32, minreq: u32) -> Attr {
        Attr { maxlength, tlength, prebuf, minreq }
    }

    /// Attributes come out whole frames and consistent: `tlength` within
    /// `maxlength`, `minreq` within `tlength`, `prebuf` at most
    /// `tlength + frame - minreq`; `-1` takes the largest.
    #[test]
    fn attributes_are_made_consistent() {
        let q = Queue::new(4, vec![0; 4], attr(1001, 2000, u32::MAX, 3));
        assert_eq!(q.attr(), attr(1004, 1004, 1004, 4));
        let q = Queue::new(4, vec![0; 4], attr(4096, 2048, 100, 512));
        assert_eq!(q.attr(), attr(4096, 2048, 100, 512));
        let q = Queue::new(4, vec![0; 4], attr(4096, 2048, 4000, 512));
        assert_eq!(q.attr().prebuf, 2048 + 4 - 512);
    }

    /// The client is first asked for `tlength`; then, as the sink takes,
    /// for what it took once that is `minreq` or more.
    #[test]
    fn requests_follow_what_is_taken() {
        let mut q = Queue::new(4, vec![0; 4], attr(8192, 4096, 4096, 1024));
        assert_eq!(q.pop_missing(), 4096);
        assert_eq!(q.pop_missing(), 0);
        q.push(&[1; 4096]).unwrap();
        let mut out = Vec::new();
        assert_eq!(q.take(512, &mut out), 512);
        assert_eq!(q.pop_missing(), 0);
        assert_eq!(q.take(512, &mut out), 512);
        assert_eq!(q.pop_missing(), 1024);
        assert_eq!(out, vec![1; 1024]);
    }

    /// Nothing plays until `prebuf` is queued; read empty, it waits for
    /// `prebuf` again, its read index standing still.
    #[test]
    fn prebuffering() {
        let mut q = Queue::new(2, vec![0; 2], attr(4000, 2000, 1000, 200));
        let mut out = Vec::new();
        q.push(&[5; 998]).unwrap();
        assert!(!q.readable());
        assert_eq!(q.take(100, &mut out), 0);
        q.push(&[5; 2]).unwrap();
        assert!(q.readable());
        assert_eq!(q.take(2000, &mut out), 1000);
        assert!(!q.readable());
        assert_eq!(q.take(100, &mut out), 0);
        assert_eq!(q.read_index(), 1000);
        // Triggered, what it holds plays at once.
        q.push(&[6; 10]).unwrap();
        q.prebuf_disable();
        assert_eq!(q.take(100, &mut out), 10);
    }

    /// With no `prebuf`, an empty queue reads silence and time goes on:
    /// what is written for a time already past is dropped.
    #[test]
    fn without_prebuf_time_goes_on() {
        let mut q = Queue::new(2, vec![0x80, 0x80], attr(4000, 2000, 0, 200));
        let mut out = Vec::new();
        assert_eq!(q.take(10, &mut out), 10);
        assert_eq!(out, vec![0x80; 10]);
        q.push(&[1; 16]).unwrap();
        out.clear();
        assert_eq!(q.take(100, &mut out), 6);
        assert_eq!(out, vec![1; 6]);
    }

    /// Seeks place bytes: past the end leaves a gap of silence; back to
    /// the read index rewrites what is queued.
    #[test]
    fn seeks_place_bytes() {
        use crate::proto::seek::*;
        let mut q = Queue::new(1, vec![0], attr(100, 50, 1, 1));
        q.push(&[1, 1]).unwrap();
        q.seek(2, RELATIVE, true);
        q.push(&[2]).unwrap();
        q.seek(0, RELATIVE_ON_READ, false);
        q.push(&[3]).unwrap();
        q.seek(1, RELATIVE_END, false);
        q.push(&[4]).unwrap();
        let mut out = Vec::new();
        q.take(100, &mut out);
        assert_eq!(out, [3, 1, 0, 0, 2, 0, 4]);
        q.seek(10, ABSOLUTE, false);
        assert_eq!(q.write_index(), 10);
    }

    /// Past `maxlength`, a write is dropped and the write index moves on.
    #[test]
    fn overflow() {
        let mut q = Queue::new(1, vec![0], attr(8, 8, 1, 1));
        q.push(&[1; 6]).unwrap();
        assert_eq!(q.push(&[2; 4]), Err(Overflow));
        assert_eq!(q.write_index(), 10);
    }

    /// A flush drops what is queued; what it held is missing again.
    #[test]
    fn flush() {
        let mut q = Queue::new(1, vec![0], attr(100, 50, 10, 5));
        assert_eq!(q.pop_missing(), 50);
        q.push(&[1; 30]).unwrap();
        q.flush_write();
        assert_eq!(q.length(), 0);
        assert_eq!(q.pop_missing(), 30);
    }
}
