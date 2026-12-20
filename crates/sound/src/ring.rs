//! A ring of samples between one producer and one consumer on another
//! thread, neither waiting for the other: the server's mixer and CoreAudio's
//! render callback (or the input's callback and the server).

use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A ring of `f32` samples. Its counters count every sample pushed and
/// popped; a sample's slot is its count modulo the capacity.
pub struct Ring {
    slots: Box<[UnsafeCell<f32>]>,
    pushed: AtomicUsize,
    popped: AtomicUsize,
}

// SAFETY: [ptr] one producer writes only the slots past what it pushed and one
// consumer reads only those pushed and not yet popped; the counters, stored
// with release ordering after the slots and loaded with acquire ordering
// before them, hand each slot from one to the other.
unsafe impl Sync for Ring {}

impl Ring {
    /// A ring of `capacity` samples.
    pub fn new(capacity: usize) -> Ring {
        Ring {
            slots: (0..capacity.max(1)).map(|_| UnsafeCell::new(0.0)).collect(),
            pushed: AtomicUsize::new(0),
            popped: AtomicUsize::new(0),
        }
    }

    /// Samples in it now.
    pub fn len(&self) -> usize {
        let pushed = self.pushed.load(Ordering::Acquire);
        pushed.wrapping_sub(self.popped.load(Ordering::Acquire))
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Push as many of `samples` as there is room for (the producer's
    /// call): how many.
    pub fn push(&self, samples: &[f32]) -> usize {
        let pushed = self.pushed.load(Ordering::Relaxed);
        let room = self.capacity() - pushed.wrapping_sub(self.popped.load(Ordering::Acquire));
        let n = samples.len().min(room);
        for (i, &s) in samples[..n].iter().enumerate() {
            let slot = &self.slots[pushed.wrapping_add(i) % self.capacity()];
            // SAFETY: [ptr] a slot past what was pushed and within the room the
            // consumer has left: the consumer does not read it until the
            // count below hands it over.
            unsafe { *slot.get() = s };
        }
        self.pushed.store(pushed.wrapping_add(n), Ordering::Release);
        n
    }

    /// Push as many whole frames of `frame` samples of `samples` as there
    /// is room for (the producer's call): how many samples. A frame is
    /// never cut, so the consumer's channels stay in their places.
    pub fn push_frames(&self, samples: &[f32], frame: usize) -> usize {
        let room = self.capacity() - self.len();
        let n = samples.len().min(room) / frame.max(1) * frame.max(1);
        self.push(&samples[..n])
    }

    /// Pop as many samples as fit in `out` (the consumer's call): how many.
    pub fn pop(&self, out: &mut [f32]) -> usize {
        let popped = self.popped.load(Ordering::Relaxed);
        let have = self.pushed.load(Ordering::Acquire).wrapping_sub(popped);
        let n = out.len().min(have);
        for (i, o) in out[..n].iter_mut().enumerate() {
            let slot = &self.slots[popped.wrapping_add(i) % self.capacity()];
            // SAFETY: [ptr] a slot pushed and not yet popped: the producer does
            // not write it again until the count below frees it.
            *o = unsafe { *slot.get() };
        }
        self.popped.store(popped.wrapping_add(n), Ordering::Release);
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_come_out_in_order() {
        let r = Ring::new(5);
        assert_eq!(r.push(&[1.0, 2.0, 3.0]), 3);
        let mut out = [0.0; 2];
        assert_eq!(r.pop(&mut out), 2);
        assert_eq!(out, [1.0, 2.0]);
        // Round the end, and full.
        assert_eq!(r.push(&[4.0, 5.0, 6.0, 7.0, 8.0]), 4);
        assert_eq!(r.len(), 5);
        let mut out = [0.0; 6];
        assert_eq!(r.pop(&mut out), 5);
        assert_eq!(out[..5], [3.0, 4.0, 5.0, 6.0, 7.0]);
        assert!(r.is_empty());
    }

    /// Frames go whole or not at all.
    #[test]
    fn whole_frames() {
        let r = Ring::new(5);
        assert_eq!(r.push_frames(&[1.0, 2.0, 3.0, 4.0, 5.0, 6.0], 2), 4);
        assert_eq!(r.push_frames(&[7.0, 8.0], 2), 0);
        assert_eq!(r.len(), 4);
    }

    /// A producer and a consumer on two threads pass every sample once, in
    /// order.
    #[test]
    fn across_threads() {
        let r = std::sync::Arc::new(Ring::new(64));
        let producer = {
            let r = r.clone();
            std::thread::spawn(move || {
                let mut next = 0.0f32;
                while next < 100_000.0 {
                    let batch: Vec<f32> = (0..7).map(|i| next + i as f32).collect();
                    next += r.push(&batch) as f32;
                }
            })
        };
        let mut want = 0.0f32;
        let mut buf = [0.0; 13];
        while want < 100_000.0 {
            let n = r.pop(&mut buf);
            for &x in &buf[..n] {
                assert_eq!(x, want);
                want += 1.0;
            }
        }
        producer.join().unwrap();
    }
}
