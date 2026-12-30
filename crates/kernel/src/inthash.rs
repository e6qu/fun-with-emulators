//! A hash of small integer keys (descriptors, ids, slots): their bits
//! mixed by a multiply, with no key. A guest that picks colliding keys
//! slows only lookups of its own; SipHash, the standard maps' default,
//! costs several times as much on the paths that look up a key per call.

use std::collections::HashMap;

/// The hasher ([`IntMap`]'s).
#[derive(Default)]
pub struct IntHash(u64);

impl std::hash::Hasher for IntHash {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(u64::from(b));
        }
    }
    fn write_u8(&mut self, v: u8) {
        self.write_u64(u64::from(v));
    }
    fn write_i32(&mut self, v: i32) {
        self.write_u64(v as u32 as u64);
    }
    fn write_u64(&mut self, v: u64) {
        let h = (self.0.rotate_left(5) ^ v).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        self.0 = h ^ (h >> 32);
    }
}

/// A map keyed by small integers, hashed by [`IntHash`].
pub type IntMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<IntHash>>;
