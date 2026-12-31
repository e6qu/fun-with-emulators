//! A guest instruction's access carried out by fwe at a host address that
//! holds the guest's memory elsewhere than its own address: the second view
//! of 4 KiB pages ([`crate::small`]) and the shadow of memory below 4 GiB
//! ([`crate::low`]). Each access of a register's size, aligned, is made as
//! one, as the instruction's own is (single-copy atomic); atomics are the
//! host's own on that memory.

use std::sync::atomic::Ordering;

/// `out.len()` bytes at host address `at` into `out`.
///
/// # Safety
///
/// `[at, at + out.len())` MUST be mapped readable in this process.
pub unsafe fn read(at: u64, out: &mut [u8]) {
    // SAFETY: [guest] the caller's: mapped and readable.
    unsafe {
        match out.len() {
            1 => out[0] = (at as *const u8).read_volatile(),
            2 if at.is_multiple_of(2) => {
                out.copy_from_slice(&(at as *const u16).read_volatile().to_ne_bytes());
            }
            4 if at.is_multiple_of(4) => {
                out.copy_from_slice(&(at as *const u32).read_volatile().to_ne_bytes());
            }
            8 if at.is_multiple_of(8) => {
                out.copy_from_slice(&(at as *const u64).read_volatile().to_ne_bytes());
            }
            16 if at.is_multiple_of(16) => {
                let lo = (at as *const u64).read_volatile();
                let hi = ((at + 8) as *const u64).read_volatile();
                out[..8].copy_from_slice(&lo.to_ne_bytes());
                out[8..].copy_from_slice(&hi.to_ne_bytes());
            }
            n => std::ptr::copy_nonoverlapping(at as *const u8, out.as_mut_ptr(), n),
        }
    }
}

/// `data` to host address `at`.
///
/// # Safety
///
/// `[at, at + data.len())` MUST be mapped writable in this process.
pub unsafe fn write(at: u64, data: &[u8]) {
    // SAFETY: [guest] the caller's: mapped and writable.
    unsafe {
        match data.len() {
            1 => (at as *mut u8).write_volatile(data[0]),
            2 if at.is_multiple_of(2) => {
                (at as *mut u16).write_volatile(u16::from_ne_bytes([data[0], data[1]]));
            }
            4 if at.is_multiple_of(4) => {
                let w = u32::from_ne_bytes(data.try_into().expect("4 bytes"));
                (at as *mut u32).write_volatile(w);
            }
            8 if at.is_multiple_of(8) => {
                let w = u64::from_ne_bytes(data.try_into().expect("8 bytes"));
                (at as *mut u64).write_volatile(w);
            }
            16 if at.is_multiple_of(16) => {
                let lo = u64::from_ne_bytes(data[..8].try_into().expect("8 bytes"));
                let hi = u64::from_ne_bytes(data[8..].try_into().expect("8 bytes"));
                (at as *mut u64).write_volatile(lo);
                ((at + 8) as *mut u64).write_volatile(hi);
            }
            n => std::ptr::copy_nonoverlapping(data.as_ptr(), at as *mut u8, n),
        }
    }
}

/// An atomic read-modify-write of `size` bytes at host address `at`: the
/// old value, `f` of it stored.
///
/// # Safety
///
/// `at` MUST be mapped writable and aligned for `size`.
pub unsafe fn atomic(at: u64, size: usize, f: impl Fn(u64) -> u64) -> u64 {
    macro_rules! rmw {
        ($a:ty, $t:ty) => {{
            // SAFETY: [guest] the caller's: mapped, writable and aligned.
            let a = unsafe { &*(at as *const $a) };
            let mut old = a.load(Ordering::SeqCst);
            loop {
                let new = f(old as u64) as $t;
                match a.compare_exchange(old, new, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(_) => return old as u64,
                    Err(o) => old = o,
                }
            }
        }};
    }
    match size {
        1 => rmw!(std::sync::atomic::AtomicU8, u8),
        2 => rmw!(std::sync::atomic::AtomicU16, u16),
        4 => rmw!(std::sync::atomic::AtomicU32, u32),
        _ => rmw!(std::sync::atomic::AtomicU64, u64),
    }
}

/// A compare-and-swap of `size` bytes (1 to 8, or 16: a pair's) at host
/// address `at`: the old value, `new` stored if that was `expected`.
///
/// # Safety
///
/// `at` MUST be mapped writable and aligned for `size`.
pub unsafe fn cas(at: u64, size: usize, expected: u128, new: u128) -> u128 {
    use std::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64};
    // SAFETY: [guest] the caller's: mapped, writable and aligned.
    unsafe {
        match size {
            1 => cas_word::<AtomicU8, u8>(at, expected as u8, new as u8) as u128,
            2 => cas_word::<AtomicU16, u16>(at, expected as u16, new as u16) as u128,
            4 => cas_word::<AtomicU32, u32>(at, expected as u32, new as u32) as u128,
            8 => cas_word::<AtomicU64, u64>(at, expected as u64, new as u64) as u128,
            _ => pair::compare_exchange(at, expected, new),
        }
    }
}

/// A compare-and-swap on an atomic of type `A` holding `T` at `at`.
///
/// # Safety
///
/// `at` MUST be mapped, writable and aligned for `A`.
unsafe fn cas_word<A: AtomicWord<T>, T: Copy>(at: u64, expected: T, new: T) -> T {
    // SAFETY: [guest] the caller's.
    let a = unsafe { &*(at as *const A) };
    a.cas(expected, new)
}

trait AtomicWord<T> {
    fn cas(&self, expected: T, new: T) -> T;
}

macro_rules! atomic_word {
    ($a:ty, $t:ty) => {
        impl AtomicWord<$t> for $a {
            fn cas(&self, expected: $t, new: $t) -> $t {
                match self.compare_exchange(expected, new, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(v) | Err(v) => v,
                }
            }
        }
    };
}
atomic_word!(std::sync::atomic::AtomicU8, u8);
atomic_word!(std::sync::atomic::AtomicU16, u16);
atomic_word!(std::sync::atomic::AtomicU32, u32);
atomic_word!(std::sync::atomic::AtomicU64, u64);

/// A 16-byte compare-and-swap (a pair's, `casp`'s), by `caspal` itself.
mod pair {
    /// The 16 bytes at `at` (aligned, writable): their old value, `new`
    /// stored if that was `expected`.
    #[cfg(target_arch = "aarch64")]
    pub fn compare_exchange(at: u64, expected: u128, new: u128) -> u128 {
        let (mut lo, mut hi) = (expected as u64, (expected >> 64) as u64);
        // SAFETY: [asm] a 16-byte aligned pair of words the caller holds
        // writable.
        unsafe {
            std::arch::asm!(
                "caspal x4, x5, x6, x7, [{at}]",
                at = in(reg) at,
                inout("x4") lo,
                inout("x5") hi,
                in("x6") new as u64,
                in("x7") (new >> 64) as u64,
                options(nostack),
            );
        }
        (lo as u128) | ((hi as u128) << 64)
    }
}
