//! The heap of a fork in progress: the blocks the forking thread allocates
//! from the start of a guest's `fork` until the parent, or the child, is
//! done with it ([`Scope`]), packed in a region of their own.
//!
//! After a host `fork`, every page the parent writes is a copy made for it
//! (a fault), and every page the child touches is one too. The host
//! allocator gives each size of block pages of its own, and each of them
//! its metadata, so the few dozen small blocks a fork makes and lets go of
//! (the child's namespaces, its record, its limits) cost a page each, on
//! each side, on every fork. Here they lie together: blocks of a power of
//! two in bytes, carved from one reserved region and kept, once let go, on
//! a list of their size for the next fork, which takes the same ones
//! again.
//!
//! Only the thread in a [`Scope`] takes blocks from here (the kernel lock
//! keeps it the only one); any thread can let one go (a block can outlive
//! the fork), onto a list only that thread takes from.

use std::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering::*};

/// The region's size: reserved at once, its pages made as blocks are first
/// carved from them.
const LEN: usize = 64 << 20;
/// The smallest block, and its alignment.
const MIN: usize = 16;
/// The largest block: larger ones are the host allocator's.
const MAX: usize = 16 << 10;
/// Sizes of blocks, from [`MIN`] to [`MAX`].
const CLASSES: usize = (MAX / MIN).trailing_zeros() as usize + 1;

/// The thread in a [`Scope`] (its `pthread_self`), or 0.
static SCOPE: AtomicU64 = AtomicU64::new(0);
/// The region's start (0 before the first scope) and how much of it is
/// carved.
static BASE: AtomicUsize = AtomicUsize::new(0);
static CARVED: AtomicUsize = AtomicUsize::new(0);
/// Blocks let go, by size: each a list through its first word.
static FREE: [AtomicPtr<u8>; CLASSES] = [const { AtomicPtr::new(std::ptr::null_mut()) }; CLASSES];

/// While held, the calling thread's blocks are this heap's.
pub struct Scope(());

impl Scope {
    /// The calling thread's blocks are this heap's until the scope ends
    /// (its region reserved at the first).
    pub fn begin() -> Scope {
        if BASE.load(Relaxed) == 0 {
            // A failed reservation leaves the blocks the host allocator's.
            if let Ok(m) =
                crate::hostmap::HostMap::anonymous(LEN, libc::PROT_READ | libc::PROT_WRITE)
            {
                BASE.store(m.keep(), Relaxed);
            }
        }
        SCOPE.store(this_thread(), Relaxed);
        Scope(())
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        SCOPE.store(0, Relaxed);
    }
}

fn this_thread() -> u64 {
    // SAFETY: plain host call.
    unsafe { libc::pthread_self() as u64 }
}

/// The class of a block for `size` bytes aligned to `align`.
fn class(size: usize, align: usize) -> Option<usize> {
    let n = size.max(align).max(MIN).next_power_of_two();
    (n <= MAX).then(|| (n / MIN).trailing_zeros() as usize)
}

/// A block of `size` bytes aligned to `align`, if the calling thread is in
/// a [`Scope`] and the block is of a size kept here.
#[inline]
pub fn alloc(size: usize, align: usize) -> Option<*mut u8> {
    let s = SCOPE.load(Relaxed);
    if s == 0 || s != this_thread() {
        return None;
    }
    take(class(size, align)?)
}

fn take(c: usize) -> Option<*mut u8> {
    let base = BASE.load(Relaxed);
    if base == 0 {
        return None;
    }
    // Only this thread takes blocks, so the head it reads is one no other
    // thread takes from under it: others only push onto the list.
    let list = &FREE[c];
    let mut head = list.load(Acquire);
    while !head.is_null() {
        // SAFETY: a block on the list, let go, its first word the next.
        let next = unsafe { *(head as *const *mut u8) };
        match list.compare_exchange_weak(head, next, AcqRel, Acquire) {
            Ok(_) => return Some(head),
            Err(h) => head = h,
        }
    }
    // A new one, aligned to its size.
    let size = MIN << c;
    let at = CARVED.load(Relaxed).next_multiple_of(size);
    if at + size > LEN {
        return None;
    }
    CARVED.store(at + size, Relaxed);
    Some((base + at) as *mut u8)
}

/// Whether `p` is a block of this heap.
#[inline]
pub fn owns(p: *mut u8) -> bool {
    let base = BASE.load(Relaxed);
    base != 0 && (p as usize).wrapping_sub(base) < LEN
}

/// Let go of block `p`, of `size` bytes aligned to `align` ([`owns`] it).
///
/// # Safety
///
/// `p` MUST be a block of this heap that [`alloc`] gave for the same size
/// and alignment, not let go of before.
pub unsafe fn dealloc(p: *mut u8, size: usize, align: usize) {
    let c = class(size, align).expect("a block of this heap has a class");
    let list = &FREE[c];
    let mut head = list.load(Relaxed);
    loop {
        // SAFETY: the caller's block, of at least a word, now the list's.
        unsafe { *(p as *mut *mut u8) = head };
        match list.compare_exchange_weak(head, p, Release, Relaxed) {
            Ok(_) => return,
            Err(h) => head = h,
        }
    }
}

/// Whether a block of this heap given for `size` bytes aligned to `align`
/// holds `new` bytes as it is: a block of the same size would be given
/// for them (so that it is let go of onto the list of its own size).
pub fn holds(size: usize, align: usize, new: usize) -> bool {
    class(size, align) == class(new, align)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Blocks are taken only in a scope, by its thread; one let go is the
    /// next of its size; other threads' blocks are the host's.
    #[test]
    fn a_scope_takes_and_reuses_its_blocks() {
        assert!(alloc(64, 8).is_none());
        let scope = Scope::begin();
        let a = alloc(40, 8).unwrap();
        let b = alloc(64, 8).unwrap();
        assert!(owns(a) && owns(b) && a != b);
        assert_eq!(a as usize % 64, 0);
        let big = alloc(MAX + 1, 8);
        assert!(big.is_none());
        std::thread::spawn(|| assert!(alloc(64, 8).is_none())).join().unwrap();
        // SAFETY: blocks taken above for these sizes.
        unsafe { dealloc(a, 40, 8) };
        assert_eq!(alloc(33, 8), Some(a));
        let page = alloc(100, 4096).unwrap();
        assert_eq!(page as usize % 4096, 0);
        assert!(holds(40, 8, 64) && !holds(40, 8, 65));
        drop(scope);
        assert!(alloc(64, 8).is_none());
        assert!(!owns(std::ptr::null_mut()));
    }
}
