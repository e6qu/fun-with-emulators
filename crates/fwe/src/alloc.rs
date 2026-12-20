//! fwe's memory allocator: the host's (`malloc`), but for blocks of
//! [`MAPPED_FROM`] bytes or more, each mapped on its own (and grown where
//! it is when the host pages after it are free), and for the small
//! blocks a guest's `fork` allocates as it is made, packed in a heap of
//! their own ([`fwe_kernel::forkheap`]).
//!
//! A guest's `fork` is a host `fork` of fwe, and every page fwe has written
//! in the host allocator's regions makes it dearer, freed or not: about 120
//! instructions a KiB (200,000 for a 1.5 MB program read into memory; mapped
//! on its own, the same memory adds nothing). fwe's few large blocks (a
//! program's bytes, a cache entry read whole) are therefore mapped each on
//! its own.
//!
//! A debug build ends the process if a host signal handler that interrupted
//! fwe's own code allocates or frees ([`fwe_kernel::host::NoAllocation`]):
//! that code might have been inside the host allocator.

use fwe_kernel::forkheap;
use std::alloc::{GlobalAlloc, Layout, System};

/// The size from which a block is mapped on its own: the host allocator's
/// "medium" blocks start here.
const MAPPED_FROM: usize = 32 << 10;

/// The host's page size, the most a mapping's start is aligned to.
const PAGE: usize = 16 << 10;

pub struct Allocator;

/// In a debug build: end the process, saying why, if the calling thread
/// is in a signal handler, which MUST NOT allocate.
#[inline(always)]
fn not_in_a_handler() {
    #[cfg(debug_assertions)]
    if fwe_kernel::host::allocation_forbidden() {
        const WHY: &[u8] = b"fwe: an allocation in a signal handler that interrupted fwe\n";
        // SAFETY: [ffi] a write of a static message, then the end of the
        // process by `SIGABRT` at its default action (fwe's handler for it is
        // where the allocation might be).
        unsafe {
            libc::write(2, WHY.as_ptr().cast(), WHY.len());
            libc::signal(libc::SIGABRT, libc::SIG_DFL);
            let mut abrt = fwe_kernel::host::empty_sigset();
            libc::sigaddset(&mut abrt, libc::SIGABRT);
            fwe_kernel::host::unblock_signals(&abrt);
            libc::abort();
        }
    }
}

fn mapped(l: Layout) -> bool {
    l.size() >= MAPPED_FROM && l.align() <= PAGE
}

// SAFETY: [ptr] blocks are from `System` or from a mapping of their own, made
// and let go by the same test of their layout; a mapping is page-aligned and
// zero-filled, as `alloc_zeroed` needs.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        not_in_a_handler();
        if let Some(p) = forkheap::alloc(l.size(), l.align()) {
            return p;
        }
        if !mapped(l) {
            // SAFETY: [ffi] the caller's layout, as `GlobalAlloc` asks.
            return unsafe { System.alloc(l) };
        }
        // A mapping of its own, kept as the block until `dealloc` (which
        // allocates nothing: a `GlobalAlloc` cannot).
        fwe_kernel::hostmap::HostMap::anonymous(l.size(), libc::PROT_READ | libc::PROT_WRITE)
            .map_or(std::ptr::null_mut(), |m| m.keep() as *mut u8)
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        not_in_a_handler();
        if let Some(p) = forkheap::alloc(l.size(), l.align()) {
            // SAFETY: [ptr] a block of at least the layout's size, the caller's
            // now; one let go before holds what it held.
            unsafe { p.write_bytes(0, l.size()) };
            return p;
        }
        if !mapped(l) {
            // SAFETY: [ptr] the caller's layout.
            return unsafe { System.alloc_zeroed(l) };
        }
        // SAFETY: [ffi] as `alloc`; a new mapping reads as zero.
        unsafe { self.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        not_in_a_handler();
        if forkheap::owns(p) {
            // SAFETY: [ptr] a block the fork's heap gave for this layout.
            return unsafe { forkheap::dealloc(p, l.size(), l.align()) };
        }
        if !mapped(l) {
            // SAFETY: [ptr] a block `System` made for this layout.
            return unsafe { System.dealloc(p, l) };
        }
        // SAFETY: [ptr] the block's own mapping, of its size, which `alloc`
        // kept.
        drop(unsafe { fwe_kernel::hostmap::HostMap::reclaim(p as usize, l.size()) });
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        not_in_a_handler();
        // SAFETY: [ptr] the caller's layout and size, as `GlobalAlloc` asks.
        let new = unsafe { Layout::from_size_align_unchecked(size, l.align()) };
        if forkheap::owns(p) && forkheap::holds(l.size(), l.align(), size) {
            return p;
        }
        if !forkheap::owns(p) && !mapped(l) && !mapped(new) {
            // SAFETY: [ptr] a block `System` made for `l`.
            return unsafe { System.realloc(p, l, size) };
        }
        // A mapping of its own grown where it is, if the pages after it are
        // free: a vector doubling past many MiB (the translator's blocks)
        // would otherwise zero a new mapping's pages and copy every byte.
        #[cfg(target_os = "macos")]
        if !forkheap::owns(p) && mapped(l) && size > l.size() {
            // SAFETY: [ptr] the block's own mapping, of its size, which `alloc`
            // kept; kept again, grown or not.
            let mut m = unsafe { fwe_kernel::hostmap::HostMap::reclaim(p as usize, l.size()) };
            let grown = m.grow_in_place(size);
            m.keep();
            if grown {
                return p;
            }
        }
        // SAFETY: [ffi] a new block of the new layout, the old one's bytes
        // copied into it, and the old one let go.
        unsafe {
            let q = self.alloc(new);
            if !q.is_null() {
                std::ptr::copy_nonoverlapping(p, q, l.size().min(size));
                self.dealloc(p, l);
            }
            q
        }
    }
}
