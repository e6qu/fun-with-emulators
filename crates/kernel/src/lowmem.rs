//! Memory below 4 GiB for the native backend, which macOS keeps from every
//! arm64 program (its `__PAGEZERO`), backed elsewhere: a mapping the guest
//! makes there with `MAP_FIXED` lives in a *shadow*, 4 GiB of the room fwe
//! holds as its own, at the guest's address plus the shadow's start
//! ([`bias`]). The guest's addresses translate to it
//! ([`crate::uaccess`]), so the kernel's copies of guest memory, the
//! host's system calls given guest buffers and the memory calls on it reach
//! the shadow; an instruction of the guest's that reaches its own address
//! faults on the host, and the native backend carries it out on the shadow
//! (`fwe_native::low`), at a fault's cost.
//!
//! - **Only `MAP_FIXED`** is given such memory, and only where the process
//!   may map below `vm.mmap_min_addr` (4 GiB): to the guest the low 4 GiB
//!   are memory of the host's, which `MAP_FIXED` replaces, as it replaces
//!   any mapping on Linux; `MAP_FIXED_NOREPLACE` finds the
//!   place taken (`EEXIST`) and a hint is placed elsewhere, so a program
//!   that has another place for its memory (HotSpot's heap) goes there and
//!   runs at full speed.
//! - **Not code**: a low mapping or protection that asks for `PROT_EXEC`
//!   fails (`ENOMEM`, `EACCES` for `mprotect`), the reason in the trace.
//! - **The shadow is fwe's**: to the guest's own calls naming its host
//!   addresses, it is fwe's memory, which no call maps over, protects or
//!   unmaps, and `/proc/self/maps` lists it as the host's
//!   ([`crate::room::kept`]).
//! - **Unmapped**, a low range's shadow is held inaccessible again, and its
//!   translation goes: its addresses are the host's reserved ones again.
//!
//! A host `fork` child inherits the shadow and the translations; a process
//! that moves into a fresh fwe takes the shadow's start from its
//! translations ([`restored`]).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// The end of the guest's low memory: the lowest address macOS maps for an
/// arm64 program.
pub const TOP: u64 = 1 << 32;

/// Where the shadow starts (0: none yet): guest address `a` below [`TOP`]
/// is backed at `a + BIAS`.
static BIAS: AtomicU64 = AtomicU64::new(0);

/// The low ranges granted, as `(start, end)`, in order, apart.
pub(crate) static GRANTED: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// Where the shadow starts, if there is one.
pub fn bias() -> Option<u64> {
    match BIAS.load(Ordering::SeqCst) {
        0 => None,
        b => Some(b),
    }
}

/// Whether guest range `[addr, addr + len)` is low: wholly below [`TOP`].
pub fn low(addr: u64, len: u64) -> bool {
    addr.checked_add(len).is_some_and(|end| end <= TOP)
}

/// Whether host range `[host, host + len)` touches the shadow: fwe's own
/// memory to the guest's calls that name it.
pub fn touches_shadow(host: u64, len: u64) -> bool {
    bias().is_some_and(|b| host < b + TOP && host.saturating_add(len) > b)
}

/// Whether host range `[host, host + len)` lies wholly in the shadow.
pub fn in_shadow(host: u64, len: u64) -> bool {
    bias().is_some_and(|b| host >= b && host.saturating_add(len) <= b + TOP)
}

/// The shadow's start, the shadow taken from the room first if there is
/// none yet. None where the room is not held (no room: another host, or a
/// process whose program runs in the VM) or has no 4 GiB free.
#[cfg(target_os = "macos")]
fn shadow() -> Option<u64> {
    if let Some(b) = bias() {
        return Some(b);
    }
    // (One thread at a time: the caller holds `GRANTED`.)
    let b = crate::room::place(crate::room::HOST_END, TOP, crate::mm::host_page_size())?;
    BIAS.store(b, Ordering::SeqCst);
    Some(b)
}

#[cfg(not(target_os = "macos"))]
fn shadow() -> Option<u64> {
    None
}

/// Grant guest range `[addr, addr + len)` (low, on host pages): its
/// addresses translate to the shadow, where the caller maps it
/// (`MAP_FIXED`). Err with the reason where there is no shadow.
pub fn grant(addr: u64, len: u64) -> Result<(), &'static str> {
    debug_assert!(low(addr, len));
    let mut granted = GRANTED.lock().unwrap_or_else(|e| e.into_inner());
    let Some(b) = shadow() else {
        return Err("no 4 GiB of the room free for memory below 4 GiB");
    };
    let (mut s, mut e) = (addr, addr + len);
    granted.retain(|&(gs, ge)| {
        let apart = ge < s || gs > e;
        if !apart {
            s = s.min(gs);
            e = e.max(ge);
        }
        apart
    });
    let at = granted.partition_point(|&(gs, _)| gs < s);
    granted.insert(at, (s, e));
    crate::uaccess::add_translation(s, e - s, s + b);
    // The host's calls given guest buffers there are given the shadow's.
    crate::uaccess::translate_args();
    Ok(())
}

/// Let guest range `[addr, addr + len)` go: its shadow held inaccessible
/// again (none of it the room's), its addresses the host's own again.
pub fn release(addr: u64, len: u64) {
    let Some(b) = bias() else { return };
    let end = addr.saturating_add(len).min(TOP);
    if addr >= end {
        return;
    }
    let mut granted = GRANTED.lock().unwrap_or_else(|e| e.into_inner());
    let mut kept = Vec::with_capacity(granted.len() + 1);
    for &(s, e) in granted.iter() {
        if e <= addr || s >= end {
            kept.push((s, e));
            continue;
        }
        if s < addr {
            kept.push((s, addr));
        }
        if e > end {
            kept.push((end, e));
        }
    }
    *granted = kept;
    crate::uaccess::remove_translation(addr, end - addr);
    #[cfg(target_os = "macos")]
    if !crate::room::hold_place(addr + b, end - addr) {
        crate::trace::note_to_file(&format!(
            "fwe: the shadow of {addr:#x}..{end:#x} not held again: {}",
            std::io::Error::last_os_error()
        ));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = b;
}

/// The guest range a host range of the shadow backs.
pub fn guest_of(host: u64) -> Option<u64> {
    bias().filter(|&b| host >= b && host < b + TOP).map(|b| host - b)
}

/// In a process that moved into a fresh fwe, its translations restored: the
/// shadow's start and the ranges granted, from those of low addresses.
pub fn restored() {
    let mut granted = GRANTED.lock().unwrap_or_else(|e| e.into_inner());
    granted.clear();
    for (g, len, host) in crate::uaccess::translations() {
        if low(g, len) {
            BIAS.store(host - g, Ordering::SeqCst);
            granted.push((g, g + len));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_ranges_end_at_4_gib() {
        assert!(low(0x7ffe_0000, 0x1_0000));
        assert!(low(TOP - 0x4000, 0x4000));
        assert!(!low(TOP - 0x4000, 0x8000));
        assert!(!low(u64::MAX - 1, 4));
    }
}
