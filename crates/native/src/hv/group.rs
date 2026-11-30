//! Address spaces VM processes share ([`fwe_kernel::mmgroup`]): a process
//! a VM process makes with `CLONE_VM` and without `CLONE_THREAD` or
//! `CLONE_VFORK` (gVisor's systrap stubs) runs in its maker's address
//! space. It is a new fwe with a VM of its own, so the group's address
//! space is the same in each member's VM.
//!
//! - **Memory.** Every member's slab is the one memory object
//!   ([`super::window::reserve_shared`]), at the same host address, and so
//!   at the same IPA in each VM. A shared segment is the same file's pages
//!   in each, mapped at the same IPA.
//! - **Records and tables.** Each member keeps its own records of the
//!   mappings ([`super::mem`]), the slab's use ([`super::window`]) and its
//!   own stage-1 tables, alike in every member: a change is made under the
//!   group's lock, and its maker sends the others what it did ([`share`]):
//!   the kernel's records of the ranges it touched, and the VM's — the
//!   mappings there, the slab ranges it claimed and gave back, the segments
//!   it made and let go. Each member makes its own so ([`adopt_change`])
//!   before the change returns.
//! - **TLBs.** A member's vCPUs might still hold translations a change took
//!   away, which another member's flush does not reach (each VM has its own
//!   TLB tags). So the maker and each member settle theirs before the
//!   change returns ([`super::vm::settle`]): every vCPU is stopped once and
//!   flushes before it runs guest code again. What the change gave back is
//!   then given back at once in every member, and their records stay alike.
//! - **Joining and leaving.** The maker of a new member is in the group
//!   (one of its own if it was in none, with its helper thread,
//!   [`crate::mmgroup`]) and holds its lock until the child has joined. The
//!   child is started as a fork child is ([`super::fork`]), given the
//!   slab's object in place of a copy, and the maker's records; it joins
//!   through the native backend's transport. `execve` and the end of a
//!   member take it out ([`crate::mmgroup::leave`]); a fork child of a
//!   member is a process of its own, its memory a copy.

use super::mem::{self, Area, Back, Source};
use super::window;
use crate::mach::{Port, fileport_makefd, fileport_makeport};
use fwe_kernel::mmgroup::Change;
use fwe_kernel::snapshot::{Dec, Enc};
use fwe_kernel::vmas::Piece;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};

/// Guest ranges changed outside a system call that changes memory (a
/// private file view's page written, [`changing`]), sent with the next
/// change this process passes on.
static EXTRA: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// A segment made by a change: its id and what the others map.
#[derive(Debug)]
pub struct NewSegment {
    pub id: u64,
    pub len: u64,
    pub ipa: u64,
    pub file: Arc<OwnedFd>,
    pub file_offset: u64,
    pub writable: bool,
    pub private: bool,
    pub key: Option<(u64, u64, u64)>,
}

/// What a change did to the VM's records, beside the kernel's.
#[derive(Debug, Default)]
pub struct VmChange {
    /// The slab's ranges claimed and given back, in order.
    pub ops: Vec<window::Op>,
    /// Segments made, and segments let go (by id).
    pub added: Vec<NewSegment>,
    pub gone: Vec<u64>,
    /// The guest ranges touched and the mappings in each now.
    pub ranges: Vec<(u64, u64, Vec<Piece<Area>>)>,
    /// The next segment's id, the break's slab range and how far up it has
    /// held data.
    pub next_segment: u64,
    pub brk_range: (u64, u64),
    pub brk_high: u64,
}

/// Run `f`, a change of guest range `[start, end)` made outside a system
/// call that changes memory, as a change of the group's address space:
/// under its lock, passed on to the other members after. In no group,
/// just `f`.
pub fn changing<T>(start: u64, end: u64, f: impl FnOnce() -> T) -> T {
    if fwe_kernel::mmgroup::group() == 0 {
        return f();
    }
    // `None` when this thread holds it already: the call it is in passes
    // the range on with its own.
    let held = fwe_kernel::mmgroup::lock();
    let r = f();
    EXTRA.lock().unwrap_or_else(|e| e.into_inner()).push((start, end));
    if held.is_some()
        && let Err(e) = share(&[])
    {
        note_failure(e);
    }
    drop(held);
    r
}

fn note_failure(e: i32) {
    super::record::Line::new().bytes(b"group change not passed on: errno ").dec(e as u64).emit();
}

/// Pass `changes` (the kernel's records of the ranges a change touched),
/// and the VM's of the same ranges, to every other member, each of which
/// makes them its own before this returns. First this process's own TLBs
/// settle, so what the change gave back is given back now, with the
/// change. An errno if a member could not.
pub fn share(changes: &[Change]) -> Result<(), i32> {
    super::vm::settle();
    let mut ranges: Vec<(u64, u64)> = changes.iter().map(|c| (c.start, c.end)).collect();
    ranges.extend(EXTRA.lock().unwrap_or_else(|e| e.into_inner()).drain(..));
    let vm_change = {
        let mut g = mem::mem();
        let Some(m) = g.as_mut() else { return Ok(()) };
        m.group_change(&ranges)
    };
    let (kernel_bytes, held) = Change::encode(changes);
    let mut files: Vec<Arc<OwnedFd>> = held.iter().map(|h| h.0.clone()).collect();
    let kernel_files = files.len();
    let vm_bytes = encode(&vm_change, &mut files);
    let mut e = Enc::new();
    e.u64(kernel_files as u64);
    e.bytes(&kernel_bytes);
    e.bytes(&vm_bytes);
    let bytes = e.into_bytes();
    let ports: Vec<Port> = files
        .iter()
        .map(|f| {
            let mut p: Port = 0;
            // SAFETY: a send right naming the file of a descriptor of ours.
            if unsafe { fileport_makeport(f.as_raw_fd(), &mut p) } == 0 { p } else { 0 }
        })
        .collect();
    let r = crate::mmgroup::share_vm(&ports, &bytes);
    for p in ports {
        if p != 0 {
            // SAFETY: the send rights made above, each copied into the
            // messages sent.
            unsafe { crate::mach::mach_port_deallocate(crate::mach::task(), p) };
        }
    }
    r
}

/// Make a change another member sent ([`share`]) this process's: 0, or a
/// Linux errno.
pub fn adopt_change(ports: &[Port], data: &[u8]) -> i32 {
    // A process ending by a way that did not leave the group first (fwe's
    // own fatal error) maps nothing more into a VM going or gone, and its
    // teardown waits for a change under way.
    if !super::backend::adopting() {
        return 0;
    }
    let r = adopt_now(ports, data);
    super::backend::adopted();
    r
}

fn adopt_now(ports: &[Port], data: &[u8]) -> i32 {
    let files: Vec<Option<Arc<OwnedFd>>> = ports
        .iter()
        .map(|&p| {
            if p == 0 {
                return None;
            }
            // SAFETY: a descriptor made from a file port we were sent.
            let fd = unsafe { fileport_makefd(p) };
            let fd = fwe_kernel::fdtable::reserve(fd).ok()?;
            // SAFETY: a fresh descriptor of ours, owned from here.
            Some(Arc::new(unsafe { OwnedFd::from_raw_fd(fd) }))
        })
        .collect();
    let mut d = Dec::new(data);
    let kernel_files = d.u64() as usize;
    let kernel_bytes = d.bytes();
    let vm_bytes = d.bytes();
    if d.finish().is_err() || kernel_files > files.len() {
        return fwe_abi::errno::EINVAL;
    }
    let held: Vec<Option<fwe_kernel::maps::HeldFile>> =
        files[..kernel_files].iter().map(|f| f.clone().map(fwe_kernel::maps::HeldFile)).collect();
    let Ok(changes) = Change::decode(&kernel_bytes, &held) else {
        return fwe_abi::errno::EINVAL;
    };
    let Ok(vm_change) = decode(&vm_bytes, &files[kernel_files..]) else {
        return fwe_abi::errno::EINVAL;
    };
    fwe_kernel::mm::adopt_records(&changes);
    match mem::adopt(vm_change) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// The index of `file` in `files`, added if new.
fn file_index(files: &mut Vec<Arc<OwnedFd>>, file: &Arc<OwnedFd>) -> u64 {
    if let Some(i) = files.iter().position(|f| Arc::ptr_eq(f, file)) {
        return i as u64;
    }
    files.push(file.clone());
    (files.len() - 1) as u64
}

fn encode(c: &VmChange, files: &mut Vec<Arc<OwnedFd>>) -> Vec<u8> {
    let base = files.len() as u64;
    let mut e = Enc::new();
    e.u64(c.ops.len() as u64);
    for op in &c.ops {
        let (kind, a, b) = match *op {
            window::Op::Claim(a, b) => (0, a, b),
            window::Op::Release(a, b) => (1, a, b),
        };
        e.u8(kind);
        e.u64(a);
        e.u64(b);
    }
    e.u64(c.added.len() as u64);
    for s in &c.added {
        for v in [s.id, s.len, s.ipa] {
            e.u64(v);
        }
        e.u64(file_index(files, &s.file) - base);
        e.u64(s.file_offset);
        e.bool(s.writable);
        e.bool(s.private);
        mem::save_key(&mut e, s.key);
    }
    e.u64(c.gone.len() as u64);
    for &id in &c.gone {
        e.u64(id);
    }
    e.u64(c.ranges.len() as u64);
    for (start, end, pieces) in &c.ranges {
        e.u64(*start);
        e.u64(*end);
        e.u64(pieces.len() as u64);
        for p in pieces {
            e.u64(p.start);
            e.u64(p.end);
            e.u64(p.value.prot);
            match p.value.back {
                Back::Slab { host } => {
                    e.u8(0);
                    e.u64(host);
                }
                Back::Segment { id, off } => {
                    e.u8(1);
                    e.u64(id);
                    e.u64(off);
                }
            }
            match &p.value.source {
                Some(s) => {
                    e.bool(true);
                    e.u64(file_index(files, s.file()) - base);
                    e.u64(s.offset());
                }
                None => e.bool(false),
            }
        }
    }
    for v in [c.next_segment, c.brk_range.0, c.brk_range.1, c.brk_high] {
        e.u64(v);
    }
    e.into_bytes()
}

fn decode(bytes: &[u8], files: &[Option<Arc<OwnedFd>>]) -> Result<VmChange, String> {
    let file = |i: u64| -> Result<Arc<OwnedFd>, String> {
        files.get(i as usize).cloned().flatten().ok_or_else(|| "a file did not arrive".into())
    };
    let mut d = Dec::new(bytes);
    let mut c = VmChange::default();
    for _ in 0..d.count(17) {
        let (kind, a, b) = (d.u8(), d.u64(), d.u64());
        c.ops.push(if kind == 0 { window::Op::Claim(a, b) } else { window::Op::Release(a, b) });
    }
    for _ in 0..d.count(42) {
        let (id, len, ipa) = (d.u64(), d.u64(), d.u64());
        let f = file(d.u64())?;
        let (file_offset, writable, private) = (d.u64(), d.bool(), d.bool());
        let key = mem::load_key(&mut d);
        c.added.push(NewSegment { id, len, ipa, file: f, file_offset, writable, private, key });
    }
    for _ in 0..d.count(8) {
        c.gone.push(d.u64());
    }
    for _ in 0..d.count(24) {
        let (start, end) = (d.u64(), d.u64());
        let mut pieces = Vec::new();
        for _ in 0..d.count(26) {
            let (ps, pe, prot) = (d.u64(), d.u64(), d.u64());
            let back = if d.u8() == 0 {
                Back::Slab { host: d.u64() }
            } else {
                Back::Segment { id: d.u64(), off: d.u64() }
            };
            let source = if d.bool() {
                let f = file(d.u64())?;
                Some(Source::new(f, d.u64()))
            } else {
                None
            };
            pieces.push(Piece { start: ps, end: pe, value: Area { prot, back, source } });
        }
        c.ranges.push((start, end, pieces));
    }
    c.next_segment = d.u64();
    c.brk_range = (d.u64(), d.u64());
    c.brk_high = d.u64();
    d.finish()?;
    Ok(c)
}
