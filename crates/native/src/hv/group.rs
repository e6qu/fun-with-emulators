//! Address spaces VM processes share ([`fwe_kernel::mmgroup`]): a process
//! a VM process makes with `CLONE_VM` and without `CLONE_THREAD` or
//! `CLONE_VFORK` (gVisor's systrap stubs) runs in its maker's address
//! space. It is a new fwe with a VM of its own, so the group's address
//! space is the same in each member's VM.
//!
//! - **Memory.** Every member's slab is the one memory object
//!   ([`super::window::reserve`]), at the same host address, and so
//!   at the same IPA in each VM. A shared segment is the same file's pages
//!   in each, mapped at the same IPA.
//! - **Records and tables.** Each member keeps its own records of the
//!   mappings ([`super::mem`]), the slab's use ([`super::window`]) and its
//!   own stage-1 tables, alike in every member: a change is made under the
//!   group's lock, and its maker sends the others what it did ([`share`]):
//!   the kernel's records of the ranges it touched, and the VM's — the
//!   mappings there, the slab ranges it claimed and gave back, the segments
//!   it made and let go. Each member makes its own so ([`adopt_change`])
//!   before the change returns, or is killed: its records can no longer
//!   be the group's. What is changed under the lock and not passed on by
//!   the call goes as the lock is let go ([`released`]), so every member
//!   makes the changes in the order the lock made them.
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
//!   through the native backend's transport. So does a member's vfork
//!   child, for as long as its parent waits. `execve` and the end of a
//!   member take it out ([`leave`]), its vCPUs stopped for good first; a
//!   fork child of a member is a process of its own, its memory a copy.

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
    pub ipa: super::vm::Ipa,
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

/// Threads that found this process in no group and change the slab's
/// ranges as one not in a group ([`ungrouped`]), and whether a group is
/// forming ([`forming`]): none forms while one of them is under way, so
/// none of their changes falls in the group's time unlogged
/// ([`super::window`]'s `log`).
static UNGROUPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static FORMING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// While held, this process is in no group and none forms.
pub(super) struct Ungrouped;

impl Drop for Ungrouped {
    fn drop(&mut self) {
        UNGROUPED.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// [`Ungrouped`] if this process is in no group (waiting out one that is
/// forming), `None` if it is in one.
pub(super) fn ungrouped() -> Option<Ungrouped> {
    use std::sync::atomic::Ordering::SeqCst;
    loop {
        UNGROUPED.fetch_add(1, SeqCst);
        if !FORMING.load(SeqCst) {
            if fwe_kernel::mmgroup::group() == 0 {
                return Some(Ungrouped);
            }
            UNGROUPED.fetch_sub(1, SeqCst);
            return None;
        }
        UNGROUPED.fetch_sub(1, SeqCst);
        while FORMING.load(SeqCst) {
            std::thread::yield_now();
        }
    }
}

/// Make this process a group's (`set`, which sets the group), once no
/// thread is under way as one in no group ([`ungrouped`]).
pub fn forming(set: impl FnOnce()) {
    use std::sync::atomic::Ordering::SeqCst;
    FORMING.store(true, SeqCst);
    while UNGROUPED.load(SeqCst) != 0 {
        std::thread::yield_now();
    }
    set();
    FORMING.store(false, SeqCst);
}

/// Run `f`, a change of guest range `[start, end)` made outside a system
/// call that changes memory, as a change of the group's address space:
/// under its lock, passed on to the other members after. In no group,
/// just `f`.
pub fn changing<T>(start: u64, end: u64, f: impl FnOnce() -> T) -> T {
    if let Some(_alone) = ungrouped() {
        return f();
    }
    // `None` when this thread holds it already: the call it is in passes
    // the range on with its own.
    let held = fwe_kernel::mmgroup::lock();
    let r = f();
    // Whole pages, as the change was made: the members' tables and records
    // change by the page.
    let page = super::pagetables::PAGE;
    let whole =
        (start & !(page - 1), end.checked_add(page - 1).map_or(!(page - 1), |e| e & !(page - 1)));
    EXTRA.lock().unwrap_or_else(|e| e.into_inner()).push(whole);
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
            // SAFETY: [ffi] a send right naming the file of a descriptor of
            // ours.
            if unsafe { fileport_makeport(f.as_raw_fd(), &mut p) } == 0 { p } else { 0 }
        })
        .collect();
    let r = crate::mmgroup::share_vm(&ports, &bytes);
    for p in ports {
        if p != 0 {
            // SAFETY: [ffi] the send rights made above, each copied into the
            // messages sent.
            unsafe { crate::mach::mach_port_deallocate(crate::mach::task(), p) };
        }
    }
    r
}

/// Make a change another member sent ([`share`]) this process's: 0, once
/// it is. A process that cannot make it ends, killed, before this returns
/// ([`super::backend::killed_by_group`]): its vCPUs could otherwise run on
/// through what the change took away, which the sender reuses as soon as
/// this returns. One that is ending stops its vCPUs first, for the same
/// reason, and makes nothing more.
pub fn adopt_change(ports: &[Port], data: &[u8]) -> i32 {
    if super::backend::ending() {
        super::backend::stop_guest();
        return 0;
    }
    match adopt_now(ports, data) {
        0 => 0,
        e => super::backend::killed_by_group(e),
    }
}

/// Take this process out of its group, its vCPUs stopped for good: none
/// runs on through what a member that no longer tells it takes away
/// ([`crate::mmgroup::leave`]).
pub fn leave(_stopped: &super::backend::GuestStopped) {
    crate::mmgroup::leave();
}

/// Whether this process has made changes of the slab's ranges or its
/// segments, or outside a system call ([`changing`]), that it has not
/// passed on.
fn pending() -> bool {
    !EXTRA.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
        || window::has_ops()
        || mem::mem().as_ref().is_some_and(|m| m.has_segment_changes())
}

/// Under the group's lock, before a fork takes this process's records:
/// this process's TLBs settled, so what earlier changes gave back is given
/// back now ([`super::vm::settle`]), and what is not yet passed on passed
/// on to the members there are.
pub fn pass_on_now() {
    super::vm::settle();
    if pending()
        && let Err(e) = share(&[])
    {
        note_failure(e);
    }
}

/// The group's lock is let go ([`fwe_kernel::mmgroup::on_release`]): what
/// was changed under it and not yet passed on (a call that failed after
/// it claimed and gave back slab ranges, a change outside a system call
/// nested in another hold) is passed on now, so every change reaches the
/// others in the order the lock made them.
pub fn released() {
    if fwe_kernel::mmgroup::group() != 0
        && pending()
        && let Err(e) = share(&[])
    {
        note_failure(e);
    }
}

fn adopt_now(ports: &[Port], data: &[u8]) -> i32 {
    let files: Vec<Option<Arc<OwnedFd>>> = ports
        .iter()
        .map(|&p| {
            if p == 0 {
                return None;
            }
            // Out of the guest's range before a guest call can close or
            // replace its number.
            let fd = fwe_kernel::fdtable::made_aside(|| {
                // SAFETY: [ffi] a descriptor made from a file port we were
                // sent.
                unsafe { fileport_makefd(p) }
            })
            .ok()?;
            // SAFETY: [ffi] a fresh descriptor of ours, owned from here.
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
        for v in [s.id, s.len, s.ipa.raw()] {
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
        let (id, len, ipa) = (d.u64(), d.u64(), super::vm::Ipa::new(d.u64()));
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
