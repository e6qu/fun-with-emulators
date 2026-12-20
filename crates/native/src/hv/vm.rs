//! The VM: its guest-physical (IPA) layout, stage 2, the guest's stage-1
//! page tables, and the code fwe runs at EL1.
//!
//! Stage 2 is set up once, when the VM is made, and never changes while it
//! runs (only a shared segment adds or removes a mapping of its own): the
//! framework keeps the host pages it found at mapping time, and the
//! runtimes that run Linux programs this way without trouble (hyper-linux,
//! elfuse) never change it either. The IPA space holds, in order:
//!
//! - the slab ([`super::window`]): all private guest memory, at IPA
//!   `host - window::LO`;
//! - room for shared segments (`MAP_SHARED` memory, each mapped once);
//! - fwe's region at the top: the page-table pool and the code page.
//!
//! What the guest sees is its stage-1 tables ([`super::pagetables`], 4 KiB
//! pages): guest `mmap`, `munmap` and `mprotect` edit them, and nothing
//! else. The guest's addresses translate to IPAs; a guest page whose host
//! memory is in the slab at the same address (most of them) sits at IPA
//! `va - window::LO`.
//!
//! The code page, mapped for EL1 only at the top of the guest's address
//! space, holds the exception vector — every exception the guest takes at
//! EL0 runs `hvc #2`, so the vCPU stops and the backend reads `ESR_EL1` —
//! and the TLB stub: after the tables lost a translation, a vCPU resumes
//! through it, so `tlbi vmalle1is` invalidates every vCPU's TLBs before the
//! guest goes on (see [`Flush`]).

use super::ffi::*;
pub use super::pagetables::Ipa;
use super::pagetables::{Bounds, PAGE, PageTables, Perms, Pool, VA_LIMIT};
use super::window;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard, OnceLock};

/// The host's page size, the granule of stage 2.
const HOST_PAGE: u64 = 16 << 10;
/// fwe's region: the page-table pool, then the code page.
const POOL_SIZE: u64 = 512 << 20;
const SYS_SIZE: u64 = POOL_SIZE + HOST_PAGE;
/// Where the code page sits in the guest's address space (EL1 only).
pub const CODE_VA: u64 = VA_LIMIT - PAGE;
/// The TLB stub's offset in the code page, after the sixteen vectors.
const STUB_OFF: u64 = 0x800;

/// The IPA layout of this process's VM.
#[derive(Debug, Clone, Copy)]
pub struct Layout {
    pub ipa_bits: u32,
    /// Bytes of slab (the window's size).
    pub slab: u64,
    /// IPA range for shared segments.
    pub seg_base: Ipa,
    pub seg_end: Ipa,
    /// IPA of fwe's region.
    pub sys: Ipa,
}

static LAYOUT: OnceLock<Layout> = OnceLock::new();

/// The IPA layout this host allows: as many IPA bits as it offers, up to
/// 40 (the guest's address space). An M1 or M2 offers 36 (64 GiB).
pub fn layout() -> Result<Layout, String> {
    if let Some(l) = LAYOUT.get() {
        return Ok(*l);
    }
    let mut max = 0u32;
    // SAFETY: [ffi] an out-parameter for the framework.
    check(unsafe { hv_vm_config_get_max_ipa_size(&mut max) }, "hv_vm_config_get_max_ipa_size")?;
    let bits = max.min(40);
    if bits < 36 {
        return Err(format!("the host offers only {bits}-bit guest-physical addresses"));
    }
    let space = 1u64 << bits;
    // Slab 7/16 of the space (448 GiB of 1 TiB), segments 1/4, the rest
    // spare below fwe's region.
    let slab = space / 16 * 7;
    let seg_base = Ipa::new(slab);
    let seg_end = seg_base + space / 4;
    let sys = Ipa::new(space - SYS_SIZE);
    let l = Layout { ipa_bits: bits, slab, seg_base, seg_end, sys };
    Ok(*LAYOUT.get_or_init(|| l))
}

/// The IPA of slab address `host`.
pub fn slab_ipa(host: u64) -> Ipa {
    Ipa::new(host - window::LO)
}

// --- The page-table pool ----------------------------------------------------

/// Tables in fwe's region: a bump allocator with a free list.
struct SysPool {
    host: u64,
    ipa: Ipa,
    next: u64,
    free: Vec<Ipa>,
}

impl SysPool {
    /// The host address of descriptor `index` of the table at `table`.
    fn entry(&self, table: Ipa, index: u64) -> *mut u64 {
        (self.host + table.since(self.ipa) + index * 8) as *mut u64
    }
}

// The tables pass only tables the pool handed out, and indices below 512
// (proved in `verify/lean/Fwe/Addrspace/PageTables.lean`): each descriptor
// is an aligned word of fwe's region.
impl Pool for SysPool {
    fn alloc(&mut self) -> Option<Ipa> {
        match self.free.pop() {
            Some(ipa) => Some(ipa),
            None if self.next + PAGE <= POOL_SIZE => {
                self.next += PAGE;
                Some(self.ipa + (self.next - PAGE))
            }
            None => None,
        }
    }
    fn free(&mut self, ipa: Ipa) {
        self.free.push(ipa);
    }
    fn read(&self, table: Ipa, index: u64) -> u64 {
        // SAFETY: [shared] an aligned descriptor of a table in fwe's region.
        unsafe { std::ptr::read_volatile(self.entry(table, index)) }
    }
    fn write(&mut self, table: Ipa, index: u64, d: u64) {
        // SAFETY: [shared] an aligned descriptor of a table in fwe's region:
        // one 64-bit store, which a concurrent walk sees whole.
        unsafe { std::ptr::write_volatile(self.entry(table, index), d) }
    }
    fn clear(&mut self, table: Ipa) {
        // SAFETY: [shared] a page-sized table in fwe's region, which no walk
        // reaches.
        unsafe { std::ptr::write_bytes(self.entry(table, 0), 0, 512) };
    }
    fn barrier(&mut self) {
        barrier();
    }
}

/// Make the stores to a table visible to the table walker before the
/// table is linked in, or a descriptor change before what depends on it.
fn barrier() {
    std::sync::atomic::fence(SeqCst);
    // SAFETY: [asm] a data synchronisation barrier; no memory or register
    // effects beyond ordering.
    unsafe { core::arch::asm!("dsb ish", options(nostack, preserves_flags)) };
}

static TABLES: Mutex<Option<PageTables<SysPool>>> = Mutex::new(None);

fn tables() -> MutexGuard<'static, Option<PageTables<SysPool>>> {
    TABLES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Host address of fwe's region, once made.
static SYS_HOST: AtomicU64 = AtomicU64::new(0);

/// The host range of fwe's region (the page-table pool and the code
/// page), once made (empty before).
pub fn sys_range() -> (u64, u64) {
    let at = SYS_HOST.load(SeqCst);
    (at, if at == 0 { 0 } else { at + SYS_SIZE })
}

// --- TLB invalidation -------------------------------------------------------

/// Generations of the tables: bumped when they lose a translation; a vCPU
/// resuming while its last flush is older goes through the TLB stub.
static GENERATION: AtomicU64 = AtomicU64::new(0);
/// The newest generation a completed flush covers.
static FLUSHED: AtomicU64 = AtomicU64::new(0);

/// A flush a vCPU is taking: dispatched by [`Flush::needed`], done once the
/// vCPU next stops (the stub runs before anything else).
#[derive(Debug, Clone, Copy)]
pub struct Flush {
    generation: u64,
}

impl Flush {
    /// The flush a vCPU needs before resuming the guest, if any.
    pub fn needed() -> Option<Flush> {
        let g = GENERATION.load(SeqCst);
        (g != FLUSHED.load(SeqCst)).then_some(Flush { generation: g })
    }

    /// The vCPU ran the stub: every translation the tables lost up to this
    /// generation is gone from every TLB, and emptied tables can be reused.
    pub fn done(self) {
        if FLUSHED.fetch_max(self.generation, SeqCst) < self.generation
            && let Some(t) = tables().as_mut()
        {
            t.flushed(self.generation);
        }
        flushed_hook(self.generation);
    }
}

/// Called when a flush completes, so memory given back before it can be
/// reused (set by the memory manager).
static FLUSHED_HOOK: OnceLock<fn(u64)> = OnceLock::new();

pub fn on_flushed(f: fn(u64)) {
    let _ = FLUSHED_HOOK.set(f);
}

fn flushed_hook(generation: u64) {
    if let Some(f) = FLUSHED_HOOK.get() {
        f(generation);
    }
}

/// The generation an edit that lost a translation belongs to; memory it
/// freed is reusable once [`flushed_generation`] reaches it.
pub fn generation() -> u64 {
    GENERATION.load(SeqCst)
}

/// The newest generation a completed flush covers: translations lost up
/// to it are in no TLB.
pub fn flushed_generation() -> u64 {
    FLUSHED.load(SeqCst)
}

/// The permissions the tables give guest page `va`, if it is mapped.
pub fn page_perms(va: u64) -> Option<Perms> {
    tables().as_ref()?.translate(va).map(|(_, p)| p)
}

/// Have every vCPU invalidate its TLBs before it next runs the guest,
/// although the tables lost nothing: a TLB holds an entry older than the
/// tables' (permissions they gave since, which a TLB might keep the old
/// ones of). The generation to wait for.
pub fn request_flush() -> u64 {
    // Under the tables' lock: an edit owns the generation it bumps to, and
    // a flush dispatched for this one does not count as covering it.
    let _t = tables();
    GENERATION.fetch_add(1, SeqCst) + 1
}

/// No vCPU of this process runs guest code through a translation the
/// tables lost, now or later: each is stopped once after the loss
/// ([`super::backend::pause_others`]), and every one, the caller's too,
/// takes the TLB stub before it runs guest code again (the generation is
/// ahead of the flushed one). What the lost translations led to can be
/// reused, and emptied tables too, at once: what a process sharing its
/// address space with others does before a change of it returns
/// ([`super::group`]), as Linux invalidates every CPU's TLB first.
pub fn settle() {
    let g = GENERATION.load(SeqCst);
    // With every lost translation flushed already, no vCPU need stop.
    if g != FLUSHED.load(SeqCst) {
        super::backend::pause_others();
        super::backend::resume_others();
    }
    if let Some(t) = tables().as_mut() {
        t.flushed(g);
    }
    flushed_hook(g);
}

/// [`settle`], from a thread that keeps every other vCPU stopped
/// ([`super::backend::pause_others`]) from before the tables lost what
/// they lost: each takes the TLB stub before it runs guest code again,
/// so what the lost translations led to can be reused now.
pub fn settled_paused() {
    let g = GENERATION.load(SeqCst);
    if let Some(t) = tables().as_mut() {
        t.flushed(g);
    }
    flushed_hook(g);
}

/// No vCPU can hold a translation (none has run, or none runs now): every
/// lost translation counts as flushed.
pub fn flushed_without_vcpus() {
    Flush { generation: GENERATION.load(SeqCst) }.done();
}

// --- Editing the guest's address space --------------------------------------

/// Linux protections as page permissions.
pub fn perms(prot: u64) -> Perms {
    use fwe_abi::mman::*;
    let read = prot & (PROT_READ | PROT_WRITE | PROT_EXEC) != 0;
    Perms {
        // Write implies read, and so does exec, as Linux on arm64 gives them.
        read,
        write: prot & PROT_WRITE != 0,
        exec: prot & PROT_EXEC != 0,
        guarded: prot & PROT_BTI != 0,
    }
}

/// Edit the tables. An edit that loses a translation belongs to the
/// generation it bumps to, made under the tables' lock: a flush dispatched
/// before the bump does not cover it.
fn edit<T>(
    f: impl FnOnce(&mut PageTables<SysPool>) -> Result<(super::pagetables::Change, T), i32>,
) -> Result<T, i32> {
    let mut t = tables();
    let t = t.as_mut().ok_or(fwe_abi::errno::ENOMEM)?;
    t.set_generation(GENERATION.load(SeqCst) + 1);
    match f(t) {
        Ok((change, out)) => {
            if change.flush {
                GENERATION.fetch_add(1, SeqCst);
            }
            Ok(out)
        }
        Err(e) => {
            // It might have changed some of the range before it failed.
            GENERATION.fetch_add(1, SeqCst);
            Err(e)
        }
    }
}

/// Map guest pages `[va, va + len)` to IPAs from `ipa` with `p`: pages of
/// the guest's address space, which ends at fwe's code page ([`CODE_VA`];
/// `ENOMEM` past it, as the tables refuse it).
pub fn map_pages(va: u64, len: u64, ipa: Ipa, p: Perms) -> Result<(), i32> {
    edit(|t| Ok((t.map(va, len, ipa, p).map_err(|_| fwe_abi::errno::ENOMEM)?, ())))
}

/// Unmap guest pages `[va, va + len)`: those of the guest's address space,
/// which ends at fwe's code page ([`CODE_VA`]). A guest's range can reach
/// past it (its `munmap` can, the kernel's address space being `VA_LIMIT`
/// wide), and fwe's page stays, as the tables keep it: its exception
/// vectors are where every call and fault of the guest goes.
pub fn unmap_pages(va: u64, len: u64) {
    let _ = edit(|t| Ok((t.unmap(va, len), ())));
}

// --- Shared segments ---------------------------------------------------------

/// Segment IPA ranges in use, `start -> end`.
static SEGMENTS: Mutex<std::collections::BTreeMap<Ipa, Ipa>> =
    Mutex::new(std::collections::BTreeMap::new());

/// Map host memory `[host, host + len)` (host-page aligned) into the VM as
/// a shared segment, returning its IPA. One of the two stage-2 changes
/// while the VM runs; its pages are the memory a `MAP_SHARED` mapping
/// shares. Host memory that is not `writable` (a file opened read-only)
/// is mapped readable and executable only: the framework refuses more.
pub fn map_segment(host: u64, len: u64, writable: bool) -> Result<Ipa, i32> {
    let l = layout().map_err(|_| fwe_abi::errno::ENOMEM)?;
    let len = len.div_ceil(HOST_PAGE) * HOST_PAGE;
    let mut segs = SEGMENTS.lock().unwrap_or_else(|e| e.into_inner());
    let mut at = l.seg_base;
    for (&s, &e) in segs.iter() {
        if s >= at + len {
            break;
        }
        at = at.max(e);
    }
    if at + len > l.seg_end {
        return Err(fwe_abi::errno::ENOMEM);
    }
    stage2_map(host, at, len, writable)?;
    segs.insert(at, at + len);
    Ok(at)
}

/// Map a fork parent's segment again in the child, at the parent's IPA.
pub fn map_segment_at(host: u64, len: u64, ipa: Ipa, writable: bool) -> Result<(), i32> {
    let mut segs = SEGMENTS.lock().unwrap_or_else(|e| e.into_inner());
    stage2_map(host, ipa, len, writable)?;
    segs.insert(ipa, ipa + len);
    Ok(())
}

/// Map host memory `[host, host + len)` at `ipa` in stage 2, while the VM
/// runs ([`super::backend::vm_call`]): `ENOMEM` if the framework refuses,
/// or the process is ending.
fn stage2_map(host: u64, ipa: Ipa, len: u64, writable: bool) -> Result<(), i32> {
    let flags = segment_flags(writable);
    let rc = super::backend::vm_call(|_alive| {
        // SAFETY: [ffi] host memory the caller keeps mapped until
        // `unmap_segment`, into the VM, which stays until this returns.
        unsafe { hv_vm_map(host as *mut _, ipa.raw(), len as usize, flags) }
    });
    if rc != Some(0) {
        return Err(fwe_abi::errno::ENOMEM);
    }
    Ok(())
}

/// The stage-2 permissions of a segment.
fn segment_flags(writable: bool) -> u64 {
    HV_MEMORY_READ | HV_MEMORY_EXEC | if writable { HV_MEMORY_WRITE } else { 0 }
}

/// Take the segment at `ipa` out of the VM: whether it is out, when the
/// host can free its memory (the framework invalidates its translations
/// of it). Not once the process is ending: its memory then stays mapped
/// until the VM goes whole, as memory behind stage 2 MUST.
#[must_use = "the segment's memory can be freed only once it is out of the VM"]
pub fn unmap_segment(ipa: Ipa) -> bool {
    let mut segs = SEGMENTS.lock().unwrap_or_else(|e| e.into_inner());
    let Some(&end) = segs.get(&ipa) else { return true };
    // Out only if the framework took it out: one it refused stays
    // behind stage 2, its memory kept.
    let out = super::backend::vm_call(|_alive| {
        // SAFETY: [ffi] a mapping `map_segment` made, in the VM, which stays
        // until this returns.
        unsafe { hv_vm_unmap(ipa.raw(), end.since(ipa) as usize) }
    }) == Some(0);
    if out {
        segs.remove(&ipa);
    }
    out
}

// --- Making the VM --------------------------------------------------------------

/// `hvc #2` then `b .`, at each of the sixteen vector entries: `hvc #0` is
/// avoided, as the framework can take it for a firmware call when `x0`
/// holds a function number (found by Carrick).
const HVC_2: u32 = 0xd400_0042;
const B_SELF: u32 = 0x1400_0000;
/// The TLB stub: `tlbi vmalle1is; dsb ish; isb; eret`.
const STUB: [u32; 4] = [0xd508_831f, 0xd503_3b9f, 0xd503_3fdf, 0xd69f_03e0];

/// The address the vector's entries are at, for `VBAR_EL1`.
pub const VECTORS: u64 = CODE_VA;
/// The TLB stub's address.
pub const TLB_STUB: u64 = CODE_VA + STUB_OFF;

/// Create this process's VM: its stage 2 (the slab and fwe's region, each
/// mapped once), the page tables and the code page. Called once per
/// process, after [`window::reserve`].
pub fn create() -> Result<(), String> {
    let l = layout()?;
    let sys = alloc_host(SYS_SIZE)?;
    let code = sys + POOL_SIZE;
    for e in 0..16u64 {
        // SAFETY: [ptr] within the code page, 4-aligned.
        unsafe {
            ((code + e * 0x80) as *mut u32).write(HVC_2);
            ((code + e * 0x80 + 4) as *mut u32).write(B_SELF);
        }
    }
    for (i, w) in STUB.iter().enumerate() {
        // SAFETY: [ptr] within the code page, 4-aligned.
        unsafe { ((code + STUB_OFF + 4 * i as u64) as *mut u32).write(*w) };
    }
    SYS_HOST.store(sys, SeqCst);
    let pool = SysPool { host: sys, ipa: l.sys, next: 0, free: Vec::new() };
    let bounds = Bounds {
        pool_start: l.sys,
        pool_end: l.sys + POOL_SIZE,
        guest_ipa_end: l.sys,
        code_va: CODE_VA,
        code_ipa: l.sys + POOL_SIZE,
    };
    let t = PageTables::new(pool, bounds).ok_or("making the page tables failed")?;
    *tables() = Some(t);

    // SAFETY: [ffi] a fresh configuration object, then a VM for this process.
    unsafe {
        let cfg = hv_vm_config_create();
        check(hv_vm_config_set_ipa_size(cfg, l.ipa_bits), "hv_vm_config_set_ipa_size")?;
        check(hv_vm_create(cfg), "hv_vm_create")?;
    }
    let flags = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;
    // SAFETY: [ffi] the slab and fwe's region, host memory kept for the
    // process's life, each mapped once.
    let mapped = unsafe {
        check(hv_vm_map(window::LO as *mut _, 0, l.slab as usize, flags), "hv_vm_map (slab)")
            .and_then(|()| {
                check(hv_vm_map(sys as *mut _, l.sys.raw(), SYS_SIZE as usize, flags), "hv_vm_map")
            })
    };
    if mapped.is_err() {
        // No VM is left behind on failure: it has no vCPU yet.
        // SAFETY: [ffi] destroying the VM just created.
        unsafe { hv_vm_destroy() };
    }
    mapped
}

/// Fresh zero-fill host memory of `len` bytes, kept for the process's life:
/// a memory object of its own (a Mach memory entry, as the slab is,
/// [`window`]), never inherited. Private anonymous memory does not stay
/// behind stage 2: once anything makes a virtual copy of it (an
/// out-of-line `mach_msg`, a `vm_read`), its next write puts a new object
/// behind the range while the framework keeps the pages it mapped. A
/// named object is copied by keeping its pages, never replaced.
fn alloc_host(len: u64) -> Result<u64, String> {
    use crate::mach::{
        KERN_SUCCESS, MAP_MEM_NAMED_CREATE, VM_FLAGS_ANYWHERE, VM_INHERIT_NONE, VM_PROT_DEFAULT,
        mach_make_memory_entry_64, mach_port_deallocate, mach_vm_map, task,
    };
    let (mut size, mut entry) = (len, 0);
    // SAFETY: [ffi] a new memory object of `len` bytes, its send right ours.
    let kr = unsafe {
        mach_make_memory_entry_64(
            task(),
            &mut size,
            0,
            MAP_MEM_NAMED_CREATE | VM_PROT_DEFAULT,
            &mut entry,
            0,
        )
    };
    if kr != KERN_SUCCESS || size < len {
        return Err(format!("making the VM's own memory failed ({kr:#x})"));
    }
    let mut at = 0;
    // SAFETY: [ffi] the object just made, mapped where the host has room, never
    // inherited (a VM process never forks on the host).
    let kr = unsafe {
        mach_vm_map(
            task(),
            &mut at,
            len,
            0,
            VM_FLAGS_ANYWHERE,
            entry,
            0,
            0,
            VM_PROT_DEFAULT,
            VM_PROT_DEFAULT,
            VM_INHERIT_NONE,
        )
    };
    // SAFETY: [ffi] the send right made above; the mapping holds the object.
    unsafe { mach_port_deallocate(task(), entry) };
    if kr != KERN_SUCCESS {
        return Err(format!("allocating the VM's own memory failed ({kr:#x})"));
    }
    Ok(at)
}

/// What the VM offers the guest beyond the base architecture, from its
/// vCPUs' ID registers (not the host's): pointer authentication of
/// addresses (`pac`) and generic (`pacg`), and BTI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Features {
    pub pac: bool,
    pub pacg: bool,
    pub bti: bool,
}

impl Features {
    /// From `ID_AA64ISAR1_EL1` (APA, API, GPA, GPI) and `ID_AA64PFR1_EL1`
    /// (BT).
    pub fn from_id_registers(isar1: u64, pfr1: u64) -> Features {
        let field = |v: u64, at: u32| (v >> at) & 0xf;
        Features {
            pac: field(isar1, 4) != 0 || field(isar1, 8) != 0,
            pacg: field(isar1, 24) != 0 || field(isar1, 28) != 0,
            bti: field(pfr1, 0) != 0,
        }
    }
}

static FEATURES: OnceLock<Features> = OnceLock::new();

/// Record what the VM offers (from the first vCPU).
pub fn set_features(f: Features) -> Features {
    *FEATURES.get_or_init(|| f)
}

/// What the VM offers, once a vCPU has been asked.
pub fn features() -> Features {
    FEATURES.get().copied().unwrap_or_default()
}

/// Values for the vCPU's EL1 system registers: the translation regime of
/// [`super::pagetables`], FP/SIMD enabled at EL0, EL0 allowed the cache,
/// timer and `dc zva` operations Linux allows user space, and pointer
/// authentication and BTI as Linux enables them where the VM offers them.
pub fn system_registers() -> Vec<(hv_sys_reg_t, u64)> {
    let l = layout().expect("the layout is known once the VM exists");
    let ips = match l.ipa_bits {
        36 => 0b001,
        40 => 0b010,
        _ => 0b001,
    };
    let tcr = (super::pagetables::tcr() & !(0b111 << 32)) | (ips << 32);
    let root = tables().as_ref().map_or(0, |t| t.root().raw());
    // M, C, SA0, I, DZE, UCT, nTWI, nTWE, UCI, plus the RES1 bits.
    let res1 = (1 << 11) | (1 << 20) | (1 << 22) | (1 << 23) | (1 << 28) | (1 << 29);
    let sctlr = res1
        | 1
        | (1 << 2)
        | (1 << 4)
        | (1 << 12)
        | (1 << 14)
        | (1 << 15)
        | (1 << 16)
        | (1 << 18)
        | (1 << 26);
    let f = features();
    // EnIA, EnIB, EnDA, EnDB; BT0 (PACIxSP is no landing pad for an
    // indirect branch through another register, as Linux sets it).
    let pac = if f.pac { (1 << 31) | (1 << 30) | (1 << 27) | (1 << 13) } else { 0 };
    let bti = if f.bti { 1 << 35 } else { 0 };
    let sctlr = sctlr | pac | bti;
    vec![
        (HV_SYS_REG_MAIR_EL1, 0xff), // attribute 0: normal, write-back
        (HV_SYS_REG_TCR_EL1, tcr),
        (HV_SYS_REG_TTBR0_EL1, root),
        (HV_SYS_REG_VBAR_EL1, VECTORS),
        (HV_SYS_REG_CPACR_EL1, 0b11 << 20), // FPEN: no FP/SIMD traps
        (HV_SYS_REG_CNTKCTL_EL1, 0b11),     // EL0 can read the counters
        (HV_SYS_REG_SCTLR_EL1, sctlr),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The VM's pool keeps what the page tables' proofs take of a pool
    /// (`LawfulPool` and `PoolInRange`, verify/lean/Fwe/Addrspace): a table
    /// it hands out is none it has out, on a page boundary inside its
    /// range with a whole page below its end; a read gives the last write
    /// of the descriptor; a clear zeroes that table alone. Tables are freed
    /// only while out, as the tables free them.
    #[test]
    fn the_pool_keeps_the_laws_the_proofs_take() {
        const MAX_OUT: usize = 16;
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        // Out at most MAX_OUT at once, the pool bumps past MAX_OUT pages
        // never: its memory here is that many tables.
        let mut memory = vec![0u64; MAX_OUT * 512];
        let base = Ipa::new(1 << 30);
        let mut pool =
            SysPool { host: memory.as_mut_ptr() as u64, ipa: base, next: 0, free: Vec::new() };
        let mut out: Vec<(Ipa, Vec<u64>)> = Vec::new();
        for _ in 0..20_000 {
            match next(4) {
                0 if out.len() < MAX_OUT => {
                    let t = pool.alloc().expect("room for a table");
                    assert!(out.iter().all(|(o, _)| *o != t), "{t:?} handed out twice");
                    let at = t.since(base);
                    assert!(
                        at.is_multiple_of(PAGE) && at + PAGE <= POOL_SIZE,
                        "{t:?} outside the pool"
                    );
                    pool.clear(t);
                    out.push((t, vec![0; 512]));
                }
                1 if !out.is_empty() => {
                    let (t, _) = out.swap_remove(next(out.len() as u64) as usize);
                    pool.free(t);
                }
                2 if !out.is_empty() => {
                    let k = next(out.len() as u64) as usize;
                    let (i, d) = (next(512), next(u64::MAX));
                    pool.write(out[k].0, i, d);
                    out[k].1[i as usize] = d;
                }
                _ => {
                    for (t, model) in &out {
                        let i = next(512);
                        assert_eq!(pool.read(*t, i), model[i as usize], "{t:?} descriptor {i}");
                    }
                }
            }
        }
    }

    #[test]
    fn the_stub_and_vectors_are_the_instructions_named() {
        // Encodings from the assembler (clang -c):
        //   hvc #2 = d4000042, tlbi vmalle1is = d508831f, dsb ish = d5033b9f,
        //   isb = d5033fdf, eret = d69f03e0.
        assert_eq!(HVC_2, 0xd400_0042);
        assert_eq!(STUB, [0xd508_831f, 0xd503_3b9f, 0xd503_3fdf, 0xd69f_03e0]);
    }
}
