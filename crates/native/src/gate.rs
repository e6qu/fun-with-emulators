//! The system-call gate: guest code calls fwe directly for a system call.
//!
//! A rewritten `svc #0` branches to a stub of its own
//! ([`crate::rewrite`]), which keeps `x30` and `x0` in this thread's
//! scratch slots ([`crate::scratch_slots`]) and calls [`fwe_gate`]. Neither
//! touches memory below the guest's `sp`, which is the guest's (Go keeps a
//! new thread's start there across its first system call): the gate finds
//! this thread's [`Block`] through `x18` (a group the fault handler starts
//! again where the host zeroed `x18` meanwhile: [`restart`]). The gate
//! saves the guest's registers into the block, switches to the thread's
//! gate stack and calls the Rust half (`trap::fwe_gate_call`), which runs
//! the call. When the call changed nothing but `x0` and no signal is to be
//! delivered, the gate restores the registers and returns to the stub,
//! which goes on past the site: no host exception, no signal, no change of
//! the host's signal mask (the guest's is already in force); so do the
//! calls that can block, which run outside the kernel lock. A signal's
//! handler's return (`rt_sigreturn`) with nothing to deliver goes on where
//! its frame says through the exit gate's way out, which restores every
//! register and enters a translation of that place
//! ([`crate::jit::resume`]): a branch there would need a register the
//! program might be using. Every other outcome (a call that changes `pc`,
//! `sp` or the mask, a signal to deliver, a traced or filtered call) takes
//! the trap: the gate executes `brk #GATE_IMM`, and the `SIGTRAP` handler
//! takes the guest's state from the block and goes on as for a trapped
//! `svc`.
//!
//! A host signal that lands in the gate's own instructions, or while the
//! Rust half runs (the block's `active` flag), lands in fwe's code: it is
//! recorded, and the call delivers it as it ends. One that lands in the
//! gate's way out is recorded too, and the way out starts again
//! ([`rewind`]), which sees the signal count changed and takes the trap.

use fwe_kernel::Regs;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

/// Immediate of the `brk` the gate takes for everything but a plain call.
pub const GATE_IMM: u32 = 0x4c5a;

/// `brk #GATE_IMM`.
pub const GATE_TRAP: u32 = 0xd420_0000 | (GATE_IMM << 5);

/// Immediate of the `brk` the exit gate takes for every way out but into a
/// translation.
pub const EXIT_GATE_IMM: u32 = 0x4c5b;

/// `brk #EXIT_GATE_IMM`.
pub const EXIT_GATE_TRAP: u32 = 0xd420_0000 | (EXIT_GATE_IMM << 5);

/// Size of each thread's gate stack.
const STACK_SIZE: usize = 1 << 20;

/// One thread's gate state, in the last page of its gate mapping, whose
/// stack is below it.
#[repr(C)]
pub struct Block {
    /// The guest's registers at the call (`pc` set by the Rust half), and
    /// after it.
    pub regs: Regs,
    /// Where the gate returns to: the stub, past its call.
    pub ret: u64,
    /// The Rust half is running (or about to take the trap).
    pub active: AtomicU64,
    /// Signals recorded for this thread, counted.
    pub signals: AtomicU64,
    /// [`Block::signals`] as the call last looked for one to deliver.
    pub seen: u64,
    /// The top of the gate stack.
    pub stack: u64,
    /// The call has run (the trap only delivers what is pending).
    pub ran: u64,
    /// This thread's slot in [`crate::quiesce`], once looked up: the gate
    /// marks itself in and out of guest code there without a thread-local.
    pub slot: u64,
    /// The exit gate's way on: the translation it enters, and the program
    /// address that translation is of (see [`fwe_exit_gate`]).
    pub jit_t: u64,
    pub jit_g: u64,
}

const _: () = assert!(std::mem::size_of::<Regs>() == 800);
const _: () = assert!(std::mem::offset_of!(Block, ret) == 800);
const _: () = assert!(std::mem::offset_of!(Block, active) == 808);
const _: () = assert!(std::mem::offset_of!(Block, signals) == 816);
const _: () = assert!(std::mem::offset_of!(Block, seen) == 824);
const _: () = assert!(std::mem::offset_of!(Block, stack) == 832);
// The block is the last page of its mapping, above the stack.
const _: () = assert!(std::mem::size_of::<Block>() <= 4096);

/// Byte offset of the block's pointer in the host TSD, for the gate.
#[unsafe(no_mangle)]
static FWE_GATE_SLOT: AtomicU64 = AtomicU64::new(0);

/// Byte offsets of the scratch slots a system call's stub keeps the
/// program's `x30` and `x0` in ([`crate::rewrite::Slots::scratch`]), for the
/// gate.
#[unsafe(no_mangle)]
static FWE_SCRATCH_X30: AtomicU64 = AtomicU64::new(0);
#[unsafe(no_mangle)]
static FWE_SCRATCH_X0: AtomicU64 = AtomicU64::new(0);

/// Byte offsets of the slots holding the program's `x16` and `x17` while
/// translations use the registers ([`crate::parked_slots`]), for the exit
/// gate.
#[unsafe(no_mangle)]
static FWE_PARK16: AtomicU64 = AtomicU64::new(0);
#[unsafe(no_mangle)]
static FWE_PARK17: AtomicU64 = AtomicU64::new(0);

fn key() -> libc::pthread_key_t {
    static KEY: std::sync::OnceLock<libc::pthread_key_t> = std::sync::OnceLock::new();
    *KEY.get_or_init(|| {
        let mut key: libc::pthread_key_t = 0;
        // SAFETY: [ffi] creating a key without destructor; it lives forever.
        let r = unsafe { libc::pthread_key_create(&mut key, None) };
        assert_eq!(r, 0, "pthread_key_create failed");
        FWE_GATE_SLOT.store(key as u64 * 8, SeqCst);
        let (s16, s17) = crate::parked_slots();
        FWE_PARK16.store(u64::from(s16), SeqCst);
        FWE_PARK17.store(u64::from(s17), SeqCst);
        let [s30, s0, _] = crate::scratch_slots();
        FWE_SCRATCH_X30.store(u64::from(s30), SeqCst);
        FWE_SCRATCH_X0.store(u64::from(s0), SeqCst);
        key
    })
}

/// This thread's block, if it has one. Async-signal-safe.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn block() -> Option<&'static Block> {
    // SAFETY: [ffi] reading this thread's value of fwe's key.
    let p = unsafe { libc::pthread_getspecific(key()) } as *const Block;
    // SAFETY: [ptr] a block is never freed while its thread runs guest code.
    (!p.is_null()).then(|| unsafe { &*p })
}

/// Every block's address, for fwe's code cache to look in when it is
/// emptied (a call made from a translation returns into it).
static BLOCKS: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());

/// [`BLOCKS`] held across a host fork with the kernel's locks: a thread
/// that starts takes it outside them, and a fork child takes it (its next
/// thread, an emptying of the code cache). Called at start-up, before any
/// second thread.
pub fn register() {
    fwe_kernel::forklock::register(&BLOCKS);
}

/// The addresses of every block made in this process.
pub fn blocks() -> Vec<u64> {
    BLOCKS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Give this thread a block and gate stack, if it has none yet (a forked
/// child keeps its parent thread's, a copy). Its guest code calls the gate
/// from now on.
pub fn ensure_block() {
    if block().is_some() {
        return;
    }
    let page = crate::page_size() as usize;
    // The stack, then the block (its last page) above it: the stack
    // starts below the block and grows away from it, to a guard
    // ([`fwe_kernel::host::GUARD`]) at its foot, where an overflow faults
    // and the process ends instead of writing over the mapping below.
    let low =
        fwe_kernel::host::map_stack(STACK_SIZE + page).expect("allocating the gate stack failed");
    let p = (low + STACK_SIZE) as u64;
    BLOCKS.lock().unwrap_or_else(|e| e.into_inner()).push(p);
    // SAFETY: [ffi] the block, at the start of its page of the new mapping, for
    // the life of the thread, as its signal stack is.
    unsafe {
        let b = p as *mut Block;
        (*b).stack = p;
        libc::pthread_setspecific(key(), p as *const libc::c_void);
    }
}

/// Give this thread the block and gate stack at `p` (a mapping an ended
/// thread gave back, [`crate::stacks`]), fresh.
pub fn adopt_block(p: u64) {
    // SAFETY: [ffi] the mapping is this thread's alone now; the block is its
    // last page, the stack below it.
    unsafe {
        std::ptr::write_bytes(p as *mut Block, 0, 1);
        let b = p as *mut Block;
        (*b).stack = p;
        libc::pthread_setspecific(key(), p as *const libc::c_void);
    }
}

/// Start this thread's block afresh, as [`adopt_block`] does a pooled one:
/// its thread runs another guest thread.
pub fn reset_block() {
    if let Some(p) = block_mapping() {
        adopt_block(p);
    }
}

/// This thread's block's mapping, if it has one.
pub fn block_mapping() -> Option<u64> {
    block().map(|b| std::ptr::from_ref(b) as u64)
}

/// Whether `pc` is in the gate's own instructions. Async-signal-safe.
pub fn in_gate(pc: u64) -> bool {
    (fwe_gate as *const () as u64..fwe_gate_end as *const () as u64).contains(&pc)
        || (fwe_exit_gate as *const () as u64..fwe_exit_gate_end as *const () as u64).contains(&pc)
}

/// A signal landed at `pc` in fwe's code: if that is the gate's way out,
/// the address to start it again from (it looks for a signal first).
pub fn rewind(pc: u64) -> Option<u64> {
    let exit = fwe_gate_exit as *const () as u64;
    let out = fwe_exit_gate_out as *const () as u64;
    if (out..fwe_exit_gate_end as *const () as u64).contains(&pc) {
        return Some(out);
    }
    (exit..fwe_gate_end as *const () as u64).contains(&pc).then_some(exit)
}

/// A fault at `pc` in a gate's first words, its access through `x18`
/// (zeroed by the host since the gate read the TSD base into it): where
/// the gate starts again. Its first words only find the block, so running
/// them again does the same. Async-signal-safe.
pub fn restart(pc: u64) -> Option<u64> {
    let gate = fwe_gate as *const () as u64;
    let exit = fwe_exit_gate as *const () as u64;
    [gate, exit].into_iter().find(|&start| (start..start + 4 * 5).contains(&pc))
}

/// The address of the exit gate, which translations' ways out branch to.
pub fn exit_address() -> u64 {
    key();
    fwe_exit_gate as *const () as u64
}

/// Whether this thread is in the gate's Rust half. Async-signal-safe.
pub fn active() -> bool {
    block().is_some_and(|b| b.active.load(SeqCst) != 0)
}

/// A signal was recorded for this thread. Async-signal-safe.
pub fn note_signal() {
    if let Some(b) = block() {
        b.signals.fetch_add(1, SeqCst);
    }
}

/// The address of the gate, which stubs call.
pub fn address() -> u64 {
    key();
    fwe_gate as *const () as u64
}

/// The system-call site whose stub returns to `ret`
/// ([`crate::rewrite::syscall_site_of`]).
pub fn site_of(ret: u64) -> u64 {
    // SAFETY: [ptr] `ret` is in a stub fwe wrote, which is mapped.
    crate::rewrite::syscall_site_of(|a| unsafe { (a as *const u32).read() }, ret)
}

unsafe extern "C" {
    /// The gate (see the module documentation); its stub calls it with the
    /// guest's `x30` and `x0` in their scratch slots.
    fn fwe_gate();
    /// The gate's way out: from here it looks for a signal, restores the
    /// guest's registers from the block and returns to the stub.
    fn fwe_gate_exit();
    /// The end of the gate's instructions.
    fn fwe_gate_end();
    /// The exit gate: a translation's way out branches to it with the way
    /// out's address in `x16` and the program's `x16` and `x17` saved in
    /// their slots ([`crate::parked_slots`]). It saves the program's
    /// registers in the block, as the gate does, and calls `fwe_exit_call`,
    /// which takes the way out as fwe's trap would (`jit::gate_exit`). Into
    /// a translation, its way out restores the registers and enters the
    /// translation as a lookup does: the program's `x16` and `x17` saved in
    /// their slots again, `x16` the program address, `x17` the
    /// translation's saved entry. Any
    /// other way on (code not translated, a signal to deliver) takes the
    /// trap, which finds the program's state in the block.
    fn fwe_exit_gate();
    /// The exit gate's way out: a signal that lands in it starts it again,
    /// to look for that signal.
    fn fwe_exit_gate_out();
    /// The end of the exit gate's instructions.
    fn fwe_exit_gate_end();
}

core::arch::global_asm!(
    ".text",
    ".p2align 4",
    ".globl _fwe_gate",
    "_fwe_gate:",
    // The stub kept x30 and x0 in their scratch slots: the block into x0,
    // through x18 ([`restart`]).
    "adrp x0, _FWE_GATE_SLOT@PAGE",
    "ldr x0, [x0, _FWE_GATE_SLOT@PAGEOFF]",
    "mrs x18, tpidrro_el0",
    "and x18, x18, #0xfffffffffffffff8",
    "ldr x0, [x18, x0]",
    "str x1, [x0, #8]",
    "stp x2, x3, [x0, #16]",
    "stp x4, x5, [x0, #32]",
    "stp x6, x7, [x0, #48]",
    "stp x8, x9, [x0, #64]",
    "stp x10, x11, [x0, #80]",
    "stp x12, x13, [x0, #96]",
    "stp x14, x15, [x0, #112]",
    "stp x16, x17, [x0, #128]",
    "stp x18, x19, [x0, #144]",
    "stp x20, x21, [x0, #160]",
    "stp x22, x23, [x0, #176]",
    "stp x24, x25, [x0, #192]",
    "stp x26, x27, [x0, #208]",
    "stp x28, x29, [x0, #224]",
    // The guest's x0 and x30, from their scratch slots, and its sp.
    "mrs x1, tpidrro_el0",
    "and x1, x1, #0xfffffffffffffff8",
    "adrp x2, _FWE_SCRATCH_X0@PAGE",
    "ldr x2, [x2, _FWE_SCRATCH_X0@PAGEOFF]",
    "ldr x3, [x1, x2]",
    "str x3, [x0, #0]",
    "adrp x2, _FWE_SCRATCH_X30@PAGE",
    "ldr x2, [x2, _FWE_SCRATCH_X30@PAGEOFF]",
    "ldr x3, [x1, x2]",
    "str x3, [x0, #240]",
    "mov x2, sp",
    "str x2, [x0, #248]",
    "mrs x2, nzcv",
    "str x2, [x0, #264]",
    "str x30, [x0, #800]",
    "add x2, x0, #272",
    "stp q0, q1, [x2, #0]",
    "stp q2, q3, [x2, #32]",
    "stp q4, q5, [x2, #64]",
    "stp q6, q7, [x2, #96]",
    "stp q8, q9, [x2, #128]",
    "stp q10, q11, [x2, #160]",
    "stp q12, q13, [x2, #192]",
    "stp q14, q15, [x2, #224]",
    "stp q16, q17, [x2, #256]",
    "stp q18, q19, [x2, #288]",
    "stp q20, q21, [x2, #320]",
    "stp q22, q23, [x2, #352]",
    "stp q24, q25, [x2, #384]",
    "stp q26, q27, [x2, #416]",
    "stp q28, q29, [x2, #448]",
    "stp q30, q31, [x2, #480]",
    "mrs x3, fpsr",
    "mrs x4, fpcr",
    "str w3, [x0, #784]",
    "str w4, [x0, #788]",
    "mov x2, #1",
    "str x2, [x0, #808]",
    "ldr x2, [x0, #832]",
    "mov sp, x2",
    "bl _fwe_gate_call",
    // A signal's handler returned: on at a translation, as the exit gate
    // enters one (the block holds the program's state either way).
    "cmp x0, #2",
    "b.ne 4f",
    "b _fwe_exit_gate_out",
    "4:",
    "cbnz x0, 1f",
    ".globl _fwe_gate_exit",
    "_fwe_gate_exit:",
    "mrs x0, tpidrro_el0",
    "and x0, x0, #0xfffffffffffffff8",
    "adrp x1, _FWE_GATE_SLOT@PAGE",
    "ldr x1, [x1, _FWE_GATE_SLOT@PAGEOFF]",
    "ldr x0, [x0, x1]",
    // A signal since the call last looked: the trap delivers it.
    "ldr x1, [x0, #816]",
    "ldr x2, [x0, #824]",
    "cmp x1, x2",
    "b.ne 1f",
    "add x2, x0, #272",
    "ldp q0, q1, [x2, #0]",
    "ldp q2, q3, [x2, #32]",
    "ldp q4, q5, [x2, #64]",
    "ldp q6, q7, [x2, #96]",
    "ldp q8, q9, [x2, #128]",
    "ldp q10, q11, [x2, #160]",
    "ldp q12, q13, [x2, #192]",
    "ldp q14, q15, [x2, #224]",
    "ldp q16, q17, [x2, #256]",
    "ldp q18, q19, [x2, #288]",
    "ldp q20, q21, [x2, #320]",
    "ldp q22, q23, [x2, #352]",
    "ldp q24, q25, [x2, #384]",
    "ldp q26, q27, [x2, #416]",
    "ldp q28, q29, [x2, #448]",
    "ldp q30, q31, [x2, #480]",
    // The floating-point status and control as they were, written only
    // where fwe's code changed them: writing `fpcr` stalls the core.
    "ldr w3, [x0, #784]",
    "mrs x5, fpsr",
    "cmp x3, x5",
    "b.eq 2f",
    "msr fpsr, x3",
    "2:",
    "ldr w4, [x0, #788]",
    "mrs x5, fpcr",
    "cmp x4, x5",
    "b.eq 3f",
    "msr fpcr, x4",
    "3:",
    "ldr x3, [x0, #264]",
    "msr nzcv, x3",
    // Back on the guest's stack; the stub takes its x30 back from its slot.
    "ldr x3, [x0, #248]",
    "mov sp, x3",
    "ldr x30, [x0, #800]",
    "ldp x2, x3, [x0, #16]",
    "ldp x4, x5, [x0, #32]",
    "ldp x6, x7, [x0, #48]",
    "ldp x8, x9, [x0, #64]",
    "ldp x10, x11, [x0, #80]",
    "ldp x12, x13, [x0, #96]",
    "ldp x14, x15, [x0, #112]",
    "ldp x16, x17, [x0, #128]",
    "ldp x18, x19, [x0, #144]",
    "ldp x20, x21, [x0, #160]",
    "ldp x22, x23, [x0, #176]",
    "ldp x24, x25, [x0, #192]",
    "ldp x26, x27, [x0, #208]",
    "ldp x28, x29, [x0, #224]",
    "str xzr, [x0, #808]",
    "ldp x0, x1, [x0, #0]",
    "ret",
    // Anything but a plain call: the trap takes it from the block.
    "1:",
    "brk #0x4c5a",
    ".globl _fwe_gate_end",
    "_fwe_gate_end:",
    "brk #0",
);

core::arch::global_asm!(
    ".text",
    ".p2align 4",
    ".globl _fwe_exit_gate",
    "_fwe_exit_gate:",
    // x16: the way out's address; the program's x16 and x17 in their
    // slots. The block into x17 (free here), through x18 ([`restart`]),
    // and x0 and x1 into it.
    "adrp x17, _FWE_GATE_SLOT@PAGE",
    "ldr x17, [x17, _FWE_GATE_SLOT@PAGEOFF]",
    "mrs x18, tpidrro_el0",
    "and x18, x18, #0xfffffffffffffff8",
    "ldr x17, [x18, x17]",
    "stp x0, x1, [x17, #0]",
    "mov x0, x17",
    "stp x2, x3, [x0, #16]",
    "stp x4, x5, [x0, #32]",
    "stp x6, x7, [x0, #48]",
    "stp x8, x9, [x0, #64]",
    "stp x10, x11, [x0, #80]",
    "stp x12, x13, [x0, #96]",
    "stp x14, x15, [x0, #112]",
    "stp x18, x19, [x0, #144]",
    "stp x20, x21, [x0, #160]",
    "stp x22, x23, [x0, #176]",
    "stp x24, x25, [x0, #192]",
    "stp x26, x27, [x0, #208]",
    "stp x28, x29, [x0, #224]",
    "str x30, [x0, #240]",
    "mrs x2, tpidrro_el0",
    "and x2, x2, #0xfffffffffffffff8",
    "adrp x3, _FWE_PARK16@PAGE",
    "ldr x3, [x3, _FWE_PARK16@PAGEOFF]",
    "ldr x4, [x2, x3]",
    "adrp x3, _FWE_PARK17@PAGE",
    "ldr x3, [x3, _FWE_PARK17@PAGEOFF]",
    "ldr x5, [x2, x3]",
    "stp x4, x5, [x0, #128]",
    // The program's sp and its pc: the way out.
    "mov x2, sp",
    "str x2, [x0, #248]",
    "str x16, [x0, #256]",
    "mrs x2, nzcv",
    "str x2, [x0, #264]",
    "add x2, x0, #272",
    "stp q0, q1, [x2, #0]",
    "stp q2, q3, [x2, #32]",
    "stp q4, q5, [x2, #64]",
    "stp q6, q7, [x2, #96]",
    "stp q8, q9, [x2, #128]",
    "stp q10, q11, [x2, #160]",
    "stp q12, q13, [x2, #192]",
    "stp q14, q15, [x2, #224]",
    "stp q16, q17, [x2, #256]",
    "stp q18, q19, [x2, #288]",
    "stp q20, q21, [x2, #320]",
    "stp q22, q23, [x2, #352]",
    "stp q24, q25, [x2, #384]",
    "stp q26, q27, [x2, #416]",
    "stp q28, q29, [x2, #448]",
    "stp q30, q31, [x2, #480]",
    "mrs x3, fpsr",
    "mrs x4, fpcr",
    "str w3, [x0, #784]",
    "str w4, [x0, #788]",
    "mov x2, #1",
    "str x2, [x0, #808]",
    "ldr x2, [x0, #832]",
    "mov sp, x2",
    "bl _fwe_exit_call",
    "cbnz x0, 9f",
    ".globl _fwe_exit_gate_out",
    "_fwe_exit_gate_out:",
    "mrs x0, tpidrro_el0",
    "and x0, x0, #0xfffffffffffffff8",
    "adrp x1, _FWE_GATE_SLOT@PAGE",
    "ldr x1, [x1, _FWE_GATE_SLOT@PAGEOFF]",
    "ldr x0, [x0, x1]",
    // A signal since the call last looked: the trap delivers it.
    "ldr x1, [x0, #816]",
    "ldr x2, [x0, #824]",
    "cmp x1, x2",
    "b.ne 9f",
    "add x2, x0, #272",
    "ldp q0, q1, [x2, #0]",
    "ldp q2, q3, [x2, #32]",
    "ldp q4, q5, [x2, #64]",
    "ldp q6, q7, [x2, #96]",
    "ldp q8, q9, [x2, #128]",
    "ldp q10, q11, [x2, #160]",
    "ldp q12, q13, [x2, #192]",
    "ldp q14, q15, [x2, #224]",
    "ldp q16, q17, [x2, #256]",
    "ldp q18, q19, [x2, #288]",
    "ldp q20, q21, [x2, #320]",
    "ldp q22, q23, [x2, #352]",
    "ldp q24, q25, [x2, #384]",
    "ldp q26, q27, [x2, #416]",
    "ldp q28, q29, [x2, #448]",
    "ldp q30, q31, [x2, #480]",
    "ldr w3, [x0, #784]",
    "mrs x5, fpsr",
    "cmp x3, x5",
    "b.eq 2f",
    "msr fpsr, x3",
    "2:",
    "ldr w4, [x0, #788]",
    "mrs x5, fpcr",
    "cmp x4, x5",
    "b.eq 3f",
    "msr fpcr, x4",
    "3:",
    "ldr x3, [x0, #264]",
    "msr nzcv, x3",
    // The program's x16 and x17 in their slots, as a lookup leaves them
    // for the translation it enters.
    "ldr x3, [x0, #248]",
    "mov sp, x3",
    "mrs x4, tpidrro_el0",
    "and x4, x4, #0xfffffffffffffff8",
    "ldp x2, x3, [x0, #128]",
    "adrp x5, _FWE_PARK16@PAGE",
    "ldr x5, [x5, _FWE_PARK16@PAGEOFF]",
    "str x2, [x4, x5]",
    "adrp x5, _FWE_PARK17@PAGE",
    "ldr x5, [x5, _FWE_PARK17@PAGEOFF]",
    "str x3, [x4, x5]",
    "ldr x30, [x0, #240]",
    "ldp x2, x3, [x0, #16]",
    "ldp x4, x5, [x0, #32]",
    "ldp x6, x7, [x0, #48]",
    "ldp x8, x9, [x0, #64]",
    "ldp x10, x11, [x0, #80]",
    "ldp x12, x13, [x0, #96]",
    "ldp x14, x15, [x0, #112]",
    "ldp x18, x19, [x0, #144]",
    "ldp x20, x21, [x0, #160]",
    "ldp x22, x23, [x0, #176]",
    "ldp x24, x25, [x0, #192]",
    "ldp x26, x27, [x0, #208]",
    "ldp x28, x29, [x0, #224]",
    "str xzr, [x0, #808]",
    "ldr x16, [x0, #{g}]",
    "ldr x17, [x0, #{t}]",
    "ldp x0, x1, [x0, #0]",
    "br x17",
    // Any other way on: the trap takes it from the block.
    "9:",
    "brk #0x4c5b",
    ".globl _fwe_exit_gate_end",
    "_fwe_exit_gate_end:",
    "brk #0",
    g = const std::mem::offset_of!(Block, jit_g),
    t = const std::mem::offset_of!(Block, jit_t),
);
