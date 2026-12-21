//! Moving a process into a fresh fwe: the native backend's half of
//! [`fwe_kernel::moving`], which says when and why.
//!
//! A host fork child (not exec'd since) whose program opens the GPU
//! becomes a fresh fwe, exec'd with its pid kept, so the host's parent
//! waits for it as before and Metal works in it. Everything the program
//! has is carried over; the open runs again there.
//!
//! - **Threads.** The thread whose call asked makes the move ([`mover`]);
//!   every other guest thread is brought to the kernel by the wake signal
//!   and parks there with its registers ([`park`]), host signals blocked,
//!   so a signal sent meanwhile stays pending across the exec, as the host
//!   keeps a pending signal.
//! - **Memory.** Every region of the guest's room ([`fwe_kernel::room`]) but
//!   the room's own reservations is made a Mach memory entry, copy-on-write
//!   for private memory, shared for shared memory, and sent to a keeper
//!   process: no port name survives an exec, and the keeper's port reaches
//!   the new image as a registered port (`mach_ports_register`), which
//!   does. The new image maps each entry back at its address. No page is
//!   copied. The keeper is a detached grandchild of fwe's (no guest's
//!   `wait` reaps it); the `SIGCHLD` its parent's end leaves pending is
//!   dropped in the new image ([`fwe_kernel::moving::drop_child_signal`]).
//! - **What the new image's code is at.** The room starts past the band
//!   a fresh process's start-up mappings fall in
//!   ([`fwe_kernel::room::START_BAND_END`]), so the new image's land clear
//!   of the guest's memory; the stubs, which call the old image's gates,
//!   call the new one's ([`repoint`]: the system-call gate's literal and
//!   the exit gate's load, [`crate::jit::exit_words`]); the thread-specific
//!   data slots the stubs use are taken with the same numbers
//!   ([`crate::adopt_slots`]); what fwe knows of the code it prepared
//!   goes along ([`crate::prepare::save`], [`fwe_kernel::lazycode::save`],
//!   [`crate::jit::save_call_stubs`]); translations are made anew, the
//!   code that runs by translation noted again.
//! - **The kernel's state** is what a fork child started as a fresh fwe
//!   takes ([`fwe_kernel::Kernel::save_for_fork`]), with the process's
//!   pending signals and each thread's own state; descriptors are
//!   inherited, close-on-exec ones too (the flag cleared for the exec and
//!   set back), but kqueues, which the kernel rebuilds.

use crate::mach::{
    Header, KERN_SUCCESS, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_MSGH_BITS_COMPLEX,
    MACH_PORT_RIGHT_RECEIVE, MACH_RCV_MSG, MACH_RCV_TIMEOUT, MACH_SEND_MSG, MACH_SEND_TIMEOUT, Ool,
    Port, Received, TASK_BOOTSTRAP_PORT, mach_msg, mach_port_allocate, mach_port_deallocate,
    mach_port_insert_right, mach_port_mod_refs, task,
};
use crate::{KERNEL, LIVE_THREADS, NativePlatform};
use fwe_kernel::snapshot::{Dec, Enc};
use fwe_kernel::{Kernel, Regs, host, thread};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

/// Leads the state: the format, then the build that wrote it.
const MAGIC: u64 = 0x6677_652d_6d6f_7665;

/// The `msgh_id`s of the keeper's messages.
const HELLO_ID: i32 = 0x6677_6d01;
const CARRY_ID: i32 = 0x6677_6d02;
const REQUEST_ID: i32 = 0x6677_6d03;

/// How long the mover waits for the other threads to park, and either
/// side for the keeper.
const WAIT: Duration = Duration::from_secs(10);

/// The records of the threads parked ([`park`]).
static PARKED: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
static PARKED_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Why a parked thread's state cannot be carried, if it cannot.
static REFUSED: Mutex<Option<&'static str>> = Mutex::new(None);

/// The memory tag of fwe's stubs (`crate::prepare`'s).
const STUB_TAG: u32 = 241;

unsafe extern "C" {
    fn posix_spawnattr_setspecialport_np(
        attr: *mut libc::posix_spawnattr_t,
        port: Port,
        which: i32,
    ) -> i32;
    fn posix_spawnattr_set_registered_ports_np(
        attr: *mut libc::posix_spawnattr_t,
        ports: *const Port,
        count: u32,
    ) -> i32;
    fn mach_ports_lookup(task: Port, ports: *mut *mut Port, count: *mut u32) -> i32;
    fn mach_ports_register(task: Port, ports: *const Port, count: u32) -> i32;
    static environ: *const *const libc::c_char;
}

/// `POSIX_SPAWN_SETEXEC`: the spawn replaces this process, its pid kept.
const POSIX_SPAWN_SETEXEC: libc::c_short = 0x40;
/// `mach_make_memory_entry_64`'s flags: a copy-on-write copy of the
/// range, or the range's memory itself.
const MAP_MEM_VM_COPY: i32 = 0x20_0000;
const MAP_MEM_VM_SHARE: i32 = 0x40_0000;
const VM_PROT_READ: i32 = 1;
const VM_PROT_WRITE: i32 = 2;
const VM_INHERIT_SHARE: u32 = 0;

/// This backend can move a process: the kernel asks it so.
pub fn install() {
    fwe_kernel::moving::set_hooks(fwe_kernel::moving::Hooks { mover, park });
}

// --- The old image --------------------------------------------------------

/// Park the calling thread, with `regs`, until the process has moved (the
/// exec ends it here) or the move failed (it goes on).
fn park(regs: &Regs) {
    let blocked = host::signal_mask();
    host::block_signals(&host::full_sigset());
    if let Some(why) = fwe_kernel::moving::thread_refusal() {
        REFUSED.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(why);
    }
    let (record, taken) = thread_record(regs);
    PARKED.lock().unwrap_or_else(|e| e.into_inner()).push(record);
    PARKED_COUNT.fetch_add(1, SeqCst);
    while fwe_kernel::moving::requested() {
        fwe_kernel::procstore::Busy::new().sleep(Duration::from_micros(200));
    }
    // The move failed: this thread goes on as it was.
    fwe_kernel::moving::put_back_thread(&taken);
    PARKED_COUNT.fetch_sub(1, SeqCst);
    host::set_signal_mask(&blocked);
}

/// The calling thread's record: its registers (its guest `x18` from its
/// slot), its thread pointer and its own state; and the signals that were
/// pending for it alone, taken, to put back if the move fails.
fn thread_record(regs: &Regs) -> (Vec<u8>, Vec<(u64, thread::SigInfo)>) {
    let mut regs = *regs;
    regs.x[18] = crate::trap::guest_x18();
    let mut e = Enc::new();
    fwe_kernel::moving::save_regs(&mut e, &regs);
    e.u64(crate::threads::thread_pointer());
    let taken = fwe_kernel::moving::save_thread(&mut e);
    (e.into_bytes(), taken)
}

/// The thread id a record [`thread_record`] wrote names.
fn record_tid(record: &[u8]) -> i32 {
    let mut d = Dec::new(record);
    let _ = fwe_kernel::moving::read_regs(&mut d);
    let _ = d.u64();
    d.i32()
}

/// Move the process, from the thread whose call asked, with its registers:
/// returns only if it could not, with the reason.
fn mover(regs: &Regs) -> String {
    let blocked = host::signal_mask();
    host::block_signals(&host::full_sigset());
    let why = match move_process(regs) {
        Ok(never) => match never {},
        Err(why) => why,
    };
    // The others go on (they see the move fail) and leave their records.
    fwe_kernel::moving::failed();
    while PARKED_COUNT.load(SeqCst) > 0 {
        fwe_kernel::procstore::Busy::new().sleep(Duration::from_micros(200));
    }
    PARKED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    host::set_signal_mask(&blocked);
    why
}

fn move_process(regs: &Regs) -> Result<std::convert::Infallible, String> {
    fwe_kernel::timing::mark("move: asked");
    let since = Instant::now();
    // Every other guest thread to the kernel, where it parks.
    while PARKED_COUNT.load(SeqCst) + 1 < LIVE_THREADS.load(SeqCst) {
        if since.elapsed() > WAIT {
            // Which: those of the process with no record.
            let parked: Vec<i32> = PARKED
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .map(|r| record_tid(r))
                .collect();
            let me = thread::tid();
            let held: Vec<i32> =
                thread::tids().into_iter().filter(|t| *t != me && !parked.contains(t)).collect();
            return Err(format!("threads {held:?} did not stop"));
        }
        thread::wake_others(host::WAKE_SIGNAL);
        fwe_kernel::procstore::Busy::new().sleep(Duration::from_micros(200));
    }
    fwe_kernel::timing::mark("move: threads parked");
    if let Some(why) = fwe_kernel::moving::refusal()
        .or_else(fwe_kernel::moving::thread_refusal)
        .or(*REFUSED.lock().unwrap_or_else(|e| e.into_inner()))
    {
        return Err(why.into());
    }
    let main_alive = thread::tid() == thread::tgid()
        || PARKED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|r| record_tid(r) == thread::tgid());
    if !main_alive {
        return Err("its main thread has ended".into());
    }

    let regions = regions();
    let mut entries = Vec::with_capacity(regions.len());
    let release = |entries: &[Port]| {
        for &p in entries {
            // SAFETY: [ffi] dropping a memory entry made below.
            unsafe { mach_port_deallocate(task(), p) };
        }
    };
    for r in &regions {
        match entry(r) {
            Ok(Some(p)) => entries.push(p),
            Ok(None) => {}
            Err(e) => {
                release(&entries);
                return Err(e);
            }
        }
    }
    fwe_kernel::timing::mark("move: memory entries made");

    let fds = crate::hv::fork_descriptors(&Kernel::<NativePlatform>::fork_private_fds());
    let mut e = Enc::with_capacity(1 << 16);
    e.u64(MAGIC);
    e.u64(crate::hv::fork_build_id());
    e.bytes(&fwe_kernel::fs::host_dir().unwrap_or_default());
    e.bytes(fwe_kernel::x11::host_value().unwrap_or_default());
    e.bytes(fwe_kernel::x11::host_authority().unwrap_or_default());
    e.bytes(fwe_kernel::pulse::host_server().unwrap_or_default());
    e.bytes(fwe_kernel::pulse::host_cookie().unwrap_or_default());
    e.u64(fds.len() as u64);
    for &(fd, cloexec) in &fds {
        e.i32(fd);
        e.bool(cloexec);
    }
    let slots = crate::slots();
    e.u32(slots.tp);
    e.u32(slots.x18);
    e.u64(slots.scratch.len() as u64);
    for s in slots.scratch {
        e.u32(s);
    }
    e.u64(crate::syscall_gate());
    e.u64(regions.len() as u64);
    for r in &regions {
        r.save(&mut e);
    }
    let code = crate::jit::regions_in(0, u64::MAX);
    e.u64(code.len() as u64);
    for (s, end) in code {
        e.u64(s);
        e.u64(end);
    }
    // What fwe keeps of the code it prepared, which the memory carried
    // holds: its stubs and sites, the writes owed to pages not run yet,
    // the call sites linked to call stubs and the exit gate those call.
    e.u64(crate::gate::exit_address());
    crate::prepare::save(&mut e);
    fwe_kernel::lazycode::save(&mut e);
    crate::jit::save_call_stubs(&mut e);
    e.i32(thread::tgid());
    // A guest's SIGKILL from here on ends the process at once (the move
    // would not carry it); one that came before goes with the process's
    // signals, which the new image takes.
    let _ = crate::trap::kill_at_once();
    // The kernel's, then the process's own and each thread's.
    let process_signals;
    {
        let guard = KERNEL.lock();
        let k = guard.as_ref().ok_or("no kernel")?;
        k.save_for_fork(&mut e);
        process_signals = fwe_kernel::moving::save_process(&mut e);
    }
    let parked = std::mem::take(&mut *PARKED.lock().unwrap_or_else(|e| e.into_inner()));
    let (record, mine) = thread_record(regs);
    e.u64(1 + parked.len() as u64);
    e.bytes(&record);
    for p in &parked {
        e.bytes(p);
    }
    let state = e.into_bytes();
    let undo = |entries: &[Port], parked: Vec<Vec<u8>>| {
        release(entries);
        fwe_kernel::moving::put_back_thread(&mine);
        fwe_kernel::moving::put_back_process(&process_signals);
        *PARKED.lock().unwrap_or_else(|e| e.into_inner()) = parked;
        crate::trap::takes_kill();
    };
    fwe_kernel::timing::mark("move: state written");

    let keeper = match start_keeper(&entries, &state) {
        Ok(k) => k,
        Err(e) => {
            undo(&entries, parked);
            return Err(e);
        }
    };
    release(&entries);
    fwe_kernel::timing::mark("move: keeper holds it");
    let e = exec_fresh(keeper.port, keeper.intermediate, &fds);
    // The exec failed: the keeper goes (its port's last right with it).
    // SAFETY: [ffi] dropping our send right to the keeper's port.
    unsafe { mach_port_deallocate(task(), keeper.port) };
    fwe_kernel::moving::put_back_thread(&mine);
    fwe_kernel::moving::put_back_process(&process_signals);
    *PARKED.lock().unwrap_or_else(|e| e.into_inner()) = parked;
    crate::trap::takes_kill();
    Err(e)
}

/// A region of the guest's room carried over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Region {
    start: u64,
    len: u64,
    prot: i32,
    max: i32,
    /// Shared memory (inherited shared), rather than private.
    shared: bool,
    tag: u32,
    /// Its contents go: not readable even at its most (a reservation of
    /// fwe's), it is made again empty.
    empty: bool,
}

impl Region {
    fn save(&self, e: &mut Enc) {
        e.u64(self.start);
        e.u64(self.len);
        e.i32(self.prot);
        e.i32(self.max);
        e.bool(self.shared);
        e.u32(self.tag);
        e.bool(self.empty);
    }

    fn load(d: &mut Dec) -> Region {
        Region {
            start: d.u64(),
            len: d.u64(),
            prot: d.i32(),
            max: d.i32(),
            shared: d.bool(),
            tag: d.u32(),
            empty: d.bool(),
        }
    }
}

/// Every region of the guest's room but the room's own reservations: the
/// guest's memory and what fwe made there (places held, code stubs); and
/// the signal return's trampoline, in the host's window
/// ([`fwe_kernel::room::TRAMPOLINE`]). Not the rest of the host's window,
/// nor what the host had mapped before the room was taken (fwe's image,
/// the shared cache), which the new image has of its own.
fn regions() -> Vec<Region> {
    use fwe_kernel::room;
    let top = fwe_kernel::mm::task_size();
    let mut out = Vec::new();
    let mut at = room::floor();
    while at < top {
        let Some(r) = fwe_kernel::mm::region::query(at) else { break };
        if r.start >= top {
            break;
        }
        at = r.start + r.size;
        let (start, end) = (r.start.max(room::floor()), (r.start + r.size).min(top));
        // In the host's window, only the signal return's trampoline, which
        // carries the tag of fwe's stubs ([`room::TRAMPOLINE`]).
        let window = room::in_window(start, end - start);
        if start >= end
            || window && r.tag != STUB_TAG
            || r.tag == room::TAG
            || room::the_hosts_before(start, end - start)
        {
            continue;
        }
        out.push(Region {
            start,
            len: end - start,
            prot: r.protection,
            max: r.max_protection,
            shared: !r.private,
            tag: r.tag,
            empty: r.max_protection & VM_PROT_READ == 0,
        });
    }
    out
}

/// The most protection shared region `r` keeps across the move, its
/// entry's and its mapping's: its most, but never writable and executable
/// at once, which macOS refuses shared memory (and so a region that is
/// neither raised to): of the two, what it has now, else writable.
fn shared_most(r: &Region) -> i32 {
    const WX: i32 = 2 | 4;
    let most = r.max & 7;
    if most & WX != WX {
        most
    } else if r.prot & 4 != 0 {
        most & !2
    } else {
        most & !4
    }
}

/// A memory entry of region `r`, of its most protection: copy-on-write of
/// private memory, the memory itself for shared; none for an empty one.
/// For the moment it is made, a private region is readable (its pages are
/// copied by reading them), and a shared one has its most protection (an
/// entry that shares asks for no more than the region's protection then).
fn entry(r: &Region) -> Result<Option<Port>, String> {
    use crate::mach::{mach_make_memory_entry_64, mach_vm_protect};
    if r.empty {
        return Ok(None);
    }
    let during = if r.shared { shared_most(r) } else { r.prot | VM_PROT_READ };
    let changed = during != r.prot;
    if changed {
        // SAFETY: [ffi] a protection change of a region of the room, within its
        // most and set back below, with every other guest thread parked.
        let kr = unsafe { mach_vm_protect(task(), r.start, r.len, 0, during) };
        if kr != KERN_SUCCESS {
            return Err(format!(
                "no protection {during} for the memory entry of {:#x}+{:#x}: {kr:#x}",
                r.start, r.len
            ));
        }
    }
    let mut size = r.len;
    let mut port: Port = 0;
    let how = if r.shared { MAP_MEM_VM_SHARE } else { MAP_MEM_VM_COPY };
    // SAFETY: [ffi] an entry of this task's own memory.
    let kr = unsafe {
        mach_make_memory_entry_64(
            task(),
            &mut size,
            r.start,
            // Its most, which a mapping of it can be given.
            how | if r.shared { shared_most(r) } else { r.max & 7 },
            &mut port,
            0,
        )
    };
    if changed {
        // SAFETY: [ffi] setting back the protection changed above.
        unsafe { mach_vm_protect(task(), r.start, r.len, 0, r.prot) };
    }
    if kr != KERN_SUCCESS || size < r.len {
        if kr == KERN_SUCCESS {
            // SAFETY: [ffi] dropping the short entry just made.
            unsafe { mach_port_deallocate(task(), port) };
        }
        return Err(format!(
            "no memory entry of {:#x}+{:#x} (prot {}/{}, {}): {kr:#x}",
            r.start,
            r.len,
            r.prot,
            r.max,
            if r.shared { "shared" } else { "private" }
        ));
    }
    Ok(Some(port))
}

/// The keeper holding the memory and state: a send right to its port, and
/// the pid of the process that started it and ended (whose `SIGCHLD` the
/// new image drops).
struct Keeper {
    port: Port,
    intermediate: i32,
}

/// The carry message: the entries and the real bootstrap port, and the
/// state.
#[repr(C, packed(4))]
#[derive(Clone, Copy, Default)]
struct Carry {
    header: Header,
    descriptors: u32,
    ports: Ool,
    state: Ool,
}

/// Start the keeper and hand it `entries` and `state`.
fn start_keeper(entries: &[Port], state: &[u8]) -> Result<Keeper, String> {
    let Some(fwe) = crate::FWE_EXE.get() else { return Err("fwe's own path is unknown".into()) };
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(fwe.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let argv = [path.as_ptr(), c"--move-keeper".as_ptr(), std::ptr::null()];
    let mut rx: Port = 0;
    // SAFETY: [ffi] allocating a receive right and a send right for it.
    unsafe {
        if mach_port_allocate(task(), MACH_PORT_RIGHT_RECEIVE, &mut rx) != KERN_SUCCESS {
            return Err("allocating a port failed".into());
        }
        mach_port_insert_right(task(), rx, rx, MACH_MSG_TYPE_MAKE_SEND);
    }
    let drop_rx = || {
        // SAFETY: [ffi] dropping the rights allocated above.
        unsafe {
            mach_port_deallocate(task(), rx);
            mach_port_mod_refs(task(), rx, MACH_PORT_RIGHT_RECEIVE, -1);
        }
    };
    let mut pid: libc::pid_t = 0;
    // SAFETY: [ffi] spawn attributes made, used and destroyed here; every
    // pointer passed lives across the call. The keeper's file actions close
    // every descriptor it does not need: it keeps none of the program's open.
    let rc = unsafe {
        let mut attr: libc::posix_spawnattr_t = std::ptr::null_mut();
        libc::posix_spawnattr_init(&mut attr);
        libc::posix_spawnattr_setflags(
            &mut attr,
            (libc::POSIX_SPAWN_SETSIGMASK
                | libc::POSIX_SPAWN_SETSIGDEF
                | libc::POSIX_SPAWN_CLOEXEC_DEFAULT) as libc::c_short,
        );
        let mut all = host::empty_sigset();
        libc::sigfillset(&mut all);
        libc::posix_spawnattr_setsigmask(&mut attr, &all);
        let mut defaults = all;
        libc::sigdelset(&mut defaults, libc::SIGKILL);
        libc::sigdelset(&mut defaults, libc::SIGSTOP);
        libc::posix_spawnattr_setsigdefault(&mut attr, &defaults);
        posix_spawnattr_setspecialport_np(&mut attr, rx, TASK_BOOTSTRAP_PORT);
        let rc = libc::posix_spawn(
            &mut pid,
            path.as_ptr(),
            std::ptr::null(),
            &attr,
            argv.as_ptr() as *const *mut libc::c_char,
            environ as *const *mut libc::c_char,
        );
        libc::posix_spawnattr_destroy(&mut attr);
        rc
    };
    if rc != 0 {
        drop_rx();
        return Err(format!(
            "starting the keeper failed: {}",
            std::io::Error::from_raw_os_error(rc)
        ));
    }
    // It forks the keeper and ends: reaped here, where no guest's `wait`
    // sees it.
    let mut status = 0;
    // SAFETY: [ffi] reaping the process just spawned.
    while unsafe { libc::waitpid(pid, &mut status, 0) } < 0 && host::last_errno().is(libc::EINTR) {}
    // Its end's `SIGCHLD`, pending while every thread blocks signals, is
    // fwe's: dropped here if the move fails, and in the new image.
    fwe_kernel::moving::drop_child_signal(pid);
    let r = hand_to_keeper(rx, entries, state);
    drop_rx();
    r.map(|port| Keeper { port, intermediate: pid })
}

/// Take the keeper's hello on `rx` (a send right to its port), and send it
/// the entries, the real bootstrap port and the state.
fn hand_to_keeper(rx: Port, entries: &[Port], state: &[u8]) -> Result<Port, String> {
    let mut hello = Received::<Header>::new();
    // SAFETY: [ffi] receiving into a buffer of the size given.
    let kr = unsafe {
        mach_msg(
            &mut hello.message,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            size_of::<Received<Header>>() as u32,
            rx,
            WAIT.as_millis() as u32,
            0,
        )
    };
    let id = hello.message.id;
    if kr != KERN_SUCCESS || id != HELLO_ID {
        return Err(format!("the keeper did not answer ({kr:#x})"));
    }
    let keeper = hello.message.remote;
    let mut ports = entries.to_vec();
    // SAFETY: [ffi] reading the global the runtime set up.
    ports.push(unsafe { crate::mach::bootstrap_port });
    let mut carry = Carry {
        header: Header {
            bits: MACH_MSG_TYPE_COPY_SEND | MACH_MSGH_BITS_COMPLEX,
            size: size_of::<Carry>() as u32,
            remote: keeper,
            id: CARRY_ID,
            ..Header::default()
        },
        descriptors: 2,
        ports: Ool::ports(&ports),
        state: Ool::bytes(state),
    };
    // SAFETY: [ffi] a complete message whose descriptors point at live buffers.
    let kr = unsafe {
        mach_msg(
            &mut carry.header,
            MACH_SEND_MSG | MACH_SEND_TIMEOUT,
            size_of::<Carry>() as u32,
            0,
            0,
            WAIT.as_millis() as u32,
            0,
        )
    };
    if kr != KERN_SUCCESS {
        // SAFETY: [ffi] dropping the send right the hello carried.
        unsafe { mach_port_deallocate(task(), keeper) };
        return Err(format!("handing the keeper the memory failed ({kr:#x})"));
    }
    Ok(keeper)
}

/// Exec fwe in this process, the keeper's port registered, `fds` kept
/// open: returns only if the exec failed, with the reason.
fn exec_fresh(keeper: Port, intermediate: i32, fds: &[(i32, bool)]) -> String {
    let Some(fwe) = crate::FWE_EXE.get() else { return "fwe's own path is unknown".into() };
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(fwe.as_os_str().as_bytes()) else {
        return "fwe's own path holds a NUL".into();
    };
    // Under the host allocator fwe starts under, first in its environment
    // (`fwe_kernel::room::HOST_ALLOCATOR_ENV`).
    let mut words: Vec<std::ffi::CString> = vec![path.clone(), c"--host-allocator".to_owned()];
    words.extend(crate::hv::passed_on().into_iter().filter_map(|w| std::ffi::CString::new(w).ok()));
    words.push(c"--move-in".to_owned());
    words.push(std::ffi::CString::new(intermediate.to_string()).expect("no NUL in a number"));
    let mut argv: Vec<*const libc::c_char> = words.iter().map(|w| w.as_ptr()).collect();
    argv.push(std::ptr::null());
    // The host's environment, with the allocator fwe starts under.
    let allocator = fwe_kernel::room::HOST_ALLOCATOR_ENV;
    let mut env: Vec<std::ffi::CString> = std::env::vars_os()
        .filter(|(k, _)| k.as_bytes() != allocator.split('=').next().unwrap_or_default().as_bytes())
        .filter_map(|(k, v)| {
            std::ffi::CString::new([k.as_bytes(), b"=", v.as_bytes()].concat()).ok()
        })
        .collect();
    env.insert(0, std::ffi::CString::new(allocator).expect("no NUL"));
    let mut envp: Vec<*const libc::c_char> = env.iter().map(|w| w.as_ptr()).collect();
    envp.push(std::ptr::null());
    fwe_kernel::vulkan::device::before_exec(None);
    fwe_kernel::host::hand_over_for_exec();
    fwe_kernel::timing::mark("move: exec");
    // SAFETY: [ffi] spawn attributes made, used and destroyed here; the
    // descriptors' flags set back if the exec fails.
    let rc = unsafe {
        let mut attr: libc::posix_spawnattr_t = std::ptr::null_mut();
        libc::posix_spawnattr_init(&mut attr);
        libc::posix_spawnattr_setflags(
            &mut attr,
            POSIX_SPAWN_SETEXEC | libc::POSIX_SPAWN_SETSIGMASK as libc::c_short,
        );
        let mut all = host::empty_sigset();
        libc::sigfillset(&mut all);
        libc::posix_spawnattr_setsigmask(&mut attr, &all);
        posix_spawnattr_set_registered_ports_np(&mut attr, &keeper, 1);
        for &(fd, cloexec) in fds {
            if cloexec {
                libc::fcntl(fd, libc::F_SETFD, 0);
            }
        }
        let rc = libc::posix_spawn(
            std::ptr::null_mut(),
            path.as_ptr(),
            std::ptr::null(),
            &attr,
            argv.as_ptr() as *const *mut libc::c_char,
            envp.as_ptr() as *const *mut libc::c_char,
        );
        for &(fd, cloexec) in fds {
            if cloexec {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
        libc::posix_spawnattr_destroy(&mut attr);
        rc
    };
    format!("the exec failed: {}", std::io::Error::from_raw_os_error(rc))
}

// --- The keeper -------------------------------------------------------------

/// `fwe --move-keeper`: started by a moving process, its bootstrap port
/// that process's. It forks the keeper, which no `wait` of the program's
/// sees, and ends; the keeper takes the memory and state, waits for the
/// new image's request and answers it, then ends. Does not return.
pub fn keeper() -> ! {
    // SAFETY: [ffi] a fork of this single-threaded process; the parent only
    // ends.
    match unsafe { libc::fork() } {
        0 => {}
        _ => fwe_kernel::host::sys::_exit(0),
    }
    fwe_kernel::host::sys::setsid();
    let code = match keep() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("fwe: the keeper of a moving process: {e}");
            1
        }
    };
    fwe_kernel::host::sys::_exit(code)
}

fn keep() -> Result<(), String> {
    use crate::mach::task_get_special_port;
    let mut mover: Port = 0;
    let mut mine: Port = 0;
    // SAFETY: [ffi] reading this task's bootstrap port (the mover's) and making
    // a port of its own.
    unsafe {
        task_get_special_port(task(), TASK_BOOTSTRAP_PORT, &mut mover);
        if mach_port_allocate(task(), MACH_PORT_RIGHT_RECEIVE, &mut mine) != KERN_SUCCESS {
            return Err("allocating a port failed".into());
        }
    }
    let mut hello = Header {
        bits: MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MAKE_SEND << 8,
        size: size_of::<Header>() as u32,
        remote: mover,
        local: mine,
        id: HELLO_ID,
        ..Header::default()
    };
    // SAFETY: [ffi] a complete message.
    let kr = unsafe {
        mach_msg(
            &mut hello,
            MACH_SEND_MSG | MACH_SEND_TIMEOUT,
            size_of::<Header>() as u32,
            0,
            0,
            WAIT.as_millis() as u32,
            0,
        )
    };
    if kr != KERN_SUCCESS {
        return Err(format!("the hello failed ({kr:#x})"));
    }
    let mut carried = Received::<Carry>::new();
    // SAFETY: [ffi] receiving into a buffer of the size given.
    let kr = unsafe {
        mach_msg(
            &mut carried.message.header,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            size_of::<Received<Carry>>() as u32,
            mine,
            WAIT.as_millis() as u32,
            0,
        )
    };
    let id = carried.message.header.id;
    if kr != KERN_SUCCESS || id != CARRY_ID {
        return Err(format!("nothing to keep came ({kr:#x})"));
    }
    // The new image's request, once it runs.
    let mut request = Received::<Header>::new();
    // SAFETY: [ffi] receiving into a buffer of the size given.
    let kr = unsafe {
        mach_msg(
            &mut request.message,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            size_of::<Received<Header>>() as u32,
            mine,
            WAIT.as_millis() as u32,
            0,
        )
    };
    let id = request.message.id;
    if kr != KERN_SUCCESS || id != REQUEST_ID {
        return Err(format!("the new image did not ask ({kr:#x})"));
    }
    let mut answer = carried.message;
    answer.header.bits = MACH_MSG_TYPE_MOVE_SEND_ONCE | MACH_MSGH_BITS_COMPLEX;
    answer.header.remote = request.message.remote;
    answer.header.local = 0;
    answer.header.size = size_of::<Carry>() as u32;
    // The rights and bytes received go on as they came, deallocated as sent.
    answer.ports.bits = answer.ports.bits & !(0xff << 16) | 17 << 16 | 1;
    answer.state.bits |= 1;
    // SAFETY: [ffi] a complete message whose descriptors are the ones received.
    let kr = unsafe {
        mach_msg(
            &mut answer.header,
            MACH_SEND_MSG | MACH_SEND_TIMEOUT,
            size_of::<Carry>() as u32,
            0,
            0,
            WAIT.as_millis() as u32,
            0,
        )
    };
    if kr != KERN_SUCCESS {
        return Err(format!("answering the new image failed ({kr:#x})"));
    }
    Ok(())
}

// --- The new image ----------------------------------------------------------

/// `fwe --move-in PID`: the new image of a process that moved, PID the
/// keeper's parent. Takes the memory and state and resumes every thread.
/// Does not return.
pub fn arrive(intermediate: i32) -> ! {
    match settle_in(intermediate) {
        Ok(never) => match never {},
        Err(e) => {
            // The old image is gone: the process ends, as one whose exec
            // failed past its point of no return.
            fwe_kernel::trace::note_to_file(&format!("the move into a fresh fwe failed: {e}"));
            eprintln!("fwe: the move into a fresh fwe failed: {e}");
            fwe_kernel::host::sys::_exit(127)
        }
    }
}

fn settle_in(intermediate: i32) -> Result<std::convert::Infallible, String> {
    // The places the old image's held: the translation tables', then the
    // room, before anything else maps.
    crate::jit::reserve_table();
    fwe_kernel::room::hold();
    fwe_kernel::timing::mark("moved: room held");
    let (ports, state) = ask_keeper()?;
    fwe_kernel::timing::mark("moved: state received");
    let (entries, bootstrap) = ports.split_at(ports.len().saturating_sub(1));
    if let Some(&b) = bootstrap.first() {
        // SAFETY: [ffi] the copy of the real bootstrap port (this image has
        // it).
        unsafe { mach_port_deallocate(task(), b) };
    }
    let mut d = Dec::new(&state);
    if d.u64() != MAGIC || d.u64() != crate::hv::fork_build_id() {
        return Err("the state is another build's".into());
    }
    let dir = d.bytes();
    if !dir.is_empty() {
        fwe_kernel::fs::adopt_host_dir(dir);
    }
    let (display, authority) = (d.bytes(), d.bytes());
    fwe_kernel::x11::set_host(
        (!display.is_empty()).then_some(&display[..]),
        (!authority.is_empty()).then_some(&authority[..]),
    );
    let (pulse, cookie) = (d.bytes(), d.bytes());
    fwe_kernel::pulse::set_host(
        (!pulse.is_empty()).then_some(&pulse[..]),
        (!cookie.is_empty()).then_some(&cookie[..]),
    );
    let n = d.count(5);
    for _ in 0..n {
        let (fd, cloexec) = (d.i32(), d.bool());
        if cloexec {
            // Setting back the flag the descriptor had.
            fwe_kernel::host::sys::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
    }
    let tp = d.u32();
    let x18 = d.u32();
    let n = d.count(4);
    let scratch: Vec<u32> = (0..n).map(|_| d.u32()).collect();
    crate::adopt_slots(tp, x18, &scratch)?;
    let old_gate = d.u64();
    let n = d.count(30);
    let regions: Vec<Region> = (0..n).map(|_| Region::load(&mut d)).collect();
    map_back(&regions, entries)?;
    fwe_kernel::timing::mark("moved: memory mapped");
    let n = d.count(16);
    let code: Vec<(u64, u64)> = (0..n).map(|_| (d.u64(), d.u64())).collect();
    let old_exit = d.u64();
    let gates = Gates {
        syscall: (old_gate, crate::syscall_gate()),
        exit: (old_exit, crate::gate::exit_address()),
    };
    let stubs = repoint(&regions, gates);
    fwe_kernel::timing::mark("moved: stubs repointed");
    crate::prepare::load(&mut d, crate::syscall_gate())?;
    fwe_kernel::lazycode::load(&mut d);
    crate::jit::load_call_stubs(&mut d, old_exit)?;
    let tgid = d.i32();

    fwe_kernel::moving::drop_child_signal(intermediate);
    thread::init_main(tgid);
    let platform = NativePlatform { slots: crate::slots(), page_size: crate::page_size() };
    let k = Kernel::restore_for_fork(platform, &mut d);
    if tgid != host::getpid() as i32
        && let Some(fs) = k.fs.as_ref()
    {
        fwe_kernel::pidns::adopt(&fs.ns, tgid);
    }
    fwe_kernel::moving::load_process(&mut d);
    for (s, e) in code {
        crate::jit::code(s, e - s);
    }
    crate::trap::set_tracing(k.tracer.enabled);
    *KERNEL.lock() = Some(k);
    fwe_kernel::reaper::start_if_reaper();
    let n = d.count(8);
    let records: Vec<Vec<u8>> = (0..n).map(|_| d.bytes()).collect();
    d.finish()?;
    fwe_kernel::timing::mark("moved: kernel restored");
    install();
    crate::trap::install_handlers();
    fwe_kernel::procstore::entered();
    // The main thread's on this one; every other on a host thread of its
    // own.
    let main = records.iter().position(|r| record_tid(r) == tgid).ok_or("no main thread")?;
    LIVE_THREADS.store(records.len(), SeqCst);
    for (i, r) in records.iter().enumerate() {
        if i != main && !crate::threads::start_moved(r.clone()) {
            return Err("starting a thread failed".into());
        }
    }
    fwe_kernel::timing::mark(&format!("moved: {} threads, {stubs} stubs repointed", records.len()));
    fwe_kernel::trace::note_to_file(&format!(
        "moved into a fresh fwe: {} threads, {} regions, {stubs} stubs repointed",
        records.len(),
        regions.len()
    ));
    crate::threads::become_moved(&records[main])
}

/// Ask the keeper (the registered port) for what it holds: the ports and
/// the state.
fn ask_keeper() -> Result<(Vec<Port>, Vec<u8>), String> {
    let mut list: *mut Port = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: [ffi] the registered ports, an array the kernel allocates.
    let kr = unsafe { mach_ports_lookup(task(), &mut list, &mut count) };
    if kr != KERN_SUCCESS || count == 0 || list.is_null() {
        return Err(format!("no keeper's port ({kr:#x})"));
    }
    // SAFETY: [ptr] the array of `count` names the lookup returned.
    let keeper = unsafe { *list };
    // SAFETY: [ffi] the registered ports cleared: none is carried further.
    unsafe { mach_ports_register(task(), [0 as Port].as_ptr(), 1) };
    let mut reply: Port = 0;
    // SAFETY: [ffi] a receive right for the answer.
    unsafe { mach_port_allocate(task(), MACH_PORT_RIGHT_RECEIVE, &mut reply) };
    let mut request = Header {
        bits: MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MAKE_SEND_ONCE << 8,
        size: size_of::<Header>() as u32,
        remote: keeper,
        local: reply,
        id: REQUEST_ID,
        ..Header::default()
    };
    // SAFETY: [ffi] a complete message.
    let kr = unsafe {
        mach_msg(
            &mut request,
            MACH_SEND_MSG | MACH_SEND_TIMEOUT,
            size_of::<Header>() as u32,
            0,
            0,
            WAIT.as_millis() as u32,
            0,
        )
    };
    if kr != KERN_SUCCESS {
        return Err(format!("asking the keeper failed ({kr:#x})"));
    }
    let mut answer = Received::<Carry>::new();
    // SAFETY: [ffi] receiving into a buffer of the size given.
    let kr = unsafe {
        mach_msg(
            &mut answer.message.header,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            size_of::<Received<Carry>>() as u32,
            reply,
            WAIT.as_millis() as u32,
            0,
        )
    };
    if kr != KERN_SUCCESS {
        return Err(format!("the keeper did not answer ({kr:#x})"));
    }
    // SAFETY: [ffi] the descriptors of the answer just received, read once.
    let (ports, state) =
        unsafe { (answer.message.ports.take_ports(), answer.message.state.take_bytes()) };
    // SAFETY: [ffi] the rights used above, dropped.
    unsafe {
        mach_port_deallocate(task(), keeper);
        mach_port_mod_refs(task(), reply, MACH_PORT_RIGHT_RECEIVE, -1);
    }
    Ok((ports, state))
}

/// Map each region at its place, its entry over the room, as it was: its
/// protections, its tag; an empty one made again empty.
fn map_back(regions: &[Region], entries: &[Port]) -> Result<(), String> {
    use crate::mach::{VM_FLAGS_FIXED, VM_FLAGS_OVERWRITE, VM_INHERIT_COPY, mach_vm_map};
    let entries_len = entries.len();
    let mut entries = entries.iter();
    for r in regions {
        // The room's taken first; the trampoline, in the host's window, is
        // mapped only where nothing is (its place, kept free).
        let in_room = !fwe_kernel::room::in_window(r.start, r.len);
        if in_room && !fwe_kernel::room::claim(r.start, r.len) {
            return Err(format!(
                "{:#x}+{:#x} is not the room's here ({})",
                r.start,
                r.len,
                fwe_kernel::room::why_not(r.start, r.len)
            ));
        }
        let object =
            if r.empty { 0 } else { *entries.next().ok_or("fewer memory entries than regions")? };
        let mut at = r.start;
        let inherit = if r.shared { VM_INHERIT_SHARE } else { VM_INHERIT_COPY };
        // SAFETY: [ffi] mapping over the place just claimed in this task's
        // room.
        let kr = unsafe {
            mach_vm_map(
                task(),
                &mut at,
                r.len,
                0,
                VM_FLAGS_FIXED
                    | if in_room { VM_FLAGS_OVERWRITE } else { 0 }
                    | (r.tag << 24) as i32,
                object,
                0,
                0,
                r.prot,
                if r.shared { shared_most(r) } else { r.max },
                inherit,
            )
        };
        if object != 0 {
            // SAFETY: [ffi] the entry, mapped (or not): its right goes.
            unsafe { mach_port_deallocate(task(), object) };
        }
        if kr != KERN_SUCCESS {
            return Err(format!(
                "mapping {:#x}+{:#x} back failed ({kr:#x}; entry {object:#x}, {} entries for {} regions)",
                r.start,
                r.len,
                entries_len,
                regions.len()
            ));
        }
    }
    Ok(())
}

/// The old image's gates and this one's: the system-call gate's, `(old,
/// new)`, and the exit gate's.
#[derive(Clone, Copy)]
struct Gates {
    syscall: (u64, u64),
    exit: (u64, u64),
}

/// Point every stub at this image's gates, in each region of fwe's stubs:
/// each literal holding the old image's system-call gate's address, and
/// each load of the old exit gate's into `x17` (`crate::jit::exit_words`).
/// How many it changed.
fn repoint(regions: &[Region], gates: Gates) -> usize {
    use crate::mach::mach_vm_protect;
    if gates.syscall.0 == gates.syscall.1 && gates.exit.0 == gates.exit.1 {
        return 0;
    }
    let mut n = 0;
    for r in regions.iter().filter(|r| r.tag == STUB_TAG && !r.empty) {
        // SAFETY: [ffi] a region of fwe's stubs in this task, made writable for
        // the change (a private copy of its pages) and set back.
        unsafe {
            mach_vm_protect(task(), r.start, r.len, 0, VM_PROT_READ | VM_PROT_WRITE | 0x10);
            let words = std::slice::from_raw_parts_mut(r.start as *mut u32, (r.len / 4) as usize);
            n += repoint_words(words, gates.syscall.0, gates.syscall.1);
            n += repoint_exit(words, gates.exit.0, gates.exit.1);
            mach_vm_protect(task(), r.start, r.len, 0, r.prot);
            crate::prepare::flush_icache(r.start, r.len);
        }
    }
    n
}

/// Replace each load of exit gate address `old` into `x17`
/// (`crate::jit::exit_words`) in `words` with one of `new`: how many.
fn repoint_exit(words: &mut [u32], old: u64, new: u64) -> usize {
    if old == new || old == 0 {
        return 0;
    }
    let (was, now) = (crate::jit::exit_words(old), crate::jit::exit_words(new));
    let mut n = 0;
    let mut i = 0;
    while i + 4 <= words.len() {
        if words[i..i + 4] == was {
            words[i..i + 4].copy_from_slice(&now);
            n += 1;
            i += 4;
        } else {
            i += 1;
        }
    }
    n
}

/// Replace each 64-bit literal `old` (two words, at any word) in `words`
/// with `new`: how many.
fn repoint_words(words: &mut [u32], old: u64, new: u64) -> usize {
    if old == new || old == 0 {
        return 0;
    }
    let (lo, hi) = (old as u32, (old >> 32) as u32);
    let mut n = 0;
    let mut i = 0;
    while i + 1 < words.len() {
        if words[i] == lo && words[i + 1] == hi {
            words[i] = new as u32;
            words[i + 1] = (new >> 32) as u32;
            n += 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each load of the old exit gate's address into `x17` becomes one of
    /// the new address, whichever of its half-words are 0.
    #[test]
    fn the_exit_gates_load_is_repointed() {
        let (old, new) = (0x0000_0001_0234_60b0u64, 0x0000_0001_0000_70b0u64);
        let mut words = vec![7];
        words.extend(crate::jit::exit_words(old));
        words.push(9);
        words.extend(crate::jit::exit_words(old));
        assert_eq!(repoint_exit(&mut words, old, new), 2);
        let mut want = vec![7];
        want.extend(crate::jit::exit_words(new));
        want.push(9);
        want.extend(crate::jit::exit_words(new));
        assert_eq!(words, want);
        assert_eq!(repoint_exit(&mut words, old, new), 0);
    }

    #[test]
    fn a_stubs_gate_literal_is_repointed_wherever_it_falls() {
        let old = 0x0000_0001_0234_5678u64;
        let new = 0x0000_0001_0999_0000u64;
        let mut words =
            vec![0xd503_201f, old as u32, (old >> 32) as u32, 7, old as u32, (old >> 32) as u32];
        assert_eq!(repoint_words(&mut words, old, new), 2);
        assert_eq!(
            words,
            vec![0xd503_201f, new as u32, (new >> 32) as u32, 7, new as u32, (new >> 32) as u32]
        );
        // Half of one, or another address, is left alone.
        let mut other = vec![old as u32, 9, (old >> 32) as u32];
        assert_eq!(repoint_words(&mut other, old, new), 0);
    }

    /// A shared mapping of a file read only (its most read and execute)
    /// gets an entry of its most, and keeps its protection.
    #[test]
    fn a_read_only_shared_region_gets_an_entry_of_its_most() {
        let exe = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let len = 0x8000;
        let map = fwe_kernel::hostmap::HostMap::file(
            std::os::fd::AsRawFd::as_raw_fd(&exe),
            0,
            len,
            libc::PROT_READ,
            true,
        )
        .unwrap();
        let p = map.addr();
        let q = fwe_kernel::mm::region::query(p as u64).unwrap();
        assert_eq!((q.protection, q.private), (1, false));
        assert_ne!(q.max_protection, q.protection);
        let r = Region {
            start: p as u64,
            len: len as u64,
            prot: q.protection,
            max: q.max_protection,
            shared: true,
            tag: q.tag,
            empty: false,
        };
        let port = entry(&r).unwrap().unwrap();
        assert_eq!(fwe_kernel::mm::region::query(p as u64).unwrap().protection, 1);
        // SAFETY: [ffi] the entry just made.
        unsafe { mach_port_deallocate(task(), port) };
    }

    /// A shared region's most is never writable and executable at once:
    /// of the two, what it has now, else writable.
    #[test]
    fn a_shared_regions_most_is_not_writable_and_executable() {
        let shared = |prot, max| Region {
            start: 0,
            len: 0x4000,
            prot,
            max,
            shared: true,
            tag: 0,
            empty: false,
        };
        assert_eq!(shared_most(&shared(3, 7)), 3);
        assert_eq!(shared_most(&shared(5, 7)), 5);
        assert_eq!(shared_most(&shared(0, 7)), 3);
        assert_eq!(shared_most(&shared(1, 3)), 3);
        assert_eq!(shared_most(&shared(1, 5)), 5);
    }

    #[test]
    fn a_region_round_trips() {
        let r = Region {
            start: 0x2_0000_0000,
            len: 0x8000,
            prot: 5,
            max: 7,
            shared: true,
            tag: 241,
            empty: false,
        };
        let mut e = Enc::new();
        r.save(&mut e);
        let b = e.into_bytes();
        let mut d = Dec::new(&b);
        assert_eq!(Region::load(&mut d), r);
        d.finish().unwrap();
    }
}
