//! `fork` and `vfork` in the VM.
//!
//! A host `fork` of a VM process is out of the question: the child could not
//! use the VM it copied, and a VM process MUST NOT fork (see
//! `docs/hypervisor.md`). Instead the child is a fresh fwe process, started
//! with `posix_spawn`, that receives the parent's memory and kernel state,
//! builds a VM of its own around them and resumes the guest where the
//! parent called `fork`, with `x0` = 0. No page of private memory is ever
//! in both processes' VMs: the runtimes that run Linux programs this way
//! without trouble never share one either. A child that shares its
//! parent's address space (`CLONE_VM` without `CLONE_VFORK`) is started the
//! same way, but maps the parent's slab, a memory object of its own that
//! both map as shared memory, and joins the parent's group
//! ([`super::group`]).
//!
//! - **Memory.** The child reserves the slab at the same address
//!   ([`super::window`]) and takes the parent's records of its mappings
//!   ([`super::mem`]), from which it fills its own page tables. A `fork`
//!   child is sent a copy of every page of the slab that exists (copying
//!   is about fifty times cheaper than an APFS file clone, which writes the
//!   memory to disk), with the parent's vCPUs stopped, so it sees one
//!   instant. A `vfork` child is sent nothing up front: its private pages
//!   are unmapped until it touches them, when it fetches them from the
//!   parent, whose waiting thread serves it; before it execs or ends it
//!   sends back the bytes it changed, and the parent resumes once they are
//!   in its memory, so what a vfork child writes the parent sees, as on
//!   Linux. Shared memory (`MAP_SHARED`) is passed as its file, which the
//!   child maps: those pages are in both VMs, as Linux shares them.
//! - **Hand-off.** The parent gives the child a receive right of its own as
//!   its bootstrap port. The child sends a request there; the reply carries
//!   the real bootstrap port (which the child puts back) and the state as
//!   out-of-line data. The memory goes over a socket pair. The child
//!   writes a byte once it is ready to run, and runs no guest code before
//!   the parent's answer on the socket ([`GO`]), sent once the parent has
//!   recorded it (its exit signal, its tracer, its group).
//! - **State.** The kernel's own ([`fwe_kernel::Kernel::save_for_fork`]),
//!   then what the backend holds: the forking thread's registers and thread
//!   pointer, the memory records and the slab's use.
//! - **Descriptors.** Every descriptor is inherited, close-on-exec ones
//!   too (their flag is cleared for the spawn and set back on both sides),
//!   except kqueues, which the host never passes on: the kernel rebuilds
//!   the ones behind `epoll` and `timerfd`.

use super::backend::{self, HvPlatform};
use super::{mem, vm, window};
use fwe_abi::{clone as cl, err, errno};
use fwe_kernel::snapshot::{Dec, Enc};
use fwe_kernel::{FpRegs, Kernel, Regs, host, thread, uaccess};
use std::sync::atomic::{AtomicI32, Ordering};

// --- Mach ---------------------------------------------------------------

use crate::mach::{
    Header, KERN_SUCCESS, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_MSGH_BITS_COMPLEX,
    MACH_PORT_RIGHT_RECEIVE, MACH_RCV_MSG, MACH_RCV_TIMED_OUT, MACH_RCV_TIMEOUT, MACH_SEND_MSG,
    MACH_SEND_TIMEOUT, Ool, Port, Received, TASK_BOOTSTRAP_PORT, bootstrap_port, mach_msg,
    mach_port_allocate, mach_port_deallocate, mach_port_insert_right, mach_port_mod_refs, task,
    task_get_special_port, task_set_special_port,
};

/// The parent's reply: the ports (the real bootstrap port) and the state.
#[repr(C, packed(4))]
#[derive(Clone, Copy, Default)]
struct Handoff {
    header: Header,
    descriptors: u32,
    ports: Ool,
    state: Ool,
}
const _: () = assert!(size_of::<Handoff>() == 60);

unsafe extern "C" {
    fn posix_spawnattr_setspecialport_np(
        attr: *mut libc::posix_spawnattr_t,
        port: Port,
        which: i32,
    ) -> i32;
    static environ: *const *const libc::c_char;
}

/// The `msgh_id` of the child's request and of the answer.
const HANDOFF_ID: i32 = 0x6677_6b01;
/// Leads the state: the format, and the build that wrote it, which is checked
/// to be the build reading it.
const STATE_MAGIC: u64 = 0x6677_652d_666f_726b;

pub(super) fn build_id() -> u64 {
    // The crate version and the size of this binary's executable file
    // tell builds apart well enough for a binary talking to itself.
    let size = crate::FWE_EXE.get().and_then(|p| std::fs::metadata(p).ok()).map_or(0, |m| m.len());
    size ^ env!("CARGO_PKG_VERSION").bytes().fold(0u64, |h, b| h.rotate_left(5) ^ b as u64)
}

/// How long either side waits for the other's message.
const HANDOFF_TIMEOUT_MS: u32 = 10_000;

// --- What the child is given ----------------------------------------------

/// Bytes per write of the memory a `fork` child is sent.
const STREAM_CHUNK: u64 = 1 << 20;

/// Send a `fork` child every page of the slab that exists (untouched
/// pages are zero in the child too), as `(address, length, bytes)` runs,
/// then `(0, 0)`.
fn stream_memory(sock: i32) -> Result<(), String> {
    use window::HOST_PAGE;
    let send = |addr: u64, len: u64| -> Result<(), String> {
        let mut hdr = [0u8; 16];
        hdr[..8].copy_from_slice(&addr.to_le_bytes());
        hdr[8..].copy_from_slice(&len.to_le_bytes());
        // SAFETY: the parent's slab memory, always readable.
        let data = unsafe { std::slice::from_raw_parts(addr as *const u8, len as usize) };
        if write_all(sock, &hdr) && write_all(sock, data) {
            Ok(())
        } else {
            Err("sending memory to the child failed".into())
        }
    };
    for (start, end) in window::used_ranges() {
        let mut at = start & !(HOST_PAGE - 1);
        while at < end {
            let span = (end - at).min(STREAM_CHUNK.max(HOST_PAGE));
            let pages = span.div_ceil(HOST_PAGE) as usize;
            let mut disp = vec![0i32; pages];
            window::page_dispositions(at, &mut disp);
            let mut i = 0;
            while i < pages {
                if disp[i] == 0 {
                    i += 1;
                    continue;
                }
                let j = (i..pages).find(|&k| disp[k] == 0).unwrap_or(pages);
                let lo = (at + i as u64 * HOST_PAGE).max(start);
                let hi = (at + j as u64 * HOST_PAGE).min(end);
                if hi > lo {
                    send(lo, hi - lo)?;
                }
                i = j;
            }
            at += pages as u64 * HOST_PAGE;
        }
    }
    if write_all(sock, &[0u8; 16]) {
        Ok(())
    } else {
        Err("sending memory to the child failed".into())
    }
}

/// Receive the memory [`stream_memory`] sends into this child's slab.
fn receive_memory(sock: i32) -> Result<(), String> {
    loop {
        let mut hdr = [0u8; 16];
        if !mem::recv_all(sock, &mut hdr) {
            return Err("receiving the parent's memory failed".into());
        }
        let addr = u64::from_le_bytes(hdr[..8].try_into().unwrap());
        let len = u64::from_le_bytes(hdr[8..].try_into().unwrap());
        if len == 0 {
            return Ok(());
        }
        if !window::contains(addr, len) {
            return Err(format!("the parent sent memory outside the slab ({addr:#x}+{len:#x})"));
        }
        // SAFETY: this child's own slab memory, at the parent's address.
        let dst = unsafe { std::slice::from_raw_parts_mut(addr as *mut u8, len as usize) };
        if !mem::recv_all(sock, dst) {
            return Err("receiving the parent's memory failed".into());
        }
        mem::code_written(addr, len);
    }
}

fn write_all(fd: i32, mut buf: &[u8]) -> bool {
    while !buf.is_empty() {
        // SAFETY: writing our buffer to our socket.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 && host::last_errno().is(libc::EINTR) {
            continue;
        }
        if n <= 0 {
            return false;
        }
        buf = &buf[n as usize..];
    }
    true
}

fn save_regs(e: &mut Enc, r: &Regs) {
    for &x in &r.x {
        e.u64(x);
    }
    e.u64(r.sp);
    e.u64(r.pc);
    e.u64(r.pstate);
    for &v in &r.fp.v {
        e.u64(v as u64);
        e.u64((v >> 64) as u64);
    }
    e.u32(r.fp.fpsr);
    e.u32(r.fp.fpcr);
}

fn read_regs(d: &mut Dec) -> Regs {
    let mut r = Regs::default();
    for x in &mut r.x {
        *x = d.u64();
    }
    r.sp = d.u64();
    r.pc = d.u64();
    r.pstate = d.u64();
    let mut fp = FpRegs::default();
    for v in &mut fp.v {
        *v = d.u64() as u128 | (d.u64() as u128) << 64;
    }
    fp.fpsr = d.u32();
    fp.fpcr = d.u32();
    r.fp = fp;
    r
}

/// In a `vfork` child, the write end of the pipe its parent waits on, or -1:
/// it closes on exec or exit, and is never handed down to a child of its own.
static VFORK_WORD: AtomicI32 = AtomicI32::new(-1);

/// Whether descriptor `fd` (of `proc_fdinfo` type `kind`) is guarded: XNU
/// kills a process that clears close-on-exec on a guarded descriptor, and
/// one is never the guest's. A descriptor whose state cannot be read counts
/// as guarded, so it is left alone.
fn guarded(fd: i32, kind: u32) -> bool {
    // <sys/proc_info.h>: the PROC_PIDFD*INFO flavor for each PROX_FDTYPE_*,
    // whose record starts with `struct proc_fileinfo`.
    let flavor = match kind {
        1 => 1, // vnode
        2 => 3, // socket
        3 => 5, // POSIX shared memory
        4 => 4, // POSIX semaphore
        6 => 6, // pipe
        _ => return true,
    };
    const PROC_FP_GUARDED: u32 = 4;
    let mut buf = [0u64; 512];
    // SAFETY: reading one descriptor's record into a 4 KiB buffer.
    let n =
        unsafe { libc::proc_pidfdinfo(libc::getpid(), fd, flavor, buf.as_mut_ptr().cast(), 4096) };
    // fi_status is the second 32-bit word.
    n < 8 || (buf[0] >> 32) as u32 & PROC_FP_GUARDED != 0
}

/// The host descriptors to hand down, with their close-on-exec flags:
/// everything open except kqueues, guarded descriptors, `skip` and a vfork
/// parent's pipe.
pub(super) fn descriptors(skip: &[i32]) -> Vec<(i32, bool)> {
    let vfork_word = VFORK_WORD.load(Ordering::SeqCst);
    // The flight recorder's and the stand-in's: the child opens its own.
    let mut own = super::record::own_fds();
    own.push(super::standin::own_fd());
    // SAFETY: with no buffer, the call reports the size the list needs.
    let need = unsafe {
        libc::proc_pidinfo(libc::getpid(), libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
    };
    let room = need.max(0) as usize / size_of::<libc::proc_fdinfo>() + 64;
    let mut buf = vec![libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 }; room];
    let bytes = (buf.len() * size_of::<libc::proc_fdinfo>()) as i32;
    // SAFETY: listing this process's descriptors into a buffer of `bytes`.
    let n = unsafe {
        libc::proc_pidinfo(libc::getpid(), libc::PROC_PIDLISTFDS, 0, buf.as_mut_ptr().cast(), bytes)
    };
    let count = (n.max(0) as usize / size_of::<libc::proc_fdinfo>()).min(buf.len());
    buf[..count]
        .iter()
        .filter(|f| {
            f.proc_fdtype != libc::PROX_FDTYPE_KQUEUE as u32
                && !skip.contains(&f.proc_fd)
                && f.proc_fd != vfork_word
                && !own.contains(&f.proc_fd)
                && !guarded(f.proc_fd, f.proc_fdtype)
        })
        .map(|f| {
            // SAFETY: F_GETFD only queries the descriptor.
            let flags = unsafe { libc::fcntl(f.proc_fd, libc::F_GETFD) };
            (f.proc_fd, flags >= 0 && flags & libc::FD_CLOEXEC != 0)
        })
        .collect()
}

// --- The parent -----------------------------------------------------------

/// What a non-thread `clone` makes of the child's memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Memory {
    /// A copy (`fork`).
    Copy,
    /// The parent's, fetched as the child goes while the parent waits
    /// (`vfork`).
    Borrowed,
    /// The parent's address space, shared from now on (`CLONE_VM`
    /// without `CLONE_VFORK`): the child joins the parent's group
    /// ([`super::group`]).
    Shared,
    /// The address space of a parent that shares it with others already,
    /// shared from now on, while the parent waits (`vfork` in a group):
    /// the child joins the group, and so sees every member's changes as
    /// they are made, as Linux's vfork child does.
    SharedWaited,
}

/// `fork`, `vfork` or a `clone` that shares the address space (a
/// non-thread `clone`, its child's memory `memory`) from the guest thread
/// whose registers are `parent` and thread pointer `tpidr`. Returns the
/// child's pid or a negated Linux errno.
pub(super) fn fork(
    parent: &Regs,
    a: fwe_kernel::CloneArgs,
    tpidr: u64,
    vtimer_offset: u64,
    memory: Memory,
) -> i64 {
    // Fetched as the child goes; shared through the group; waited for.
    let vfork = memory == Memory::Borrowed;
    let share = matches!(memory, Memory::Shared | Memory::SharedWaited);
    let waits = matches!(memory, Memory::Borrowed | Memory::SharedWaited);
    let fwe_kernel::CloneArgs { flags, stack: child_stack, parent_tid, child_tid, .. } = a;
    let mut guard = backend::kernel();
    let Some(k) = guard.as_mut() else { return err(errno::EAGAIN) };
    // The child's namespaces, which its snapshot carries.
    let token = match k.fork_begin(&a) {
        Ok(t) => t,
        Err(e) => return err(e),
    };
    let number = Kernel::<HvPlatform>::fork_number(&token);
    let line = Kernel::<HvPlatform>::fork_line(&token).clone();
    let inherit = Kernel::<HvPlatform>::fork_inherit(&token).clone();
    let exit_signal = token.exit_signal();
    // The child writes one byte here once it is ready to run; its end is
    // close-on-exec there, so a vfork parent also sees it close on exec. It
    // is made and the parent's write end closed under the kernel lock, so
    // no other thread's fork hands it to its child.
    let mut word = [-1i32; 2];
    // SAFETY: plain host call with a 2-element array.
    if unsafe { libc::pipe(word.as_mut_ptr()) } != 0 {
        return host::last_error();
    }
    let word = match crate::process::reserve_pair(word) {
        Ok(w) => w,
        Err(e) => return err(e),
    };
    // The memory's channel; the child's end is handed on like any
    // descriptor.
    let mut sv = [-1i32; 2];
    // SAFETY: plain host call with a 2-element array.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
        let e = host::last_error();
        // SAFETY: closing the pipe made above.
        unsafe {
            libc::close(word[0]);
            libc::close(word[1]);
        }
        return e;
    }
    let sv = match crate::process::reserve_pair(sv) {
        Ok(s) => s,
        Err(e) => {
            // SAFETY: closing the pipe made above.
            unsafe {
                libc::close(word[0]);
                libc::close(word[1]);
            }
            return err(e);
        }
    };
    // A child that shares the address space joins the group (this process
    // in one of its own if it was in none), whose lock is held until it
    // has; no other fork of a member comes between a change and its
    // passing on either.
    let joining = if share {
        match crate::mmgroup::prepare_spawned() {
            Ok(j) => Some(j),
            Err(e) => {
                // SAFETY: closing the pipe and socket made above.
                unsafe {
                    libc::close(word[0]);
                    libc::close(word[1]);
                    libc::close(sv[0]);
                    libc::close(sv[1]);
                }
                return err(e);
            }
        }
    } else {
        None
    };
    let alone = if joining.is_none() { fwe_kernel::mmgroup::lock() } else { None };
    // The child's break is the group's.
    k.take_group_brk();
    if fwe_kernel::mmgroup::group() != 0 {
        // What earlier changes gave back is given back now, and what is
        // not yet passed on goes to the members there are: the child's
        // records are this process's from here on, and none of it is
        // passed on to it again.
        super::group::pass_on_now();
    }
    // A `vfork` child whose parent's memory it fetches as it goes: all of
    // it here first, as its own child copies or maps the slab, which holds
    // none it has not fetched.
    mem::prepare_access(0, 1 << 48);
    let spawned = {
        // One instant of the process: every other vCPU stopped while the
        // state is captured — and, for a fork, the memory copied. The
        // descriptors stay as captured until the child holds them, as the
        // kernel lock keeps every close out.
        backend::pause_others();
        let mut e = Enc::new();
        save_regs(&mut e, parent);
        for k in backend::thread_keys() {
            e.u64(k);
        }
        e.u64(tpidr);
        e.u64(vtimer_offset);
        e.u64(flags);
        e.u64(child_stack);
        e.u64(child_tid);
        e.i32(number);
        fwe_kernel::procreg::save_line(&mut e, &line);
        fwe_kernel::procreg::save_inherit(&mut e, &inherit);
        e.bool(vfork);
        e.bool(share);
        e.bool(waits);
        e.i32(word[1]);
        e.i32(sv[1]);
        e.map(&window::used_ranges());
        if share {
            e.map(&window::dirty_ranges());
        }
        if let Some(m) = mem::mem().as_ref() {
            m.save(&mut e);
        }
        k.save_for_fork(&mut e);
        if waits {
            // A vfork child runs in the parent's memory as it goes; the
            // parent's other threads go on meanwhile, as on Linux.
            backend::resume_others();
        }
        // Not fwe's own that a fork child does not keep (a native one
        // closes them as it starts).
        let mut skip = vec![word[0], sv[0]];
        skip.extend(Kernel::<HvPlatform>::fork_private_fds());
        let fds = descriptors(&skip);
        let mut e2 = Enc::new();
        e2.u64(STATE_MAGIC);
        e2.u64(build_id());
        e2.bytes(&fwe_kernel::fs::host_dir().unwrap_or_default());
        // The host display and the files and servers named with it (its
        // authorizations', the Mac's sound server and its cookie's), which
        // a new fwe takes from its environment or its arguments and the
        // child gets from neither.
        e2.bytes(fwe_kernel::x11::host_value().unwrap_or_default());
        e2.bytes(fwe_kernel::x11::host_authority().unwrap_or_default());
        e2.bytes(fwe_kernel::pulse::host_server().unwrap_or_default());
        e2.bytes(fwe_kernel::pulse::host_cookie().unwrap_or_default());
        e2.u64(fds.len() as u64);
        for &(fd, cloexec) in &fds {
            e2.i32(fd);
            e2.bool(cloexec);
        }
        let mut state = e2.into_bytes();
        state.extend_from_slice(&e.into_bytes());
        // A child that shares the memory is given the slab's object and
        // the port its first word to the group goes to.
        let ports = match &joining {
            Some(j) => vec![window::object(), j.hello()],
            None => Vec::new(),
        };
        let r = spawn_child(&fds, &state, &ports).and_then(|pid| {
            if vfork || share { Ok(pid) } else { stream_memory(sv[0]).map(|()| pid) }
        });
        if !waits {
            backend::resume_others();
        }
        if let Ok(pid) = r {
            // Before it runs guest code, and so before it can end: an end
            // it comes to at once is told with its own signal.
            fwe_kernel::reaper::set_exit_signal(pid, exit_signal);
            // Its tracer's from the clone on (`CLONE_PTRACE`,
            // `PTRACE_O_TRACEFORK`), before the call returns, as Linux's
            // `ptrace_init_task` links it: it has run no guest code yet.
            if let Some(c) = fwe_kernel::ids::HostPid::new(pid) {
                fwe_kernel::ptrace::link_child(c);
            }
            let what: &[u8] = match memory {
                Memory::Borrowed => b"vfork child",
                Memory::Shared => b"clone child (shared memory)",
                Memory::SharedWaited => b"vfork child (shared memory)",
                Memory::Copy => b"fork child ",
            };
            super::record::Line::new().bytes(what).s(" ").dec(pid as u64).emit();
        }
        r
    };
    // SAFETY: the child holds its own copy of the socket's end.
    unsafe { libc::close(sv[1]) };
    // SAFETY: the child holds its own copy of the write end.
    unsafe { libc::close(word[1]) };
    let shown = k.fork_parent(token, *spawned.as_ref().unwrap_or(&-1));
    drop(guard);
    // The child's first word to the group taken, every member told of it,
    // and the lock let go.
    if let Some(j) = joining {
        crate::mmgroup::admit(j, spawned.as_ref().ok().copied());
    }
    drop(alone);
    let pid = match spawned {
        Ok(pid) => pid,
        Err(msg) => {
            note(&format!("fork failed: {msg}"));
            // SAFETY: closing the read end and the socket opened above.
            unsafe {
                libc::close(word[0]);
                libc::close(sv[0]);
            }
            return err(errno::EAGAIN);
        }
    };
    // The child runs no guest code before this byte: its exit signal
    // (`fork_parent`), its tracer (`link_child`) and its group (`admit`)
    // are recorded by now, so an end it comes to at once is told with its
    // own signal, as Linux tells it.
    let ready = read_byte(word[0]) && write_all(sv[0], &[GO]);
    if ready && waits {
        // Linux suspends a vfork parent until the child execs or exits;
        // meanwhile it serves the memory of a child that fetches it, and
        // takes back what the child changed before going on.
        if vfork {
            mem::serve_vfork_child(sv[0]);
        }
        while read_byte(word[0]) {}
    }
    // SAFETY: closing the read end and the socket opened above.
    unsafe {
        libc::close(word[0]);
        libc::close(sv[0]);
    }
    if !ready {
        // The child ended before it could run: reap it; the fork failed.
        let mut status = 0;
        // SAFETY: waiting for the child just spawned, which has ended.
        unsafe { libc::waitpid(pid, &mut status, 0) };
        note(&format!("fork failed: the child could not start (wait status {status:#x})"));
        return err(errno::EAGAIN);
    }
    if flags & cl::CLONE_PARENT_SETTID != 0 && parent_tid != 0 {
        let _ = uaccess::write(parent_tid, shown);
    }
    let _ = pid;
    shown as i64
}

fn note(msg: &str) {
    let line = format!("fwe: {msg}\n");
    // SAFETY: writing a diagnostic to standard error.
    unsafe { libc::write(2, line.as_ptr().cast(), line.len()) };
}

/// The byte a fork's parent sends its child on the memory's channel once
/// it has recorded the child (its exit signal, its tracer, its group):
/// until then the child runs no guest code, as a native fork child waits
/// for its parent's byte.
const GO: u8 = b'g';

/// Read one byte from `fd`, retrying on `EINTR`: false at end of file.
fn read_byte(fd: i32) -> bool {
    let mut b = 0u8;
    loop {
        // SAFETY: reading one byte into a local.
        let n = unsafe { libc::read(fd, (&mut b as *mut u8).cast(), 1) };
        if n < 0 && host::last_errno().is(libc::EINTR) {
            continue;
        }
        return n == 1;
    }
}

/// Start `fwe --hv-fork-child` with `fds` and hand it `state`, and send
/// rights to `ports` after the real bootstrap port.
fn spawn_child(fds: &[(i32, bool)], state: &[u8], ports: &[Port]) -> Result<i32, String> {
    let Some(fwe) = crate::FWE_EXE.get() else { return Err("fwe's own path is unknown".into()) };
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(fwe.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let mut words: Vec<std::ffi::CString> = super::passed_on()
        .into_iter()
        .map(|w| std::ffi::CString::new(w).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    words.insert(0, path.clone());
    words.push(c"--hv-fork-child".to_owned());
    let mut argv: Vec<*const libc::c_char> = words.iter().map(|w| w.as_ptr()).collect();
    argv.push(std::ptr::null());

    // A receive right of ours becomes the child's bootstrap port.
    let mut rx: Port = 0;
    // SAFETY: allocating a receive right and a send right for it.
    unsafe {
        if mach_port_allocate(task(), MACH_PORT_RIGHT_RECEIVE, &mut rx) != KERN_SUCCESS {
            return Err("allocating a port failed".into());
        }
        mach_port_insert_right(task(), rx, rx, MACH_MSG_TYPE_MAKE_SEND);
    }
    let destroy_rx = || {
        // SAFETY: dropping the send and receive rights allocated above.
        unsafe {
            mach_port_deallocate(task(), rx);
            mach_port_mod_refs(task(), rx, MACH_PORT_RIGHT_RECEIVE, -1);
        }
    };

    let mut pid: libc::pid_t = 0;
    // SAFETY: spawn attributes and file actions are initialized, used and
    // destroyed here; every pointer passed lives across the call.
    let rc = unsafe {
        let mut attr: libc::posix_spawnattr_t = std::ptr::null_mut();
        libc::posix_spawnattr_init(&mut attr);
        // The child starts with every signal blocked and at its default
        // action; it applies the guest's dispositions and mask itself.
        libc::posix_spawnattr_setflags(
            &mut attr,
            (libc::POSIX_SPAWN_SETSIGMASK | libc::POSIX_SPAWN_SETSIGDEF) as libc::c_short,
        );
        let mut all = host::empty_sigset();
        libc::sigfillset(&mut all);
        libc::posix_spawnattr_setsigmask(&mut attr, &all);
        let mut defaults = all;
        // These cannot be caught or reset.
        libc::sigdelset(&mut defaults, libc::SIGKILL);
        libc::sigdelset(&mut defaults, libc::SIGSTOP);
        libc::posix_spawnattr_setsigdefault(&mut attr, &defaults);
        posix_spawnattr_setspecialport_np(&mut attr, rx, TASK_BOOTSTRAP_PORT);
        // File actions cannot name descriptors above OPEN_MAX, where fwe
        // keeps its own, so the descriptors are passed on by clearing their
        // close-on-exec flag for the moment of the spawn (the kernel lock
        // keeps any other exec out meanwhile); kqueues never pass.
        for &(fd, cloexec) in fds {
            if cloexec {
                libc::fcntl(fd, libc::F_SETFD, 0);
            }
        }
        let rc = libc::posix_spawn(
            &mut pid,
            path.as_ptr(),
            std::ptr::null(),
            &attr,
            argv.as_ptr() as *const *mut libc::c_char,
            environ as *const *mut libc::c_char,
        );
        for &(fd, cloexec) in fds {
            if cloexec {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
        libc::posix_spawnattr_destroy(&mut attr);
        rc
    };
    if rc != 0 {
        destroy_rx();
        return Err(format!("posix_spawn failed: {}", std::io::Error::from_raw_os_error(rc)));
    }
    let r = hand_off(rx, pid, state, ports);
    destroy_rx();
    match r {
        Ok(()) => Ok(pid),
        Err(e) => {
            // Ended and reaped: the child that could not be set up.
            if let Some(child) = fwe_kernel::ids::HostPid::new(pid) {
                fwe_kernel::host::kill_child(child);
            }
            // SAFETY: reaping the child spawned above.
            unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
            Err(e)
        }
    }
}

/// Wait for the child's request on `rx` and answer it: the real bootstrap
/// port, then `extra`, and `state`.
fn hand_off(rx: Port, pid: i32, state: &[u8], extra: &[Port]) -> Result<(), String> {
    let mut request = Received::<Header>::new();
    let mut waited = 0;
    loop {
        // SAFETY: receiving into a buffer of the size given.
        let kr = unsafe {
            mach_msg(
                &mut request.message,
                MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                0,
                size_of::<Received<Header>>() as u32,
                rx,
                100,
                0,
            )
        };
        let (id, size) = (request.message.id, request.message.size);
        if kr == KERN_SUCCESS && id == HANDOFF_ID && size == size_of::<Header>() as u32 {
            break;
        }
        if kr == KERN_SUCCESS {
            // Not the child's request: drop it and keep waiting.
            continue;
        }
        if kr != MACH_RCV_TIMED_OUT {
            return Err(format!("receiving the child's request failed ({kr:#x})"));
        }
        // SAFETY: reaps the child only if it has already ended.
        if unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) } != 0 {
            return Err("the child ended before asking for its state".into());
        }
        waited += 100;
        if waited >= HANDOFF_TIMEOUT_MS {
            return Err("the child did not ask for its state".into());
        }
    }
    let mut real_bootstrap: Port = 0;
    // SAFETY: reading this task's own bootstrap port.
    unsafe { task_get_special_port(task(), TASK_BOOTSTRAP_PORT, &mut real_bootstrap) };
    let mut ports = vec![real_bootstrap];
    ports.extend_from_slice(extra);
    let mut reply = Handoff {
        header: Header {
            bits: MACH_MSG_TYPE_MOVE_SEND_ONCE | MACH_MSGH_BITS_COMPLEX,
            size: size_of::<Handoff>() as u32,
            remote: request.message.remote,
            id: HANDOFF_ID,
            ..Header::default()
        },
        descriptors: 2,
        ports: Ool::ports(&ports),
        state: Ool::bytes(state),
    };
    // SAFETY: a complete message whose descriptors point at live buffers.
    let kr = unsafe {
        mach_msg(
            &mut reply.header,
            MACH_SEND_MSG | MACH_SEND_TIMEOUT,
            size_of::<Handoff>() as u32,
            0,
            0,
            HANDOFF_TIMEOUT_MS,
            0,
        )
    };
    // SAFETY: the copy sent holds its own reference to the bootstrap port.
    unsafe { mach_port_deallocate(task(), real_bootstrap) };
    if kr != KERN_SUCCESS {
        return Err(format!("sending the child its state failed ({kr:#x})"));
    }
    Ok(())
}

// --- The child ------------------------------------------------------------

/// The child's side: `fwe --hv-fork-child`. Takes the parent's memory and
/// state, builds a VM and resumes the guest. Does not return.
pub fn child() -> ! {
    super::record::event("fork child starts", b"");
    match become_child() {
        Ok(never) => match never {},
        Err(msg) => {
            super::record::event("fork child failed:", msg.as_bytes());
            // The parent sees the pipe close without its byte and reports
            // the fork failed. A VM made by then goes first.
            note(&format!("fork child: {msg}"));
            backend::teardown();
            // SAFETY: terminating the process, with no VM.
            unsafe { libc::_exit(127) }
        }
    }
}

fn become_child() -> Result<std::convert::Infallible, String> {
    // The slab's addresses first, before anything else could take them;
    // what memory they are the parent says.
    let layout = vm::layout()?;
    window::hold(layout.slab)?;
    let (ports, state) = receive()?;
    fwe_kernel::timing::mark("vm fork child: state received");
    let bootstrap = *ports.first().ok_or("no ports in the hand-off")?;
    // SAFETY: putting back the real bootstrap port, so services resolve.
    unsafe {
        let mut parent_rx: Port = 0;
        task_get_special_port(task(), TASK_BOOTSTRAP_PORT, &mut parent_rx);
        task_set_special_port(task(), TASK_BOOTSTRAP_PORT, bootstrap);
        bootstrap_port = bootstrap;
        mach_port_deallocate(task(), parent_rx);
    }

    let mut d = Dec::new(&state);
    if d.u64() != STATE_MAGIC || d.u64() != build_id() {
        return Err("the parent is a different build of fwe".into());
    }
    // The parent's private directory, where the records and mailboxes of
    // the run are: the host's lookup of the user's temporary directory
    // gives another one here.
    let dir = d.bytes();
    if !dir.is_empty() {
        fwe_kernel::fs::adopt_host_dir(dir);
    }
    let display = d.bytes();
    let authority = d.bytes();
    fwe_kernel::x11::set_host(
        (!display.is_empty()).then_some(&display[..]),
        (!authority.is_empty()).then_some(&authority[..]),
    );
    let (pulse, pulse_cookie) = (d.bytes(), d.bytes());
    fwe_kernel::pulse::set_host(
        (!pulse.is_empty()).then_some(&pulse[..]),
        (!pulse_cookie.is_empty()).then_some(&pulse_cookie[..]),
    );
    let n = d.count(5);
    let fds: Vec<(i32, bool)> = (0..n).map(|_| (d.i32(), d.bool())).collect();
    for (fd, cloexec) in fds {
        if cloexec {
            // SAFETY: setting back the flag the parent's descriptor had.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
    }
    let mut regs = read_regs(&mut d);
    // The forking thread's pointer-authentication keys, which the child
    // keeps, as on Linux.
    let mut keys = [0u64; 10];
    for k in &mut keys {
        *k = d.u64();
    }
    backend::set_thread_keys(keys);
    let tpidr = d.u64();
    let vtimer_offset = d.u64();
    let flags = d.u64();
    let child_stack = d.u64();
    let child_tid = d.u64();
    let number = d.i32();
    let line = fwe_kernel::procreg::load_line(&mut d);
    let inherit = fwe_kernel::procreg::load_inherit(&mut d);
    let vfork = d.bool();
    let share = d.bool();
    let waits = d.bool();
    let word = d.i32();
    let sock = d.i32();
    let used = d.map();
    let dirty = if share { d.map() } else { Default::default() };
    // A child that shares its parent's address space maps the parent's
    // slab; any other makes its own.
    let (slab, hello) = match (share, &ports[..]) {
        (true, [_, slab, hello, ..]) => (Some(*slab), *hello),
        (true, _) => return Err("the hand-off lacks the shared memory's ports".into()),
        (false, _) => (None, 0),
    };
    window::take_held(layout.slab, slab)?;
    let mut m = mem::Mem::load(&mut d);
    if !vfork && !share {
        receive_memory(sock)?;
    }
    window::set_used(used, dirty);
    fwe_kernel::timing::mark("vm fork child: memory taken");

    // The process becomes a VM process: from here every way out tears the
    // VM down first.
    thread::init_main(if number > 0 { number } else { host::getpid() as i32 });
    let k = Kernel::restore_for_fork(HvPlatform, &mut d);
    if let Some(fs) = k.fs.as_ref() {
        fwe_kernel::pidns::adopt(&fs.ns, number);
    }
    // Its own record too: it can end before the parent writes it.
    // With its mappings, for other processes' `/proc/<pid>/maps`.
    let ns = k.fs.as_ref().map(|fs| fs.ns_dirs()).unwrap_or_default();
    let auxv = k.fs.as_ref().map(|fs| fs.auxv().to_vec()).unwrap_or_default();
    fwe_kernel::procreg::own_line(&line, &inherit, ns, &auxv);
    // The view it shares with its parent (`CLONE_FS`), held now that its
    // record is there.
    fwe_kernel::fsshare::record_written();
    if inherit.foster {
        fwe_kernel::reaper::foster_started(&line.0);
    }
    fwe_kernel::reaper::start_if_reaper();
    d.finish()?;
    fwe_kernel::timing::mark("vm fork child: kernel restored");
    backend::become_vm_process()?;
    fwe_kernel::timing::mark("vm fork child: VM made");
    m.rebuild(vfork)?;
    fwe_kernel::timing::mark("vm fork child: tables made");
    mem::install(m);
    // No vCPU has run here: nothing holds an old translation.
    vm::flushed_without_vcpus();
    *backend::kernel() = Some(k);
    // Its records are the group's: it joins before it runs.
    if share && !crate::mmgroup::join_spawned(hello) {
        return Err("joining the parent's address space failed".into());
    }
    // SAFETY: the word's write end is ours: close-on-exec, so a vfork parent
    // also sees it close when the child execs.
    unsafe { libc::fcntl(word, libc::F_SETFD, libc::FD_CLOEXEC) };
    regs.x[0] = 0;
    regs.pc += 4;
    if child_stack != 0 {
        regs.sp = child_stack;
    }
    backend::use_vtimer_offset(vtimer_offset);
    let vcpu = backend::Vcpu::create()?;
    vcpu.set_thread_pointer(tpidr);
    // SAFETY: one byte from a local to the parent's pipe. Written before
    // any access to guest memory: a vfork child's first one asks the
    // parent, which serves it only once it has this byte.
    unsafe { libc::write(word, b"1".as_ptr().cast(), 1) };
    // Until the parent has recorded what its end is told with ([`GO`]).
    if !read_byte(sock) {
        return Err("the parent did not let the child go".into());
    }
    if vfork {
        mem::start_lazy(sock);
    } else {
        // SAFETY: the memory and the parent's byte have arrived; the
        // channel is done.
        unsafe { libc::close(sock) };
    }
    fwe_kernel::timing::mark("vm fork child: runs");
    if flags & cl::CLONE_CHILD_SETTID != 0 && child_tid != 0 {
        let _ = uaccess::write(child_tid, thread::tid());
    }
    if flags & cl::CLONE_CHILD_CLEARTID != 0 && child_tid != 0 {
        thread::set_clear_child_tid(child_tid);
    }
    if !waits {
        // SAFETY: the parent has its answer; the pipe is done.
        unsafe { libc::close(word) };
    } else {
        VFORK_WORD.store(word, Ordering::SeqCst);
    }
    vcpu.run(regs)
}

/// Ask the parent, through the bootstrap port it gave us, for the ports and
/// the state.
fn receive() -> Result<(Vec<Port>, Vec<u8>), String> {
    let mut parent: Port = 0;
    let mut reply: Port = 0;
    // SAFETY: reading our bootstrap port and allocating a reply port.
    unsafe {
        task_get_special_port(task(), TASK_BOOTSTRAP_PORT, &mut parent);
        if mach_port_allocate(task(), MACH_PORT_RIGHT_RECEIVE, &mut reply) != KERN_SUCCESS {
            return Err("allocating a port failed".into());
        }
    }
    let mut request = Header {
        bits: MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MAKE_SEND_ONCE << 8,
        size: size_of::<Header>() as u32,
        remote: parent,
        local: reply,
        id: HANDOFF_ID,
        ..Header::default()
    };
    // SAFETY: a header-only message to the parent's port.
    let kr = unsafe {
        mach_msg(
            &mut request,
            MACH_SEND_MSG | MACH_SEND_TIMEOUT,
            size_of::<Header>() as u32,
            0,
            0,
            HANDOFF_TIMEOUT_MS,
            0,
        )
    };
    // SAFETY: the parent's port was only needed for this message.
    unsafe { mach_port_deallocate(task(), parent) };
    if kr != KERN_SUCCESS {
        return Err(format!("asking the parent for the state failed ({kr:#x})"));
    }
    let mut got = Received::<Handoff>::new();
    // SAFETY: receiving into a buffer of the size given.
    let kr = unsafe {
        mach_msg(
            &mut got.message.header,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            size_of::<Received<Handoff>>() as u32,
            reply,
            HANDOFF_TIMEOUT_MS,
            0,
        )
    };
    // SAFETY: the reply port has served its purpose.
    unsafe { mach_port_mod_refs(task(), reply, MACH_PORT_RIGHT_RECEIVE, -1) };
    if kr != KERN_SUCCESS {
        return Err(format!("receiving the state failed ({kr:#x})"));
    }
    let m = got.message;
    let (bits, id) = (m.header.bits, m.header.id);
    let descriptors = m.descriptors;
    if bits & MACH_MSGH_BITS_COMPLEX == 0 || descriptors != 2 || id != HANDOFF_ID {
        return Err("the parent's answer is malformed".into());
    }
    // SAFETY: the descriptors of the answer just received, read once.
    let (ports, state) = unsafe { (m.ports.take_ports(), m.state.take_bytes()) };
    Ok((ports, state))
}
