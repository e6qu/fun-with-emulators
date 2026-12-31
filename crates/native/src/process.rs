//! Process system calls for the native backend: `execve`, `fork` (and the
//! `vfork`-style `clone`), `wait4` and `waitid`.

use crate::{KERNEL, LIVE_THREADS, NativePlatform, load_image, page_size, trap};
use fwe_abi::{clone as cl, err, errno};
use fwe_kernel::ids::HostPid;
use fwe_kernel::mm::region;
use fwe_kernel::reaper;
use fwe_kernel::{Platform, Regs, host, thread};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// `execve(path, argv, envp)`: replace the current program image with a new
/// one and start it. Returns a negative errno on failure; on success it does
/// not return (it enters the new program).
///
/// The new program is checked first, so a bad one leaves the caller running
/// with an error; then the old program's memory is unmapped (every guest
/// mapping is tracked, see `fwe_kernel::mm::track`) and the new one loaded
/// in its place, so a program can exec one linked at the same addresses —
/// itself, for instance. A failure after that point is fatal, as on Linux.
/// Descriptors marked close-on-exec are closed. A program only the VM can
/// run, or an `execve` from a host fork child (not exec'd since its fork),
/// from a process with other live threads or from one with the Mac's
/// Vulkan driver loaded, re-executes fwe instead ([`crate::reexec`]).
pub fn do_execve(regs: &Regs) -> Result<Regs, i64> {
    use fwe_kernel::uaccess;
    let path = uaccess::read_cstr(regs.x[0], uaccess::PATH_MAX).map_err(err)?;
    let (args, env) = read_exec_args(regs.x[1], regs.x[2])?;
    exec_program(path, args, env)
}

/// This process is a host fork child, not exec'd since: its `execve`
/// re-executes fwe ([`do_execve`]).
static FORK_CHILD: AtomicBool = AtomicBool::new(false);

/// Linux's limit on one argument or environment string.
const ARG_MAX: usize = 128 * 1024;

/// An `execve`'s argument and environment strings.
type ExecArgs = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// The argument and environment arrays of an `execve`.
fn read_exec_args(argv: u64, envp: u64) -> Result<ExecArgs, i64> {
    use fwe_kernel::uaccess;
    let mut args = uaccess::read_cstr_array(argv, ARG_MAX).map_err(err)?;
    let env = uaccess::read_cstr_array(envp, ARG_MAX).map_err(err)?;
    // No arguments at all: the program gets one empty one, as Linux gives
    // it, so its `argv[0]` is a string.
    if args.is_empty() {
        args.push(Vec::new());
    }
    Ok((args, env))
}

/// `execveat(dirfd, path, argv, envp, flags)`: `execve` of the program
/// `dirfd`, `path` and `flags` name ([`fwe_kernel::Kernel::execveat_path`]).
pub fn do_execveat(regs: &Regs) -> Result<Regs, i64> {
    use fwe_kernel::uaccess;
    let rel = uaccess::read_cstr(regs.x[1], uaccess::PATH_MAX).map_err(err)?;
    let (args, env) = read_exec_args(regs.x[2], regs.x[3])?;
    let path = {
        let guard = KERNEL.lock();
        guard.as_ref().unwrap().execveat_path(regs.x[0] as i32, &rel, regs.x[4]).map_err(err)?
    };
    exec_program(path, args, env)
}

/// Replace this process with a fresh fwe running `path` (a guest path, run
/// by `run_by`), checked, given its arguments and environment ([`crate::reexec`]):
/// in the VM if `vm`. Returns a negated errno if it cannot be.
fn start_fresh(
    k: &mut fwe_kernel::Kernel<NativePlatform>,
    vm: bool,
    path: &[u8],
    run_by: &[u8],
    args: &[Vec<u8>],
    env: &[Vec<u8>],
) -> i64 {
    // A program only the VM can run, where there is none: the exec fails
    // while the caller is intact (podman's pause process then waits in a
    // loop of its own, say), rather than once it has gone.
    if vm && !crate::hv::usable() {
        return err(fwe_abi::errno::ENOEXEC);
    }
    fwe_kernel::release_robust_lists();
    // A guest's SIGKILL from here on ends the process at once (the fresh
    // fwe would not carry it); one that came before ends it now.
    if crate::trap::kill_at_once() {
        k.terminate_with(fwe_abi::signal::SIGKILL, None);
    }
    let state = k.exec_state();
    crate::jitcount::write_seen();
    crate::jit::keep_made();
    let fs = k.fs.as_ref().expect("filesystem configured");
    // Named as the new fwe will name it (a descriptor's file, by its name).
    let exe = fs.exec_fd(path).map_or_else(|| path.to_vec(), |fd| fs.fd_target(fd));
    let named = fwe_kernel::fs::exec_name(run_by, &exe);
    // Out of the address space and descriptor table others share, once
    // the exec is certain: the new program's are its own.
    let leave = || {
        crate::mmgroup::leave();
        fwe_kernel::fdgroup::leave();
    };
    let r = crate::reexec(
        crate::Program { path, named: &named, args, env },
        fs,
        k.tracer,
        &state,
        leave,
    );
    // The exec failed: the program goes on, and takes its SIGKILL again.
    crate::trap::takes_kill();
    r
}

/// Replace the program with `path` (a guest path), given its arguments and
/// environment. Returns the new program's registers, or a negated errno
/// while the old program is still intact.
fn exec_program(path: Vec<u8>, args: Vec<Vec<u8>>, env: Vec<Vec<u8>>) -> Result<Regs, i64> {
    let mut guard = KERNEL.lock();
    let k = guard.as_mut().unwrap();
    let page = page_size();
    let strace = k.tracer;
    let platform = NativePlatform { slots: crate::slots(), page_size: page_size() };
    // The calling thread's view is what the program runs with.
    k.adopt_thread_view();
    // A script runs its interpreter; the path run by names the program.
    let run_by = path.clone();
    let (path, args) = k.exec_target(path, args).map_err(err)?;
    // A descriptor table shared with other processes: the new program's is
    // a copy of it, every descriptor in it held here first.
    k.fds_fetch_all(false);
    let fs = k.fs.as_ref().expect("filesystem configured");
    // An exec from a host fork child (macOS's libraries work only in a
    // process exec'd since its fork: Metal's shader compiler is out of a
    // fork child's reach), from a process with other threads (which the
    // exec ends), or from one with the Mac's Vulkan driver loaded (its
    // threads and objects cannot be carried over) is run by a fresh fwe,
    // which replaces this process; as is a program only the VM can run.
    let fresh = FORK_CHILD.load(Ordering::SeqCst)
        || LIVE_THREADS.load(Ordering::SeqCst) > 1
        || fwe_kernel::vulkan::device::driver_in_memory();
    // A program is checked here, whether it is loaded in place or by a
    // fresh fwe: the old image is untouched on failure, so the guest can
    // handle it.
    // Open through the descriptor its checks were made on.
    let program = match k.take_exec_file(&path) {
        Some(file) => file,
        None => fs.program_file(&path).map_err(err)?,
    };
    if fresh {
        // The fresh fwe reads the program itself: its checks here read its
        // first bytes, unless whether it runs here depends on the rest.
        let (head, len) = program.head().map_err(err)?;
        fwe_kernel::timing::mark("exec: head read");
        let head = fwe_elf::Head::parse(&head, len).map_err(|_| err(fwe_abi::errno::ENOEXEC))?;
        if crate::hv::vm_always() || !crate::loader::low(&head) {
            let vm = crate::hv::vm_always();
            if vm {
                k.tracer.note("runs in the VM: every program runs in the VM (--vm)");
            } else {
                crate::check_head(&head, fs).map_err(err)?;
            }
            return Err(start_fresh(k, vm, &path, &run_by, &args, &env));
        }
    }
    let (file, file_id) = (program.read_all().map_err(err)?, program.id());
    drop(program);
    fwe_kernel::timing::mark("exec: read");
    let vm_reason = crate::vm_reason(&file);
    if let Some(why) = &vm_reason {
        k.tracer.note(&format!("runs in the VM: {why}"));
    }
    let vm = vm_reason.is_some();
    if !vm {
        crate::check_image(&file, fs).map_err(err)?;
    }
    // A program with 4 KiB pages ([`crate::small`]), or one this process
    // gave them, starts in a fresh fwe, which keeps its pages from the
    // start: none of the old program's memory is left to it.
    let pages = fwe_elf::Elf::parse(&file).is_ok_and(|e| crate::small::needed(&e));
    if vm || fresh || pages || crate::small::active() {
        return Err(start_fresh(k, vm, &path, &run_by, &args, &env));
    }
    fwe_kernel::timing::mark("exec: checked for re-exec");
    fwe_kernel::timing::mark("backend: native");
    // A program run through a descriptor (a memfd, `/proc/self/exe`) is
    // held through it, for `/proc/self/exe`: the descriptor it was run
    // through might close on exec. Another is opened once loaded.
    let exe_fd = match fs.exec_fd(&path) {
        Some(fd) => {
            let held = fwe_kernel::fdtable::dup_reserved(fd).map_err(err)?;
            fwe_kernel::fdmarks::duplicated(fd, held);
            Some(held)
        }
        None => None,
    };
    let arg_refs: Vec<&[u8]> = args.iter().map(Vec::as_slice).collect();
    let env_refs: Vec<&[u8]> = env.iter().map(Vec::as_slice).collect();
    // The credentials the program starts with, as `exec_reset` makes them.
    let ids = k.exec_aux_ids();
    // The point of no return: the old program's memory goes, and a vfork
    // parent can resume. The robust futexes its threads hold are released
    // first.
    fwe_kernel::release_robust_lists();
    fwe_kernel::timing::mark("exec: checked");
    // Out of the address space and descriptor table others share before
    // letting go of this process's view of them: the new program's are its
    // own.
    crate::mmgroup::leave();
    fwe_kernel::fdgroup::leave();
    fwe_kernel::mm::release_guest_memory();
    crate::jit::reset();
    crate::prepare::reset();
    let done = VFORK_DONE.swap(-1, Ordering::SeqCst);
    if done >= 0 {
        fwe_kernel::host::sys::close(done);
    }
    let out = match load_image(
        (&file, file_id),
        &path,
        &arg_refs,
        &env_refs,
        fs,
        &platform,
        page,
        strace,
        fwe_kernel::rlimits::get(fwe_abi::resource::RLIMIT_STACK).0,
        ids,
    ) {
        Ok(out) => out,
        Err(e) => {
            let msg = format!("fwe: execve {}: {e}\n", String::from_utf8_lossy(&path));
            // SAFETY: [ffi] writing a diagnostic to standard error.
            unsafe { libc::write(2, msg.as_ptr().cast(), msg.len()) };
            k.platform.kill_self(libc::SIGSEGV)
        }
    };

    fwe_kernel::timing::mark("exec: loaded");
    k.close_on_exec();
    k.exec_reset();
    k.brk = out.brk;
    if let Some(fs) = k.fs.as_mut() {
        fs.set_exe_fd(exe_fd);
        let exe = fs.exe_fd_target().unwrap_or_else(|| path.clone());
        let named = fwe_kernel::fs::exec_name(&run_by, &exe);
        // What the process's record tells of it, written once.
        fwe_kernel::procreg::batch(|| {
            fs.set_proc_info(
                exe,
                &named,
                crate::cmdline(&arg_refs),
                crate::ncpu(),
                crate::hostname(),
            );
            // The program's file, held for `/proc/self/exe`.
            if exe_fd.is_none()
                && let Some(fd) = fs.open_program(&path)
            {
                fs.set_exe_fd(Some(fd));
            }
            fs.set_auxv(out.auxv);
            fs.publish();
        });
    }
    fwe_kernel::timing::mark("exec: published");
    // The new program starts with every register zero, as Linux leaves it;
    // the trap handler returns into it.
    Ok(Regs { sp: out.sp, pc: out.entry, ..Regs::default() })
}

/// In a `vfork` child, the write end of the pipe its parent waits on
/// (see [`do_fork`]), or -1. It is fwe's, so close-on-exec does not reach
/// it; `execve` closes it once the new program is certain to load.
static VFORK_DONE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Both ends of a new pipe moved into fwe's reserved range, or both closed
/// and the error (`EAGAIN`: the range is full).
#[inline(never)]
pub(crate) fn reserve_pair(fds: [i32; 2]) -> Result<[i32; 2], i32> {
    let r = fwe_kernel::fdtable::reserve(fds[0]);
    let w = fwe_kernel::fdtable::reserve(fds[1]);
    match (r, w) {
        (Ok(r), Ok(w)) => Ok([r, w]),
        (r, w) => {
            for fd in [r, w].into_iter().flatten() {
                fwe_kernel::host::sys::close(fd);
            }
            Err(fwe_abi::errno::EAGAIN)
        }
    }
}

/// `fork` (a non-thread `clone`): duplicate the process with host `fork`.
/// The child continues with `x0` = 0 (on `child_stack` if one was given);
/// the parent gets the child pid.
///
/// A multithreaded guest forks with the kernel lock and every kernel
/// registry lock held ([`fwe_kernel::fork_locked`]), so the child, which has
/// only the forking thread, cannot inherit a lock another thread held, and
/// with the other threads that run guest code stopped
/// ([`crate::quiesce`]), so the child sees one instant of memory.
///
/// With `share` (`CLONE_VM`) the child shares the guest's memory, as it is
/// mapped at the fork, with the parent: what either writes there the other
/// sees. Its own mappings are its own: an `mmap` or `munmap` in the child
/// does not reach the parent, nor one in the parent the child. With `wait`
/// (`CLONE_VFORK`, as `posix_spawn` and `vfork` use) the parent waits until
/// the child has called `execve` or exited, as Linux suspends it; what the
/// child writes before then (glibc's `posix_spawn` reporting an exec
/// failure, say) the parent sees.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
#[inline(never)]
pub fn do_fork(parent: &Regs, a: fwe_kernel::CloneArgs, share: bool, wait: bool) -> i64 {
    let fwe_kernel::CloneArgs { flags, stack: child_stack, parent_tid, child_tid, .. } = a;

    let mut done = [-1i32; 2];
    // In the child: whether its parent wrote its record and cleared what an
    // earlier process of its pid left (`Kernel::fork_write_child`).
    let mut cleared = false;
    let (pid, shown) = {
        let mut kernel = KERNEL.lock();
        // A pipe whose write end only the child holds: it closes when the
        // child execs or exits, which ends the parent's wait. It is made,
        // and the parent's write end closed, under the kernel lock, where
        // every fork is: no other thread's child inherits the write end (the
        // parent would wait for that child too, which might never end: Go's
        // runtime starts processes from two threads at once).
        if wait {
            if fwe_kernel::host::sys::pipe(&mut done) != 0 {
                return fwe_kernel::host::last_error();
            }
            done = match reserve_pair(done) {
                Ok(d) => d,
                Err(e) => return fwe_abi::err(e),
            };
        }
        let k = kernel.as_mut().unwrap();
        fwe_kernel::timing::mark("fork: begins");
        // What the fork allocates, packed together ([`fwe_kernel::forkheap`]).
        let heap = fwe_kernel::forkheap::Scope::begin();
        // The child's namespaces, which it inherits from this view.
        let mut token = match k.fork_begin(&a) {
            Ok(t) => t,
            Err(e) => {
                for fd in done.into_iter().filter(|&fd| fd >= 0) {
                    fwe_kernel::host::sys::close(fd);
                }
                return fwe_abi::err(e);
            }
        };
        fwe_kernel::timing::mark("fork: namespaces and limits checked");
        // The child writes its whole record as it starts.
        k.fork_child_writes(&mut token);
        let mut kqueues = fwe_kernel::kqueue_state();
        // A child of CLONE_VM shares the address space from now on: both
        // are members of a group whose changes each passes to the others
        // ([`crate::mmgroup`]). So is the vfork child of a member, which
        // sees the other members' changes as it runs while its parent
        // waits. Any other child of a member is a process of its own.
        // Neither fork comes between a change and its passing on: the
        // group's lock is held across it.
        let joining = if share && (!wait || fwe_kernel::mmgroup::group() != 0) {
            // With 4 KiB pages, the guest's memory is fwe's record of it,
            // which members of a group could not keep the same.
            let prepared = if crate::small::active() {
                k.tracer.note(
                    "clone: CLONE_VM without CLONE_VFORK refused: 4 KiB pages keep no \
                     address space two processes share",
                );
                Err(fwe_abi::errno::EINVAL)
            } else {
                crate::mmgroup::prepare()
            };
            match prepared {
                Ok(j) => Some(j),
                Err(e) => {
                    for fd in done.into_iter().filter(|&fd| fd >= 0) {
                        fwe_kernel::host::sys::close(fd);
                    }
                    return fwe_abi::err(e);
                }
            }
        } else {
            None
        };
        let alone = if joining.is_none() { fwe_kernel::mmgroup::lock() } else { None };
        // The child's break is the group's.
        k.take_group_brk();
        // A child of CLONE_VM shares the guest's memory: its private parts
        // are shared for the fork, then copied again by any later one (in
        // either process). The kernel lock keeps the guest's mappings as
        // they are.
        // (With 4 KiB pages, the host pages fwe makes them in.)
        let share = match share {
            false => Vec::new(),
            true if crate::small::active() => region::private_parts(&crate::small::host_ranges()),
            true => region::private_parts(&fwe_kernel::mm::tracked()),
        };
        fwe_kernel::timing::mark("fork: prepared");
        // What children of before made, made here, so that this one finds
        // it made.
        crate::jit::before_fork();
        fwe_kernel::timing::mark("fork: blocks children made, made");
        // A fault signal sent to the child before it is set up is kept
        // for it (`trap::post_early`).
        trap::FORKING.store(host::pid().get(), Ordering::SeqCst);
        // The translations whole in the child.
        let mut jit = crate::jit::hold();
        let members = crate::mmgroup::hold();
        // The fork's number, which its child waits to be let go with.
        let parent = host::pid();
        let ticket = next_ticket(parent);
        let pid = fwe_kernel::fork_locked(|| host_fork(&mut token, &share, ticket, parent));
        // The child's code cache's views, its own.
        if pid == 0 {
            crate::jit::forked(&mut jit);
            crate::small::forked();
            members.forked();
        } else {
            drop(members);
        }
        drop(jit);
        if let Some(child) = fwe_kernel::ids::HostPid::new(pid) {
            // Its record made and written here, the locks the fork held
            // given back (the record's making takes some), where every page
            // is mapped already, as the child, which waits, is still in the
            // host's fork handlers; then it goes on.
            let wrote =
                fwe_kernel::procstore::holds_child(child) && k.fork_write_child(&mut token, pid);
            fwe_kernel::procstore::let_child_go(child, ticket, wrote);
        }
        match (joining, pid) {
            (Some(j), 0) => {
                if !crate::mmgroup::joined(j) {
                    // A child that could not keep the address space whole
                    // with its maker ends at once.
                    // SAFETY: [ffi] ends this process, which has run nothing.
                    unsafe { libc::raise(libc::SIGKILL) };
                }
            }
            (Some(j), pid) => crate::mmgroup::admit(j, (pid > 0).then_some(pid)),
            (None, _) => {}
        }
        if let Some(h) = alone {
            if pid == 0 {
                h.forget_in_child();
                fwe_kernel::mmgroup::set_group(0);
            } else {
                drop(h);
            }
        }
        if pid != 0 {
            trap::FORKING.store(0, Ordering::SeqCst);
        }
        fwe_kernel::timing::mark(if pid == 0 { "fork: child" } else { "fork: parent" });
        if pid == 0 && fwe_kernel::timing::on() {
            trap::mark_child_calls();
        }
        let e = if pid < 0 { fwe_kernel::host::last_error() } else { 0 };
        // The child's pid: in the child, its own namespace's; in the
        // parent, as the parent sees it.
        let shown = if pid == 0 {
            // The parent's pending signals are not the child's: forgotten
            // before any is taken (they stay blocked until the child enters
            // guest code), once the locks held across the fork are free.
            thread::forked();
            fwe_kernel::timing::mark("fork: child's threads forgotten");
            // A signal sent to it as it was being made is its own.
            trap::post_early();
            // The code pages its parent wrote are the parent's to keep.
            fwe_kernel::lazycode::forked();
            // The parent's threads' stacks are none of the child's to reuse.
            crate::stacks::forked();
            // Nor are its waiting threads.
            crate::pool::forked();
            // The kqueues first, at their numbers, before anything the child
            // starts (a reaper's thread) makes descriptors of its own.
            fwe_kernel::restore_kqueues(&kqueues);
            // Their state is the parent's memory: freeing it would write
            // `malloc`'s lists, pages the child does not touch otherwise.
            std::mem::forget(std::mem::take(&mut kqueues));
            fwe_kernel::timing::mark("fork: child's kqueues restored");
            cleared = token.written();
            let r = k.fork_child(token);
            fwe_kernel::timing::mark("fork: child's record written");
            r
        } else {
            k.fork_parent(token, pid)
        };
        // A child with memory of its own has none of what was to be wiped.
        if pid == 0 && share.is_empty() {
            fwe_kernel::mm::forked_child();
        }
        if pid > 0 && done[1] >= 0 {
            // The child holds its own copy of the write end.
            fwe_kernel::host::sys::close(done[1]);
            done[1] = -1;
        }
        // Nor any of what was not to be inherited.
        if pid == 0 && share.is_empty() {
            kernel.as_mut().unwrap().unmap_dont_fork();
        }
        fwe_kernel::timing::mark("fork: what is not inherited unmapped");
        drop(heap);
        if pid == 0 {
            // SAFETY: [ptr] this is the child, its only thread the caller,
            // which holds the lock.
            unsafe { KERNEL.forked_child(&kernel) };
            // Its own sampler, if the parent had one.
            crate::profile::forked();
        }
        (if pid < 0 { e } else { pid as i64 }, shown)
    };
    if pid < 0 {
        let e = pid;
        for fd in done.into_iter().filter(|&fd| fd >= 0) {
            fwe_kernel::host::sys::close(fd);
        }
        return e;
    }
    if pid == 0 {
        // Child: a new process with only this thread, inside a copy of the
        // parent's gate call, or of its trap handler (a traced parent's).
        // Returning through that handler does not work: macOS does not
        // restore the signal mask from a frame the child did not take
        // itself, so SIGTRAP would stay blocked and the next trap be fatal.
        // Either way the child enters the guest directly with the parent's
        // register state (x0 = 0), as a cloned thread does, with a signal
        // stack of its own (the host thread's is not inherited). The guest's
        // blocked mask and alternate stack carry over; pending signals do
        // not.
        trap::forked_thread_altstack();
        // The write end of this process's own vfork parent's pipe, if it is
        // a vfork child, is not the new child's: its parent waits for this
        // process's exec or exit, not for the child's (busybox's `timeout`
        // forks a watcher from its vfork child, which then exits).
        let inherited = VFORK_DONE.load(Ordering::SeqCst);
        if inherited >= 0 {
            fwe_kernel::host::sys::close(inherited);
        }
        if wait {
            fwe_kernel::host::sys::close(done[0]);
            VFORK_DONE.store(done[1], Ordering::SeqCst);
        } else {
            VFORK_DONE.store(-1, Ordering::SeqCst);
        }
        thread::init_main_left(shown, cleared);
        LIVE_THREADS.store(1, Ordering::SeqCst);
        FORK_CHILD.store(true, Ordering::SeqCst);
        // The GPU device's opens, and the Mac's driver, are the parent's.
        fwe_kernel::vulkan::device::forked_child();
        // NT synchronization waits under way are the parent's.
        fwe_kernel::ntsync::forked_child();
        if flags & cl::CLONE_CHILD_SETTID != 0 && child_tid != 0 {
            // Best effort, as for Linux's own write of the word.
            let _ = fwe_kernel::uaccess::write(child_tid, thread::tid());
        }
        if flags & cl::CLONE_CHILD_CLEARTID != 0 && child_tid != 0 {
            thread::set_clear_child_tid(child_tid);
        }
        let mut regs = *parent;
        regs.x[0] = 0;
        regs.pc = parent.pc.wrapping_add(4);
        if child_stack != 0 {
            regs.sp = child_stack;
        }
        // Its waits from here on are the program's.
        fwe_kernel::procstore::entered();
        // What is pending acted on before its first instruction, as Linux
        // acts on it as the fork returns to the program: the SIGSTOP a
        // tracer that follows it starts it with, a signal sent to it as it
        // was being made. (A stop waits on its mailbox, not for a host
        // signal, which stays held until the guest's mask is taken.)
        KERNEL.deliver_pending(&mut regs);
        // With 4 KiB pages its code runs by translation (its own pages are
        // never executable): at its translation, as its fetch would go
        // there, looked up before signals can land.
        let translated = if crate::small::active() {
            crate::jit::forked_entry(regs.pc, (regs.x[16], regs.x[17]))
        } else {
            None
        };
        trap::prepare_guest_entry(&regs);
        fwe_kernel::timing::mark("fork: child enters the guest");
        if let Some(at) = translated {
            // SAFETY: [guest] `regs` is the parent's runnable context with x0
            // cleared (or a handler's, a signal delivered), and `at` the
            // saved entry of the translation of its pc, the program's `x16`
            // and `x17` in their slots.
            unsafe { trap::enter_guest_at(&regs, at) }
        }
        // SAFETY: [guest] `regs` is the parent's runnable context with x0
        // cleared.
        unsafe { trap::enter_guest_full(&regs) }
    }
    // Parent: the child's pid.
    if flags & cl::CLONE_PARENT_SETTID != 0 && parent_tid != 0 {
        let _ = fwe_kernel::uaccess::write(parent_tid, shown);
    }
    if wait {
        // SAFETY: [ffi] plain host calls on the pipe opened above.
        unsafe {
            let mut b = 0u8;
            while libc::read(done[0], (&mut b as *mut u8).cast(), 1) < 0
                && host::last_errno().is(libc::EINTR)
            {}
            libc::close(done[0]);
        }
    }
    shown as i64
}

/// Run `fork` with every asynchronous signal blocked on this thread. The parent
/// unblocks them again at once; the child keeps them blocked until it sets
/// the guest's mask as it enters guest code (`trap::prepare_guest_entry`),
/// so no handler runs in it before its state is its own. Inside `fork`,
/// before the child's libc has caught up, its `getpid` still answers with
/// the parent's pid: the relayed form of a guest's `SIGKILL` arriving then
/// would have the child kill its parent.
///
/// The child goes on only once its parent, host process `parent`, lets it
/// go from fork `ticket` ([`fwe_kernel::procstore::let_child_go`]), after
/// the parent has unblocked them: a signal the child sends its parent
/// sooner would be left pending, and macOS empties the `siginfo` of a
/// signal it holds blocked, so its sender would be lost. The child returns
/// whether the parent wrote its record.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn fork_with_signals_held(
    fork: impl FnOnce() -> libc::pid_t,
    in_parent: impl FnOnce(libc::pid_t),
    ticket: u64,
    parent: HostPid,
) -> (libc::pid_t, bool) {
    // SAFETY: [ffi] plain host calls on initialized signal sets.
    unsafe {
        let mut all = host::full_sigset();
        // Memory faults stay deliverable: the child's checked copies of
        // guest memory recover from them, and a blocked one would end it.
        // The other fault signals fwe raises nowhere before the child
        // enters guest code, so they are held like the rest: one sent the
        // moment the child exists arrives when it is ready for it (inside
        // the host `fork` its handler would read the parent's mailbox, and
        // take the signal for a fault).
        for sig in [libc::SIGSEGV, libc::SIGBUS] {
            libc::sigdelset(&mut all, sig);
        }
        libc::sigdelset(&mut all, libc::SIGSYS);
        let held = host::MaskGuard::block(&all);
        let pid = fork();
        if pid == 0 {
            crate::forkcopies::child_begins();
            if fwe_kernel::timing::on() {
                fwe_kernel::timing::forked();
            }
        }
        fwe_kernel::timing::mark("fork: host fork returned");
        // What a failed fork left, kept for the caller across the calls
        // below. (Only there: a fork child's first `errno` would take two
        // faults, the call's stub and its pointer.)
        let saved = (pid < 0).then(host::last_errno);
        let mut wrote = false;
        if pid > 0 {
            in_parent(pid);
        }
        if pid != 0 {
            drop(held);
        } else {
            // The child goes on with them held, until it takes its own mask.
            held.keep();
            wrote = fwe_kernel::procstore::wait_to_go(host::pid(), ticket, parent);
            fwe_kernel::timing::mark("fork: child let go");
        }
        if let Some(e) = saved {
            host::set_errno(e);
        }
        (pid, wrote)
    }
}

/// A number for this process's next fork, which no fork of another
/// process (host process `me`) or an earlier one of its own has: its
/// child waits to be let go with it
/// ([`fwe_kernel::procstore::wait_to_go`]). Taken under the kernel lock.
fn next_ticket(me: HostPid) -> u64 {
    static FORKS: AtomicU32 = AtomicU32::new(0);
    let n = FORKS.fetch_add(1, Ordering::Relaxed);
    (me.get() as u64 & 0xff_ffff) << 24 | u64::from(n & 0xff_ffff)
}

/// The host `fork` of [`do_fork`], under every lock
/// [`fwe_kernel::fork_locked`] holds: the private parts of the guest's
/// memory in `share` shared across it, the other threads in guest code
/// stopped ([`crate::quiesce`]). The child waits until its parent,
/// `parent`, lets it go from fork `ticket`; in the child, `token` then says
/// whether the parent wrote its record.
/// (A function of its own, in the fork's section: a closure's code is laid
/// out apart from the function it is written in, and one inlined into it
/// would be too.)
#[inline(never)]
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn host_fork(
    token: &mut fwe_kernel::nsops::ForkNs,
    share: &[(u64, u64)],
    ticket: u64,
    parent: HostPid,
) -> libc::pid_t {
    fwe_kernel::timing::mark("fork: locked");
    let exit_signal = token.exit_signal();
    for &(start, len) in share {
        region::set_shared_on_fork(start, len, true);
    }
    let pid = crate::quiesce::fork_stopped(|| {
        let (pid, wrote) = fork_with_signals_held(
            // SAFETY: [ffi] plain host call; the child continues with only the
            // calling thread, as on Linux.
            || unsafe { libc::fork() },
            // Before the parent takes signals again: a child that ends at
            // once is told of with its own signal.
            |child| {
                reaper::set_exit_signal(child, exit_signal);
                // Its tracer's from the clone on (`CLONE_PTRACE`,
                // `PTRACE_O_TRACEFORK`), before the call returns.
                if let Some(c) = fwe_kernel::ids::HostPid::new(child) {
                    fwe_kernel::ptrace::link_child(c);
                }
            },
            ticket,
            parent,
        );
        if pid == 0 {
            token.set_written(wrote);
        }
        pid
    });
    for &(start, len) in share {
        region::set_shared_on_fork(start, len, false);
    }
    pid
}

/// A `wait` reaped host process `pid`, which ended with Linux wait status
/// `wstatus`: its `SIGCHLD` given now if the host's has not landed, as
/// Linux sends it before `wait` returns ([`reaper::reaped_child_signal`]).
fn reaped_signal(pid: i32, wstatus: i32) {
    use fwe_abi::wait as w;
    // What a process descriptor of it reports from now on.
    fwe_kernel::pidfd::reaped(pid, wstatus);
    let (code, status) = match wstatus & 0x7f {
        0 => (w::CLD_EXITED, (wstatus >> 8) & 0xff),
        sig if wstatus & 0x80 != 0 => (w::CLD_DUMPED, sig),
        sig => (w::CLD_KILLED, sig),
    };
    // The child's real user, as its record keeps it until the reap is
    // done; a child fwe did not start is the host user's.
    let uid = fwe_kernel::ids::HostPid::new(pid)
        .and_then(fwe_kernel::procreg::kept_uid)
        .unwrap_or_else(|| host::uid_to_initial(fwe_kernel::host::sys::getuid()));
    let info = thread::SigInfo { code, pid, uid, status, value: 0, poll: None };
    reaper::reaped_child_signal(pid, info);
}

/// Encode a host `wait` status into the Linux layout a guest expects.
/// Host process `pid` ended so.
fn linux_wstatus(pid: i32, status: libc::c_int) -> i32 {
    if (libc::WIFEXITED(status) || libc::WIFSIGNALED(status))
        && let Some(s) =
            fwe_kernel::ids::HostPid::new(pid).and_then(fwe_kernel::procreg::end_status)
    {
        // It ended of a Linux signal, as it recorded: one the host lacks,
        // ignores by default, or with the core fwe dumped.
        return s;
    }
    if libc::WIFEXITED(status) {
        (libc::WEXITSTATUS(status) & 0xff) << 8
    } else if libc::WIFSIGNALED(status) {
        let sig = host::signal_to_linux(libc::WTERMSIG(status)) as i32;
        let core = if libc::WCOREDUMP(status) { 0x80 } else { 0 };
        sig | core
    } else if libc::WIFSTOPPED(status) {
        (host::signal_to_linux(libc::WSTOPSIG(status)) as i32) << 8 | 0x7f
    } else {
        0xffff // continued
    }
}

/// Which children a `wait4` of host pid argument `pid` waits for.
fn select_of(pid: i32) -> reaper::Select {
    match pid {
        -1 => reaper::Select::Any,
        0 => reaper::Select::Pgid(fwe_kernel::host::sys::getpgrp()),
        p if p > 0 => reaper::Select::Pid(p),
        p => reaper::Select::Pgid(-p),
    }
}

/// The children a `wait` for those `sel` picks asks the host of one at a
/// time, where the host's own pick among them could be one Linux's `wait`
/// would not report (`options`, Linux's): a clone child
/// ([`reaper::clone_child`]) without `__WCLONE` or `__WALL`, any other with
/// `__WCLONE` alone, and, for a `wait` that does not block, a pid
/// namespace's init whose namespace lives on ([`reaper::init_unreapable`]).
/// `None`: the host's pick is Linux's. Else the children, and whether one
/// was passed over as not reapable yet (the `wait` finds nothing yet,
/// rather than no child).
fn picked(sel: reaper::Select, options: u64) -> Option<(Vec<i32>, bool)> {
    use fwe_abi::wait as w;
    let wall = options & w::WALL != 0;
    let wclone = options & w::WCLONE != 0;
    let nohang = options & w::WNOHANG != 0;
    let inits = nohang && reaper::has_init_children();
    if !inits && (wall || (!wclone && !reaper::has_clone_children())) {
        return None;
    }
    let mut each = Vec::new();
    let mut passed = false;
    for c in reaper::children(fwe_kernel::host::pid_now()) {
        // A zombie's group, which `getpgid` does not tell, from its
        // `kinfo_proc`.
        let pgid = || {
            let g = fwe_kernel::host::sys::getpgid(c.get());
            if g >= 0 { g } else { fwe_kernel::procreg::kinfo(c).map_or(-1, |k| k.pgid) }
        };
        let selected = match sel {
            reaper::Select::Pgid(_) => sel.matches(c, pgid()),
            _ => sel.matches(c, 0),
        };
        if !selected || (!wall && reaper::clone_child(c.get()) != wclone) {
            continue;
        }
        if nohang && reaper::init_unreapable(c.get()) {
            passed = true;
            continue;
        }
        each.push(c.get());
    }
    Some((each, passed))
}

/// One look of a `wait` for the children `sel` picks (`options`, Linux's):
/// `host` asked of them as the host picks (`None`), or of each child in
/// turn ([`picked`], `Some(pid)`), until one reports. As `host` returns: a
/// pid, 0 for none, or -1 with the host's errno set (`ECHILD`: no child to
/// wait for).
fn look_picked(sel: reaper::Select, options: u64, mut host: impl FnMut(Option<i32>) -> i32) -> i32 {
    let Some((each, passed)) = picked(sel, options) else { return host(None) };
    let mut any = passed;
    for c in each {
        match host(Some(c)) {
            0 => any = true,
            // Reaped meanwhile by another thread's `wait`: no child now.
            r if r < 0 && fwe_kernel::host::last_errno().is(libc::ECHILD) => {}
            r => return r,
        }
    }
    if any {
        return 0;
    }
    fwe_kernel::host::set_errno(fwe_kernel::host::HostErrno::new(libc::ECHILD));
    -1
}

/// A wait as it begins, in the trace: a call's line is written as it
/// returns, and a wait that never does shows here, with where the
/// program made it.
fn note_wait(name: &str, regs: &Regs) {
    if fwe_kernel::trace::noting() {
        fwe_kernel::trace::note(&format!(
            "{name}({:#x}, {:#x}, {:#x}) begins at pc {:#x}, lr {:#x}, sp {:#x}, in {}",
            regs.x[0],
            regs.x[1],
            regs.x[2],
            regs.pc,
            regs.x[30],
            regs.sp,
            fwe_kernel::thread::tid()
        ));
    }
}

/// `wait4(pid, wstatus, options, rusage)`: reap a child. Blocks, so it runs
/// without the kernel lock.
pub fn do_wait4(regs: &Regs) -> i64 {
    let _call = fwe_kernel::thread::InCall::begin();
    note_wait("wait4", regs);
    let r = wait4_of(regs);
    if fwe_kernel::trace::noting() {
        fwe_kernel::trace::note(&format!(
            "wait4({:#x}) returns {r:#x}, in {}",
            regs.x[0],
            fwe_kernel::thread::tid()
        ));
    }
    r
}

/// [`do_wait4`]'s work.
fn wait4_of(regs: &Regs) -> i64 {
    // Options Linux does not know are refused first: besides those that
    // pick what to report, the ones that pick which children (all are
    // fwe's processes, so they change nothing).
    // An `int` to Linux: what is above its 32 bits is not read (a C
    // caller's `__WCLONE`, the sign bit, comes sign-extended).
    let options = u64::from(regs.x[2] as u32);
    let known = fwe_abi::wait::WNOHANG
        | fwe_abi::wait::WUNTRACED
        | fwe_abi::wait::WCONTINUED
        | fwe_abi::wait::WNOTHREAD
        | fwe_abi::wait::WALL
        | fwe_abi::wait::WCLONE;
    if options & !known != 0 {
        return err(errno::EINVAL);
    }
    // The least pid has no group to name (Linux refuses it so).
    if regs.x[0] as i32 == i32::MIN {
        return err(errno::ESRCH);
    }
    // The child or group in the guest's pid namespace, as the host's.
    let pid = match regs.x[0] as i32 {
        p if p > 0 => match fwe_kernel::pidns::host_arg(p) {
            Ok(h) => h,
            Err(_) => return err(errno::ECHILD),
        },
        p if p < -1 => match fwe_kernel::pidns::host_arg(-p) {
            Ok(h) => -h,
            Err(_) => return err(errno::ECHILD),
        },
        p => p,
    };
    let wstatus = regs.x[1];
    let rusage = regs.x[3];

    // WNOHANG and WUNTRACED share values with Linux; WCONTINUED does not
    // (8 on Linux, 0x10 on macOS).
    let mut host_options = 0;
    for (linux, host) in [
        (fwe_abi::wait::WNOHANG, libc::WNOHANG),
        (fwe_abi::wait::WUNTRACED, libc::WUNTRACED),
        (fwe_abi::wait::WCONTINUED, libc::WCONTINUED),
    ] {
        if options & linux != 0 {
            host_options |= host;
        }
    }
    start_watcher_if_wanted();
    if fwe_kernel::ptrace::tracing() {
        // A tracee named alone, as its mailbox is named (a thread's number
        // is its process's to the host).
        let guest = regs.x[0] as i32;
        let tracee = if guest > 0 { fwe_kernel::ptrace::target_of(guest) } else { None };
        return wait4_tracer(pid, tracee, host_options, wstatus, rusage, options);
    }
    let want = Want {
        exited: true,
        stopped: options & fwe_abi::wait::WUNTRACED != 0,
        continued: options & fwe_abi::wait::WCONTINUED != 0,
    };
    // Ends alone are the host's to report; stops and continues of fwe's,
    // and an adopted child's anything, are looked for too.
    if !reaper::active() && !want.stopped && !want.continued {
        let r = wait4_host(pid, host_options, wstatus, rusage, options);
        // A child that began to be traced while this waited, and stopped.
        if r == err(errno::EINTR) && fwe_kernel::ptrace::tracing() {
            let guest = regs.x[0] as i32;
            let tracee = if guest > 0 { fwe_kernel::ptrace::target_of(guest) } else { None };
            return wait4_tracer(pid, tracee, host_options, wstatus, rusage, options);
        }
        return r;
    }
    // Its own children, and those it adopted.
    let sel = select_of(pid);
    reaper_wait(
        sel,
        host_options & libc::WNOHANG != 0,
        want,
        || wait4_host(pid, host_options | libc::WNOHANG, wstatus, rusage, options),
        |e| wait4_report(e, wstatus, rusage),
        false,
    )
}

/// `wait4`'s report of `e`, a child fwe recorded (adopted, made with
/// `CLONE_PARENT`, or an own child's stop or continue): its status and
/// usage written, its pid returned.
fn wait4_report(e: &fwe_kernel::procreg::Ended, wstatus: u64, rusage: u64) -> i64 {
    if wstatus != 0 && fwe_kernel::uaccess::write(wstatus, e.status).is_err() {
        return err(errno::EFAULT);
    }
    if rusage != 0
        && fwe_kernel::uaccess::zero(rusage, fwe_abi::resource_usage::RUSAGE_SIZE).is_err()
    {
        return err(errno::EFAULT);
    }
    i64::from(reaper::guest_pid(e))
}

/// What a `wait` reports: ends, stops, continues.
#[derive(Clone, Copy)]
struct Want {
    exited: bool,
    stopped: bool,
    continued: bool,
}

/// A `wait` for the children `sel` picks: `own` checks its own children
/// as the host reports them (without blocking; `ECHILD` when it has none),
/// then `adopted` reports one it adopted that ended, stopped or continued,
/// or an own child's stop or continue of fwe's, as `want` says (taken,
/// unless `peek`); until one is found, or there are none, or a signal
/// arrives (`EINTR`), unless `nohang`.
fn reaper_wait(
    sel: reaper::Select,
    nohang: bool,
    want: Want,
    own: impl Fn() -> i64,
    adopted: impl Fn(&fwe_kernel::procreg::Ended) -> i64,
    peek: bool,
) -> i64 {
    // One look at the own children, then the adopted ones: what to return,
    // if anything.
    let look = || {
        let r = own();
        if r != 0 && r != err(errno::ECHILD) {
            return Some(r);
        }
        reaper::busy(|| {
            // The living ones before the ended: a process records how it
            // ended before it forgets its record, so one ending meanwhile
            // is seen in one or the other.
            let live = reaper::has_live_adopted(sel);
            if want.exited
                && let Some(e) = reaper::take_adopted(sel, peek)
            {
                return Some(adopted(&e));
            }
            if (want.stopped || want.continued)
                && let Some(e) = reaper::take_own_change(sel, peek, want.stopped, want.continued)
            {
                return Some(adopted(&e));
            }
            if let Some(e) = reaper::take_change(sel, peek, want.stopped, want.continued) {
                return Some(adopted(&e));
            }
            (r == err(errno::ECHILD) && !live).then_some(r)
        })
    };
    loop {
        // Registered, with signals held, before looking: a change after
        // the look wakes the sleep below.
        let waiter = reaper::Waiter::new();
        if let Some(r) = look() {
            // A foster child it was not told of yet: looked for again, its
            // watcher running.
            if r == err(errno::ECHILD) && reaper::find_fostered() {
                start_watcher_if_wanted();
                continue;
            }
            return r;
        }
        if nohang {
            return 0;
        }
        if fwe_kernel::thread::wait_ends() {
            // A child ready is reported though a signal is pending, as
            // Linux's `wait` does: the reaper raises an adopted one's
            // SIGCHLD as it records its end, which can be after the look.
            return look().unwrap_or(err(errno::EINTR));
        }
        if fwe_kernel::trace::noting() {
            fwe_kernel::trace::note(&format!(
                "wait for {sel:?} sleeps: adopted ones alive {}, in {}",
                reaper::has_live_adopted(sel),
                fwe_kernel::thread::tid()
            ));
        }
        waiter.sleep();
        if fwe_kernel::trace::noting() {
            fwe_kernel::trace::note(&format!(
                "wait for {sel:?} woken, in {}",
                fwe_kernel::thread::tid()
            ));
        }
    }
}

/// Start the watcher this process was told it wants (it has a foster
/// child, see `reaper`), under the kernel lock, before a `wait` that would
/// otherwise ask only the host.
fn start_watcher_if_wanted() {
    if reaper::watcher_wanted() {
        let _kernel = KERNEL.lock();
        reaper::start_if_reaper();
    }
}

/// `wait4` of a tracer: a stop of one of its tracees first (which the host
/// does not see: a tracee stops in fwe, [`fwe_kernel::ptrace`]), then its
/// children as any parent's `wait` finds them ([`reaper_wait`]: its own
/// on the host, and those fwe recorded), looking again as tracees stop.
/// `pid` as the host names the child or group, and `tracee` the one it
/// names alone, as its mailbox is named.
fn wait4_tracer(
    pid: i32,
    tracee: Option<i32>,
    host_options: i32,
    wstatus: u64,
    rusage: u64,
    options: u64,
) -> i64 {
    use fwe_kernel::ptrace::Tracee;
    let pgid_of = |t: Tracee| fwe_kernel::host::sys::getpgid(t.process.get());
    let my_pgid = fwe_kernel::host::sys::getpgrp();
    let wanted = |t: Tracee| match pid {
        -1 => true,
        0 => pgid_of(t) == my_pgid,
        p if p > 0 => Some(t.id) == tracee,
        p => pgid_of(t) == -p,
    };
    // A thread is no host child: only its stops are looked for.
    let thread =
        tracee.filter(|&i| fwe_kernel::ptrace::process_of(i).is_some_and(|p| p.get() != i));
    loop {
        let seen = fwe_kernel::ptrace::inbox_generation();
        if let Some((t, status)) = fwe_kernel::ptrace::take_stop(wanted, false) {
            if wstatus != 0 && fwe_kernel::uaccess::write(wstatus, status).is_err() {
                return err(errno::EFAULT);
            }
            if rusage != 0 && fwe_kernel::uaccess::write(rusage, [0u64; 18]).is_err() {
                return err(errno::EFAULT);
            }
            return i64::from(t.number());
        }
        if let Some(i) = thread {
            if !fwe_kernel::ptrace::owes(i) {
                return err(errno::ECHILD);
            }
            if host_options & libc::WNOHANG != 0 {
                return 0;
            }
            if fwe_kernel::thread::wait_ends() {
                return err(errno::EINTR);
            }
            fwe_kernel::ptrace::wait_for_stop(seen, std::time::Duration::from_millis(20));
            continue;
        }
        // Its children as a parent that traces none waits for them, at one
        // look: its own on the host, and those fwe recorded (adopted, made
        // with `CLONE_PARENT`, an own child's stop or continue).
        let want = Want {
            exited: true,
            stopped: host_options & libc::WUNTRACED != 0,
            continued: host_options & libc::WCONTINUED != 0,
        };
        let r = reaper_wait(
            select_of(pid),
            true,
            want,
            || wait4_host(pid, host_options | libc::WNOHANG, wstatus, rusage, options),
            |e| wait4_report(e, wstatus, rusage),
            false,
        );
        // A traced process that is not a child is no host child to wait for.
        let traced_other = r == err(errno::ECHILD)
            && (pid > 0 && tracee.is_some_and(fwe_kernel::ptrace::owes) || pid == -1);
        if r != 0 && !(traced_other && pid > 0) {
            return r;
        }
        if host_options & libc::WNOHANG != 0 {
            return 0;
        }
        if fwe_kernel::thread::wait_ends() {
            return err(errno::EINTR);
        }
        fwe_kernel::ptrace::wait_for_stop(seen, std::time::Duration::from_millis(20));
    }
}

/// `waitid` of a tracer: a stop of one of its tracees first, reported as
/// `CLD_TRAPPED` with the stop's signal (and event) as its status, then its
/// children as any parent's `wait` finds them ([`reaper_wait`]), looking
/// again as tracees stop.
///
/// `idtype` and `id` as the host names the child or group, and `tracee`
/// the one `P_PID` names, as its mailbox is named. Returns 1 for a report,
/// 0 for none (`WNOHANG`), or an error.
fn waitid_tracer(
    idtype: libc::idtype_t,
    id: libc::id_t,
    tracee: Option<i32>,
    host_options: i32,
    infop: u64,
    options: u64,
) -> i64 {
    use fwe_kernel::ptrace::Tracee;
    const CLD_TRAPPED: i32 = 4;
    let pgid_of = |t: Tracee| fwe_kernel::host::sys::getpgid(t.process.get());
    let wanted = |t: Tracee| match idtype {
        libc::P_PID => Some(t.id) == tracee,
        libc::P_PGID => pgid_of(t) == id as i32,
        _ => true,
    };
    // A thread is no host child: only its stops are looked for.
    let thread = tracee.filter(|&i| {
        idtype == libc::P_PID && fwe_kernel::ptrace::process_of(i).is_some_and(|p| p.get() != i)
    });
    let peek = options & fwe_abi::wait::WNOWAIT != 0;
    loop {
        let seen = fwe_kernel::ptrace::inbox_generation();
        if let Some((t, status)) = fwe_kernel::ptrace::take_stop(wanted, peek) {
            if infop != 0 {
                let mut words = [0i32; 32];
                words[0] = fwe_abi::signal::SIGCHLD as i32;
                words[2] = CLD_TRAPPED;
                words[4] = t.number();
                // Its process's real user, as the sender.
                words[5] = fwe_kernel::procreg::ids(t.process)[0] as i32;
                words[6] = (status >> 8) & 0xffff;
                if fwe_kernel::uaccess::write(infop, words).is_err() {
                    return err(errno::EFAULT);
                }
            }
            return 1;
        }
        if let Some(i) = thread {
            if !fwe_kernel::ptrace::owes(i) {
                return err(errno::ECHILD);
            }
            if host_options & libc::WNOHANG != 0 {
                // None to report: `si_pid` 0, as Linux leaves it.
                if infop != 0 && fwe_kernel::uaccess::write(infop, [0i32; 32]).is_err() {
                    return err(errno::EFAULT);
                }
                return 0;
            }
            if fwe_kernel::thread::wait_ends() {
                return err(errno::EINTR);
            }
            fwe_kernel::ptrace::wait_for_stop(seen, std::time::Duration::from_millis(20));
            continue;
        }
        // Its children as a parent that traces none waits for them, at one
        // look: its own on the host, and those fwe recorded (adopted, made
        // with `CLONE_PARENT`, an own child's stop or continue).
        let sel = match idtype {
            libc::P_PID => reaper::Select::Pid(id as i32),
            libc::P_PGID => reaper::Select::Pgid(id as i32),
            _ => reaper::Select::Any,
        };
        let want = Want {
            exited: options & fwe_abi::wait::WEXITED != 0,
            stopped: options & fwe_abi::wait::WSTOPPED != 0,
            continued: options & fwe_abi::wait::WCONTINUED != 0,
        };
        let r = reaper_wait(
            sel,
            true,
            want,
            || waitid_host(idtype, id, host_options | libc::WNOHANG, infop, options),
            |e| waitid_report(e, infop),
            peek,
        );
        if r > 0 {
            return 1;
        }
        let traced_other = r == err(errno::ECHILD)
            && idtype == libc::P_PID
            && tracee.is_some_and(fwe_kernel::ptrace::owes);
        if r < 0 && !traced_other {
            return r;
        }
        if host_options & libc::WNOHANG != 0 {
            // None to report: `si_pid` 0, as Linux leaves it.
            if infop != 0 && fwe_kernel::uaccess::write(infop, [0i32; 32]).is_err() {
                return err(errno::EFAULT);
            }
            return 0;
        }
        if fwe_kernel::thread::wait_ends() {
            return err(errno::EINTR);
        }
        fwe_kernel::ptrace::wait_for_stop(seen, std::time::Duration::from_millis(20));
    }
}

/// This thread's kqueue counting the host's `SIGCHLD`s (`EVFILT_SIGNAL`,
/// which records a signal a handler takes as well), made as it first
/// waits for a child, in each process (a fork child has none of its
/// parent's kqueues): a child that changes between a look and the wait
/// after it is never missed. `Err` (a Linux errno) if it cannot be made.
fn sigchld_queue() -> Result<i32, i32> {
    struct Queue(u32, i32);
    impl Drop for Queue {
        fn drop(&mut self) {
            if self.0 == host::pid().get() as u32 {
                fwe_kernel::host::sys::close(self.1);
            }
        }
    }
    thread_local! {
        static QUEUE: std::cell::RefCell<Queue> = const { std::cell::RefCell::new(Queue(0, -1)) };
    }
    let me = host::pid().get() as u32;
    QUEUE.with_borrow_mut(|q| {
        if q.0 == me {
            return Ok(q.1);
        }
        let kq = fwe_kernel::fdtable::reserve(fwe_kernel::host::sys::kqueue())?;
        let ev = libc::kevent {
            ident: libc::SIGCHLD as libc::uintptr_t,
            filter: libc::EVFILT_SIGNAL,
            flags: libc::EV_ADD | libc::EV_CLEAR,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: [ffi] one valid change on the kqueue just made.
        if unsafe { libc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) } != 0 {
            let e = fwe_kernel::host::last_error();
            fwe_kernel::host::sys::close(kq);
            return Err(-e as i32);
        }
        *q = Queue(me, kq);
        Ok(kq)
    })
}

/// A blocking wait for a host child, as `wait4` and `waitid` make it: each
/// look (`look`, made with `WNOHANG`, its result `Some` once it has one)
/// is followed by a wait for the next `SIGCHLD` ([`sigchld_queue`]) or a
/// signal for the guest, which ends the wait with `Err` (a Linux errno)
/// however soon it lands, as Linux's `wait` is interrupted. Where the host
/// records no `SIGCHLD` for what is waited for (one ignored; stops or
/// continues waited for under `SA_NOCLDSTOP`), it looks again each 20 ms.
fn wait_for_child<T>(host_options: i32, mut look: impl FnMut() -> Option<T>) -> Result<T, i32> {
    // A process that began to trace while it waited (a child's
    // `PTRACE_TRACEME`, its stop told by a wake) ends the wait (`EINTR`),
    // for its caller to wait as a tracer.
    let kq = sigchld_queue()?;
    thread::spend_stale_wakes();
    let signalless = host::sigchld_ignored()
        || host_options & (libc::WUNTRACED | libc::WCONTINUED) != 0 && host::sigchld_nocldstop();
    loop {
        if let Some(r) = look() {
            return Ok(r);
        }
        if fwe_kernel::ptrace::tracing() {
            return Err(errno::EINTR);
        }
        let mut pfd = [libc::pollfd { fd: kq, events: libc::POLLIN, revents: 0 }];
        let woken = thread::wait_ready_or_woken(&mut pfd, if signalless { 20 } else { -1 });
        // The counted signals taken, however the wait ended: one left
        // would end the next wait at once. (Every wait looks first, so a
        // child whose signal is taken here is found then.)
        let mut out: libc::kevent = fwe_kernel::host::sys::zeroed();
        let zero = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: [ffi] one event out, no wait.
        unsafe { libc::kevent(kq, std::ptr::null(), 0, &mut out, 1, &zero) };
        if let Err(e) = woken {
            // A child ready is reported over the signal, as Linux's wait
            // looks at the children first (one whose end sent the signal,
            // as an exit signal does, among them).
            return look().ok_or(e);
        }
    }
}

/// `wait4` of the host's children (`pid` is the host's; `options`,
/// Linux's), the result written in Linux's layout.
fn wait4_host(pid: i32, host_options: i32, wstatus: u64, rusage: u64, options: u64) -> i64 {
    if host_options & libc::WNOHANG != 0 && pid > 0 && reaper::init_unreapable(pid) {
        return 0;
    }
    let mut status: libc::c_int = 0;
    let mut usage: libc::rusage = fwe_kernel::host::sys::zeroed();
    fwe_kernel::timing::mark("wait: begins");
    let mut look = || {
        let r = look_picked(select_of(pid), options, |c| {
            // SAFETY: [ffi] `status` and `usage` are valid out-parameters.
            unsafe {
                libc::wait4(c.unwrap_or(pid), &mut status, host_options | libc::WNOHANG, &mut usage)
            }
        });
        (r != 0).then(|| if r < 0 { fwe_kernel::host::last_error() } else { r as i64 })
    };
    let r = if host_options & libc::WNOHANG != 0 {
        look().unwrap_or(0)
    } else {
        match wait_for_child(host_options, look) {
            Ok(r) => r,
            Err(e) => return err(e),
        }
    };
    fwe_kernel::timing::mark("wait: host wait returned");
    if r < 0 {
        return r;
    }
    let r = r as i32;
    if r > 0
        && wstatus != 0
        && fwe_kernel::uaccess::write(wstatus, linux_wstatus(r, status)).is_err()
    {
        return err(errno::EFAULT);
    }
    if r > 0 && host::write_rusage(rusage, &usage).is_err() {
        return err(errno::EFAULT);
    }
    let guest = fwe_kernel::pidns::guest_ret(r as i64);
    if r > 0 && !libc::WIFSTOPPED(status) && !libc::WIFCONTINUED(status) {
        reaped_signal(r, linux_wstatus(r, status));
        // Reaped: its numbers are free again, and its records go.
        reaper::busy(|| {
            fwe_kernel::pidns::reaped(r);
            if let Some(p) = fwe_kernel::ids::HostPid::new(r) {
                fwe_kernel::procreg::reaped(p);
            }
            reaper::reaped_own_child(r);
        });
        reaper::reaped_child(r);
    }
    fwe_kernel::timing::mark("wait: reaped");
    guest
}

/// `waitid(idtype, id, infop, options, rusage)`: wait for a child state
/// change and report it as a `siginfo_t`. Blocks, so it runs without the
/// kernel lock. The host's `waitid` reports no resource usage, so `rusage`
/// is zero-filled.
pub fn do_waitid(regs: &Regs) -> i64 {
    use fwe_abi::wait as w;
    let _call = fwe_kernel::thread::InCall::begin();
    note_wait("waitid", regs);
    // (`options` an `int` to Linux, as `wait4`'s.)
    let (idtype, id, infop, options, rusage) =
        (regs.x[0], regs.x[1], regs.x[2], u64::from(regs.x[3] as u32), regs.x[4]);
    // In Linux's order: the options, then what they name.
    let known = w::WNOHANG
        | w::WNOWAIT
        | w::WEXITED
        | w::WSTOPPED
        | w::WCONTINUED
        | w::WNOTHREAD
        | w::WALL
        | w::WCLONE;
    if options & !known != 0 || options & (w::WEXITED | w::WSTOPPED | w::WCONTINUED) == 0 {
        return err(errno::EINVAL);
    }
    // A process descriptor names its process; one made non-blocking waits
    // as `WNOHANG` does, failing with `EAGAIN` when nothing has changed.
    let mut nonblock = false;
    // A tracee named alone, as its mailbox is named (a thread's number is
    // its process's to the host).
    let mut tracee = match idtype {
        w::P_PID if id as i32 > 0 => fwe_kernel::ptrace::target_of(id as i32),
        _ => None,
    };
    let (idtype, id) = match idtype {
        w::P_PIDFD => match fwe_kernel::pidfd::wait_target(id as i32) {
            Ok((host, nb)) => {
                nonblock = nb;
                tracee = Some(host);
                (libc::P_PID, host as libc::id_t)
            }
            Err(e) => return err(e),
        },
        w::P_ALL => (libc::P_ALL, 0),
        w::P_PID if id as i32 <= 0 => return err(errno::EINVAL),
        w::P_PGID if (id as i32) < 0 => return err(errno::EINVAL),
        w::P_PID => match fwe_kernel::pidns::host_arg(id as i32) {
            Ok(h) => (libc::P_PID, h as libc::id_t),
            Err(_) => return err(errno::ECHILD),
        },
        w::P_PGID if id == 0 => (libc::P_PGID, fwe_kernel::host::sys::getpgrp() as libc::id_t),
        w::P_PGID => match fwe_kernel::pidns::host_arg(id as i32) {
            Ok(h) => (libc::P_PGID, h as libc::id_t),
            Err(_) => return err(errno::ECHILD),
        },
        _ => return err(errno::EINVAL),
    };
    let options = if nonblock { options | w::WNOHANG } else { options };
    let mut host_options = 0;
    for (linux, host) in [
        (w::WNOHANG, libc::WNOHANG),
        (w::WSTOPPED, libc::WSTOPPED),
        (w::WEXITED, libc::WEXITED),
        (w::WCONTINUED, libc::WCONTINUED),
        (w::WNOWAIT, libc::WNOWAIT),
    ] {
        if options & linux != 0 {
            host_options |= host;
        }
    }
    let zero_rusage = || {
        if rusage != 0
            && fwe_kernel::uaccess::zero(rusage, fwe_abi::resource_usage::RUSAGE_SIZE).is_err()
        {
            return err(errno::EFAULT);
        }
        0
    };
    start_watcher_if_wanted();
    if fwe_kernel::ptrace::tracing() {
        let r = waitid_tracer(idtype, id, tracee, host_options, infop, options);
        if nonblock && r == 0 {
            return err(errno::EAGAIN);
        }
        return if r < 0 { r } else { zero_rusage() };
    }
    // Ends alone are the host's to report (see `do_wait4`).
    if !reaper::active() && options & (w::WSTOPPED | w::WCONTINUED) == 0 {
        let r = waitid_host(idtype, id, host_options, infop, options);
        // A child that began to be traced while this waited (see
        // `do_wait4`).
        if r == err(errno::EINTR) && fwe_kernel::ptrace::tracing() {
            let r = waitid_tracer(idtype, id, tracee, host_options, infop, options);
            if nonblock && r == 0 {
                return err(errno::EAGAIN);
            }
            return if r < 0 { r } else { zero_rusage() };
        }
        if nonblock && r == 0 {
            return err(errno::EAGAIN);
        }
        return if r < 0 { r } else { zero_rusage() };
    }
    let sel = match idtype {
        libc::P_PID => reaper::Select::Pid(id as i32),
        libc::P_PGID => reaper::Select::Pgid(id as i32),
        _ => reaper::Select::Any,
    };
    let own = || waitid_host(idtype, id, host_options | libc::WNOHANG, infop, options);
    let want = Want {
        exited: options & w::WEXITED != 0,
        stopped: options & w::WSTOPPED != 0,
        continued: options & w::WCONTINUED != 0,
    };
    let r = reaper_wait(
        sel,
        options & w::WNOHANG != 0,
        want,
        own,
        |e| waitid_report(e, infop),
        options & w::WNOWAIT != 0,
    );
    if nonblock && r == 0 {
        return err(errno::EAGAIN);
    }
    if r < 0 { r } else { zero_rusage() }
}

/// `waitid`'s report of `e`, a child fwe recorded (adopted, made with
/// `CLONE_PARENT`, or an own child's stop or continue), written to `infop`
/// in Linux's layout: 1, or an error.
fn waitid_report(e: &fwe_kernel::procreg::Ended, infop: u64) -> i64 {
    let (code, status) = reaper::child_code(e.status);
    let mut words = [0i32; 32];
    words[0] = fwe_abi::signal::SIGCHLD as i32;
    words[2] = code;
    words[4] = reaper::guest_pid(e);
    // The child's real user, as its record keeps it.
    let host_user = host::uid_to_linux(fwe_kernel::host::sys::getuid());
    words[5] = fwe_kernel::procreg::kept_uid(e.pid)
        .map_or(host_user, |u| fwe_kernel::userns::to_ns(u, false)) as i32;
    words[6] = status;
    if infop != 0 && fwe_kernel::uaccess::write(infop, words).is_err() {
        return err(errno::EFAULT);
    }
    1
}

/// `waitid` of the host's children (`idtype` and `id` are the host's), the
/// report written to `infop` in Linux's layout (all zero when `WNOHANG`
/// found none). Returns the child's host pid, 0 for none, or an error.
fn waitid_host(
    idtype: libc::idtype_t,
    id: libc::id_t,
    host_options: i32,
    infop: u64,
    options: u64,
) -> i64 {
    use fwe_abi::wait as w;
    if host_options & libc::WNOHANG != 0
        && idtype == libc::P_PID
        && reaper::init_unreapable(id as i32)
    {
        if infop != 0 && fwe_kernel::uaccess::write(infop, [0i32; 32]).is_err() {
            return err(errno::EFAULT);
        }
        return 0;
    }
    let mut si: libc::siginfo_t = fwe_kernel::host::sys::zeroed();
    let sel = match idtype {
        libc::P_PID => reaper::Select::Pid(id as i32),
        libc::P_PGID => reaper::Select::Pgid(id as i32),
        _ => reaper::Select::Any,
    };
    // A look: an error, or a child's report (`si_pid` set), or none.
    let mut look = || {
        let r = look_picked(sel, options, |c| {
            let (idtype, id) = c.map_or((idtype, id), |c| (libc::P_PID, c as libc::id_t));
            // SAFETY: [ptr] an all-zero siginfo is a valid out-parameter.
            si = unsafe { std::mem::zeroed() };
            // SAFETY: [ffi] `si` is a valid out-parameter.
            let r = unsafe { libc::waitid(idtype, id, &mut si, host_options | libc::WNOHANG) };
            // SAFETY: [ffi] `si` was filled by the host, or left zero.
            if r != 0 { -1 } else { unsafe { si.si_pid() } }
        });
        (r != 0).then(|| if r < 0 { fwe_kernel::host::last_error() } else { 0 })
    };
    let r = if host_options & libc::WNOHANG != 0 {
        look().unwrap_or(0)
    } else {
        match wait_for_child(host_options, look) {
            Ok(r) => r,
            Err(e) => return err(e),
        }
    };
    if r != 0 {
        return r;
    }
    let mut words = [0i32; 32]; // a 128-byte siginfo_t
    // SAFETY: [ffi] `si` was filled by the host.
    let (pid, host_uid, status) = unsafe { (si.si_pid(), si.si_uid(), si.si_status()) };
    // The child's real user, as its record keeps it (the host names the
    // host user).
    let uid = fwe_kernel::ids::HostPid::new(pid)
        .and_then(fwe_kernel::procreg::kept_uid)
        .map_or_else(|| host::uid_to_linux(host_uid), |u| fwe_kernel::userns::to_ns(u, false));
    if pid != 0 {
        // It ended of a Linux signal, as it recorded (see `linux_wstatus`).
        let ended = matches!(si.si_code, w::CLD_EXITED | w::CLD_KILLED | w::CLD_DUMPED)
            .then(|| fwe_kernel::ids::HostPid::new(pid).and_then(fwe_kernel::procreg::end_status))
            .flatten();
        let code = match ended {
            Some(s) if s & 0x80 != 0 => w::CLD_DUMPED,
            Some(_) => w::CLD_KILLED,
            None => si.si_code,
        };
        let status = match code {
            _ if ended.is_some() => ended.unwrap_or(0) & 0x7f,
            w::CLD_KILLED | w::CLD_DUMPED | w::CLD_STOPPED => host::signal_to_linux(status) as i32,
            // What continued it, as Linux reports (the host gives the
            // signal that had stopped it).
            w::CLD_CONTINUED => fwe_abi::signal::SIGCONT as i32,
            _ => status,
        };
        words[0] = fwe_abi::signal::SIGCHLD as i32; // si_signo
        words[2] = code; // si_code
        words[4] = fwe_kernel::pidns::guest_ret(pid as i64) as i32; // si_pid
        words[5] = uid as i32; // si_uid
        words[6] = status; // si_status
        if options & w::WNOWAIT == 0
            && matches!(code, w::CLD_EXITED | w::CLD_KILLED | w::CLD_DUMPED)
        {
            let wstatus = if code == w::CLD_EXITED {
                (status & 0xff) << 8
            } else {
                status | if code == w::CLD_DUMPED { 0x80 } else { 0 }
            };
            reaped_signal(pid, wstatus);
            // Reaped: its numbers are free again, and its records go.
            reaper::busy(|| {
                fwe_kernel::pidns::reaped(pid);
                if let Some(p) = fwe_kernel::ids::HostPid::new(pid) {
                    fwe_kernel::procreg::reaped(p);
                }
                reaper::reaped_own_child(pid);
            });
            reaper::reaped_child(pid);
        }
    }
    if infop != 0 && fwe_kernel::uaccess::write(infop, words).is_err() {
        return err(errno::EFAULT);
    }
    i64::from(pid)
}
