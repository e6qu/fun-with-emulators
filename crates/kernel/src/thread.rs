//! Per-thread guest state and thread-id allocation.
//!
//! A guest thread is a host thread. State that Linux keeps per thread — the
//! thread id, `set_tid_address`'s clear-on-exit word, the robust-futex list,
//! the blocked-signal mask, the alternate signal stack and the signals
//! pending against the thread — lives in host thread-locals, not in the
//! shared [`crate::Kernel`].
//!
//! Pending signals are recorded with atomics only, because the backend's
//! host signal handler records them and can interrupt the thread anywhere.
//! Each thread's pending set is also registered by tid so another thread can
//! direct a signal at it.

use crate::ids::{HostPid, Tid};
use crate::procreg::Sched;
use fwe_abi::{Stack, signal};
use std::cell::Cell;
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use std::sync::{Arc, Mutex};

/// The process (thread-group) id, shared by all threads. Set once at startup.
static TGID: AtomicI32 = AtomicI32::new(0);

thread_local! {
    static TID: Cell<i32> = const { Cell::new(0) };
    /// This thread's [`Tid`] when it is not its process's main thread (0
    /// for the main one, whose is its process's host pid).
    static ID: Cell<i32> = const { Cell::new(0) };
    /// `set_tid_address`: futex word cleared and woken when the thread exits.
    static CLEAR_CHILD_TID: Cell<u64> = const { Cell::new(0) };
    static ROBUST_LIST: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

/// A thread's name (`comm`), NUL-padded.
pub type Name = [u8; fwe_abi::prctl::TASK_COMM_LEN];

/// This thread's name as `PR_SET_NAME` or a write to its `comm` set it,
/// or its creator's when it was made; `None` for one never named.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn name() -> Option<Name> {
    name_of(tid())
}

/// Thread `tid` of this process's name ([`name`]).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn name_of(tid: i32) -> Option<Name> {
    let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    threads.iter().find(|r| r.tid == tid).and_then(|r| r.name)
}

/// Name this thread `name` ([`name`]).
pub fn set_name(name: Name) {
    set_name_of(tid(), Some(name));
}

/// Name thread `tid` of this process `name` (`None`: as the program's
/// file is named): whether it is one of its threads. Other processes see
/// it in `/proc/<pid>/task/<tid>/comm` ([`published_name`]).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn set_name_of(tid: i32, name: Option<Name>) -> bool {
    let mut threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    let Some(r) = threads.iter_mut().find(|r| r.tid == tid) else { return false };
    r.name = name;
    publish_names(&threads);
    true
}

/// Publish the names of this process's threads (`threads`, the registry
/// held), for another process to read ([`published_name`]).
fn publish_names(threads: &[Registered]) {
    if TIDS_ENDED.load(Ordering::SeqCst) {
        return;
    }
    let b: Vec<u8> = threads
        .iter()
        .filter_map(|r| Some((r.id, r.name?)))
        .flat_map(|(id, name)| id.get().to_ne_bytes().into_iter().chain(name))
        .collect();
    let b = (!b.is_empty()).then_some(&b[..]);
    crate::procstore::put_own(crate::procstore::Kind::ThreadNames, b);
}

/// The name thread `t` of process `pid` published ([`set_name_of`]).
pub fn published_name(pid: HostPid, t: Tid) -> Option<Name> {
    let b = crate::procstore::get_of(crate::procstore::Kind::ThreadNames, pid)?;
    const ONE: usize = 4 + fwe_abi::prctl::TASK_COMM_LEN;
    b.as_chunks::<ONE>()
        .0
        .iter()
        .find(|c| i32::from_ne_bytes([c[0], c[1], c[2], c[3]]) == t.get())
        .map(|c| {
            let mut name = [0u8; fwe_abi::prctl::TASK_COMM_LEN];
            name.copy_from_slice(&c[4..]);
            name
        })
}

/// Initialize the thread-group id and the main thread's id (both the host
/// pid, as Linux gives the main thread a tid equal to the pid).
///
/// Also used in a forked child, which starts as a single-threaded process
/// with no pending signals: the other threads' registrations are dropped.
///
/// A signal that came after the fork, before this (a sender can name the
/// child as soon as the parent's `fork` returns), is kept: the parent's,
/// which the child does not inherit, are dropped as the fork returns
/// ([`forked`]).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn init_main(pid: i32) {
    init_main_left(pid, false);
}

/// [`init_main`] in a fork child whose parent cleared what an earlier
/// process of its pid left ([`clear_left_for`]) if `cleared`.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn init_main_left(pid: i32, cleared: bool) {
    // The calling thread's name, which the child's one thread keeps.
    let name = name();
    TGID.store(pid, Ordering::SeqCst);
    TID.with(|t| t.set(pid));
    ID.with(|t| t.set(0));
    // An end status and a thread list left by an earlier process of this
    // number.
    if !cleared {
        clear_left_for(crate::host::pid());
    }
    if ROBUST.taken() {
        ROBUST.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
    // The calling thread's own set is emptied: handlers post to the
    // process's from now on, and what landed in it before is moved there
    // (none lands in it while it is emptied).
    let own = HOT.with(|h| h.own.replace(std::ptr::null()));
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
    if !own.is_null() {
        // SAFETY: [ptr] the registry still holds the set.
        let own = unsafe { &*own };
        for s in 1..=signal::NSIG {
            while let Some(i) = own.take(s) {
                PROCESS.post(s, i);
            }
        }
    }
    // The calling thread's set, emptied above, is its own again: one
    // made anew would write `malloc`'s pages, and the old one's free too.
    let reused = {
        let mut threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
        let mine = threads.iter().position(|r| std::ptr::eq(Arc::as_ptr(&r.pending), own));
        let reused = mine.map(|i| threads.swap_remove(i).pending);
        threads.clear();
        reused
    };
    // The parent's threads are none of the child's. (Only slots in use
    // are written, and only those ever taken read: a written page is a
    // copy, a read one a fault.)
    for d in &DIRECTED[..DIRECTED_HIGH.load(Ordering::Acquire)] {
        if d.tid.load(Ordering::Acquire) != 0
            || d.readers.load(Ordering::Acquire) != 0
            || !d.pending.load(Ordering::Acquire).is_null()
        {
            d.tid.store(0, Ordering::Release);
            d.readers.store(0, Ordering::Release);
            d.pending.store(std::ptr::null_mut(), Ordering::Release);
        }
    }
    forget_wait_pipes();
    crate::procstore::forked_child_holds();
    crate::pdeath::forked();
    crate::futex::forked_child();
    crate::sysvipc::forked_child();
    crate::signalfd::forked_child();
    crate::mqueue::forked_child();
    crate::filestore::desc::forked_child();
    crate::textbusy::forked_child();
    crate::reclocks::forked_child();
    crate::tmpfile::forked_child();
    crate::posixtimer::forked_child();
    crate::ptrace::forked_child();
    #[cfg(not(target_os = "linux"))]
    crate::scm::forked_child();
    #[cfg(not(target_os = "linux"))]
    crate::forward::forked_child();
    register_current_with(reused);
    if name.is_some() {
        set_name_of(pid, name);
    }
}

/// Each waiting thread's wake pipe: the host thread, and the pipe's read
/// and write ends (in fwe's reserved range). A signal the host delivers
/// to a thread writes a byte to its pipe ([`poke_wait`]), and the waits
/// that block without bound until a descriptor is ready (`ppoll`, `epoll`)
/// watch the pipe beside the guest's descriptors ([`wait_ready`]): a
/// signal that lands after such a wait looked for pending signals, and
/// before the host wait began, still ends it. Kept without a lock: the
/// handler reads it. Only the slots ever taken are looked at
/// ([`WAIT_HIGH`]).
static WAIT_PIPES: [(AtomicU64, AtomicI32, AtomicI32, AtomicI32); WAIT_SLOTS] =
    [const { (AtomicU64::new(0), AtomicI32::new(-1), AtomicI32::new(-1), AtomicI32::new(-1)) };
        WAIT_SLOTS];

const WAIT_SLOTS: usize = 4096;

/// Each [`WAIT_PIPES`] slot's mark that its pipe was written since the
/// mark was last cleared ([`poke_wait`]): it might hold wakes. Cleared
/// before the pipe is read, so a wake written meanwhile leaves it set.
static WAIT_POKED: [AtomicBool; WAIT_SLOTS] = [const { AtomicBool::new(false) }; WAIT_SLOTS];

/// How many of [`WAIT_PIPES`]'s slots were ever taken: those above were
/// never written, and are never read (a fork child's every page read is a
/// fault). Raised before a slot is taken.
static WAIT_HIGH: AtomicUsize = AtomicUsize::new(0);

/// The slots of [`WAIT_PIPES`] ever taken.
fn wait_pipes() -> &'static [(AtomicU64, AtomicI32, AtomicI32, AtomicI32)] {
    &WAIT_PIPES[..WAIT_HIGH.load(Ordering::SeqCst)]
}

fn self_id() -> u64 {
    crate::host::sys::pthread_self() as u64
}

/// The calling thread's wake pipe's read end and timer kqueue (-1 for
/// none, [`wait_timer`]), made on first use (none if every slot is taken or
/// no pipe can be made).
fn wait_pipe() -> Option<(i32, i32)> {
    let me = self_id();
    if let Some((_, r, _, tq)) = wait_pipes().iter().find(|(t, ..)| t.load(Ordering::SeqCst) == me)
    {
        let r = r.load(Ordering::SeqCst);
        return (r >= 0).then(|| (r, tq.load(Ordering::SeqCst)));
    }
    let mut p = [-1i32; 2];
    // SAFETY: [ffi] a valid out-array; the ends are made non-blocking and moved
    // to fwe's reserved range.
    unsafe {
        if libc::pipe(p.as_mut_ptr()) != 0 {
            return None;
        }
        for fd in p {
            libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
        }
    }
    let (r, w) = (crate::fdtable::reserve(p[0]), crate::fdtable::reserve(p[1]));
    let (Ok(r), Ok(w)) = (r, w) else {
        // The one moved is closed here (`reserve` closed the other).
        for end in [r, w].into_iter().flatten() {
            crate::host::sys::close(end);
        }
        return None;
    };
    let timer = wait_timer();
    for (i, (t, rs, ws, tq)) in WAIT_PIPES.iter().enumerate() {
        if t.load(Ordering::SeqCst) != 0 {
            continue;
        }
        WAIT_HIGH.fetch_max(i + 1, Ordering::SeqCst);
        if t.compare_exchange(0, me, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
            WAIT_POKED[i].store(false, Ordering::SeqCst);
            rs.store(r, Ordering::SeqCst);
            ws.store(w, Ordering::SeqCst);
            tq.store(timer, Ordering::SeqCst);
            return Some((r, timer));
        }
    }
    // SAFETY: [ffi] the pipe and kqueue made above, not kept.
    unsafe {
        libc::close(r);
        libc::close(w);
        if timer >= 0 {
            libc::close(timer);
        }
    }
    None
}

/// In a host signal handler: end the calling thread's wait, if it has a
/// wake pipe. Async-signal-safe.
pub fn poke_wait() {
    if let Some(i) = own_wait_slot() {
        let saved = crate::host::last_errno();
        // One byte to the thread's own pipe; a full pipe is woken already.
        crate::host::sys::write(WAIT_PIPES[i].2.load(Ordering::SeqCst), b"w");
        // After the byte: a spend that clears the mark first reads it.
        WAIT_POKED[i].store(true, Ordering::SeqCst);
        crate::host::set_errno(saved);
    }
}

/// The calling thread's slot of [`WAIT_PIPES`], if it has one.
/// Async-signal-safe.
fn own_wait_slot() -> Option<usize> {
    let me = self_id();
    wait_pipes().iter().position(|(t, ..)| t.load(Ordering::SeqCst) == me)
}

/// Spend the wakes of signals the calling thread handled since its last
/// wait ended, before a wait that looks for what it waits for (a child's
/// end) looks first: a signal handled before this is seen by that look,
/// and one after it ends the wait as ever. A wake written after the last
/// wait's host wait had returned (a child's `SIGCHLD`, handled as the
/// wait that found the child's end went on) would otherwise end this
/// wait's host wait at once, for nothing: one more look and host wait.
pub fn spend_stale_wakes() {
    if let Some(i) = own_wait_slot()
        && WAIT_POKED[i].swap(false, Ordering::SeqCst)
    {
        spend_wakes(WAIT_PIPES[i].1.load(Ordering::SeqCst));
    }
}

/// Spend the wakes the thread's wake pipe `wake` (its read end, not
/// blocking) holds: one read, again only if it filled its buffer.
fn spend_wakes(wake: i32) {
    if let Some(i) = own_wait_slot() {
        WAIT_POKED[i].store(false, Ordering::SeqCst);
    }
    let mut b = [0u8; 64];
    while crate::host::sys::read(wake, &mut b) == b.len() as isize {}
}

/// The calling thread's wake pipe goes, as it exits.
fn drop_wait_pipe() {
    let me = self_id();
    if let Some((t, r, w, tq)) = wait_pipes().iter().find(|(t, ..)| t.load(Ordering::SeqCst) == me)
    {
        // SAFETY: [ffi] the thread's own pipe and kqueue, no longer used.
        unsafe {
            libc::close(r.swap(-1, Ordering::SeqCst));
            libc::close(w.swap(-1, Ordering::SeqCst));
            let q = tq.swap(-1, Ordering::SeqCst);
            if q >= 0 {
                libc::close(q);
            }
        }
        t.store(0, Ordering::SeqCst);
    }
}

/// The threads' wake pipes, which a fork child does not keep
/// ([`forget_wait_pipes`] closes them).
pub(crate) fn own_fds(out: &mut Vec<i32>) {
    for (t, r, w, _) in wait_pipes() {
        if t.load(Ordering::SeqCst) != 0 {
            out.extend(
                [r.load(Ordering::SeqCst), w.load(Ordering::SeqCst)]
                    .into_iter()
                    .filter(|&fd| fd >= 0),
            );
        }
    }
}

/// In a fork child: the parent's wake pipes are its own (the forking
/// thread's is shared with the parent), so they go; this thread makes its
/// own when it next waits. (Their timer kqueues the host did not pass on;
/// their numbers are only forgotten.)
fn forget_wait_pipes() {
    for (t, r, w, tq) in wait_pipes() {
        if t.swap(0, Ordering::SeqCst) != 0 {
            crate::host::sys::close(r.swap(-1, Ordering::SeqCst));
            crate::host::sys::close(w.swap(-1, Ordering::SeqCst));
            tq.store(-1, Ordering::SeqCst);
        }
    }
}

/// `poll` of `fds` for up to `ms` milliseconds (-1: without bound), ended
/// as well by any wake of this thread (its wake pipe written: a signal of
/// the guest's or of fwe's own, as a tracee's stop is told): `Ok(0)` then,
/// the wake spent; `Err(EINTR)` for a signal for the guest. For a wait whose
/// caller looks again on every wake ([`wait_ready`] waits on through those
/// that are not the guest's). A wake that came before the call ends it at
/// once: it is spent only after the poll that saw it.
pub fn wait_ready_or_woken(fds: &mut [libc::pollfd], ms: i32) -> Result<i32, i32> {
    // The pipe first, then the look: a signal handled while a thread's
    // first wait makes its pipe writes no byte to it (it has no slot yet),
    // and only a look after it sees that signal.
    let pipe = wait_pipe();
    if wait_ends() {
        return Err(fwe_abi::errno::EINTR);
    }
    let Some((wake, _)) = pipe else {
        // No wake pipe: looked at again each 20 ms.
        return wait_ready(fds, if (0..20).contains(&ms) { ms } else { 20 });
    };
    // The guest's descriptors and the pipe, on the stack for a few: an
    // allocation would write `malloc`'s pages, which a fork just made
    // copy-on-write in a parent waiting for its child.
    let pipe = libc::pollfd { fd: wake, events: libc::POLLIN, revents: 0 };
    let mut few = [pipe; 8];
    let mut many = Vec::new();
    let all: &mut [libc::pollfd] = if fds.len() < few.len() {
        few[..fds.len()].copy_from_slice(fds);
        &mut few[..=fds.len()]
    } else {
        many.extend_from_slice(fds);
        many.push(pipe);
        &mut many
    };
    let n = crate::host::sys::poll(all, ms);
    if n < 0 && !crate::host::last_errno().is(libc::EINTR) {
        return Err(crate::host::errno_to_linux(crate::host::last_errno()));
    }
    // The wake that ended the wait is spent: one the pipe reports, or one a
    // handler that ran in this thread wrote as it cut the `poll` short
    // (`EINTR`, the pipe then reported by no `revents`), which would
    // otherwise end the thread's next wait at once.
    if n < 0 || all.last().is_some_and(|p| p.revents != 0) {
        spend_wakes(wake);
        wake_others_if_asked(crate::host::WAKE_SIGNAL);
        crate::signal::drain_to_signalfd();
    }
    if wait_ends() {
        return Err(fwe_abi::errno::EINTR);
    }
    let mut ready = 0;
    for (f, a) in fds.iter_mut().zip(all.iter()) {
        f.revents = a.revents;
        ready += i32::from(a.revents != 0);
    }
    Ok(ready)
}

/// `poll` of `fds` for up to `ms` milliseconds (-1: without bound); see
/// [`wait_ready_ns`].
pub fn wait_ready(fds: &mut [libc::pollfd], ms: i32) -> Result<i32, i32> {
    wait_ready_ns(fds, if ms < 0 { -1 } else { i64::from(ms) * 1_000_000 })
}

/// `poll` of `fds` for up to `ns` nanoseconds (-1: without bound), ended
/// as well by a signal for the guest (`EINTR`): one pending as the wait
/// starts, or one that lands during it, however soon. A signal the thread
/// blocks for a `signalfd` is moved onto it, so the wait sees that
/// descriptor ready. Returns how many of `fds` are ready.
///
/// The time is kept by a timer of the host's that wakes on time
/// ([`wait_timer`]): a `poll` timeout of its own, as the host's other
/// timers, can end a millisecond or more late (macOS coalesces timers),
/// where Linux wakes within its timer slack.
pub fn wait_ready_ns(fds: &mut [libc::pollfd], ns: i64) -> Result<i32, i32> {
    wait_ready_urgent_ns(fds, &[], &[], ns).map(|(n, _)| n)
}

/// [`wait_ready_ns`], ended as well by urgent data on any of the TCP
/// sockets `urgent`, which the host's `poll` does not report: the thread's
/// timer kqueue watches them for it (an exception filter, as fwe's `epoll`
/// watches them, which fires while the data's mark is ahead) while the
/// wait lasts. Returns as well those of `urgent` that have urgent data.
/// (A look of the host's own, an out-of-band `MSG_PEEK`, would spend it:
/// XNU's `tcp_usr_rcvoob` takes the socket off its mark even then.)
///
/// Ended as well by the hang-up of any of `hangup`, entries of `fds` the
/// host is asked nothing to read or write of (their `POLLHUP` reported
/// in their `revents`): macOS's `poll` watches such a descriptor with a
/// one-shot read filter, which data arriving fires and spends without an
/// event asked for, so that a hang-up after it never ends the wait, where
/// Linux reports a hang-up whatever was asked. The thread's kqueue
/// watches them with a read filter cleared once taken, which data fires
/// once and a hang-up again; each time, what has hung up is looked at.
pub fn wait_ready_urgent_ns(
    fds: &mut [libc::pollfd],
    urgent: &[i32],
    hangup: &[i32],
    ns: i64,
) -> Result<(i32, Vec<i32>), i32> {
    use std::time::{Duration, Instant};
    let deadline = (ns >= 0).then(|| Instant::now() + Duration::from_nanos(ns as u64));
    let Some((wake, timer)) = wait_pipe() else {
        // A thread with no wake pipe (every slot taken, or no pipe to be
        // had) looks for a signal for the guest each 20 ms of its wait.
        loop {
            if wait_ends() {
                return Err(fwe_abi::errno::EINTR);
            }
            let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            let ms = left.map_or(20, |l| l.as_millis().min(20) as i32);
            let n = crate::host::sys::poll(fds, ms);
            if n < 0 && !crate::host::last_errno().is(libc::EINTR) {
                return Err(crate::host::errno_to_linux(crate::host::last_errno()));
            }
            if n > 0 || left.is_some_and(|l| l.is_zero()) {
                return Ok((n.max(0), Vec::new()));
            }
        }
    };
    // Nothing is ready until the host says so (whatever the caller's
    // `revents` held).
    for f in fds.iter_mut() {
        f.revents = 0;
    }
    // The timer kqueue only for a wait with a deadline, or one watching
    // for urgent data (which spends what the kqueue held first): one an
    // earlier wait left fired (its event unread) keeps it readable until
    // it is armed again, which an unbounded wait never does.
    let watching = timer >= 0 && !(urgent.is_empty() && hangup.is_empty());
    let timed = timer >= 0 && (deadline.is_some() || watching);
    // The guest's descriptors, the pipe and the timer, on the stack for a
    // few: an allocation would write `malloc`'s pages, which a fork just
    // made copy-on-write in a parent waiting for its child.
    let ours = [
        libc::pollfd { fd: wake, events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: timer, events: libc::POLLIN, revents: 0 },
    ];
    let ours = &ours[..1 + usize::from(timed)];
    let mut few = [ours[0]; 8];
    let mut many = Vec::new();
    let all: &mut [libc::pollfd] = if fds.len() + ours.len() <= few.len() {
        few[..fds.len()].copy_from_slice(fds);
        few[fds.len()..fds.len() + ours.len()].copy_from_slice(ours);
        &mut few[..fds.len() + ours.len()]
    } else {
        many.extend_from_slice(fds);
        many.extend_from_slice(ours);
        &mut many
    };
    if !watching {
        return wait_on(fds, all, deadline, wake, timer, false);
    }
    watch(timer, urgent, hangup, true);
    // Urgent data, or a hang-up, there already: what else is ready,
    // without waiting.
    let (mut fired, read) = kqueue_fired(timer);
    let hung: Vec<(usize, libc::c_short)> = (0..fds.len())
        .filter(|&i| read.contains(&fds[i].fd))
        .map(|i| (i, hung_up_now(fds[i].fd)))
        .filter(|&(_, r)| r != 0)
        .collect();
    let deadline =
        if fired.is_empty() && hung.is_empty() { deadline } else { Some(Instant::now()) };
    let r = wait_on(fds, all, deadline, wake, timer, true);
    let r = r.map(|(mut n, during)| {
        for &(i, r) in &hung {
            n += i32::from(fds[i].revents == 0);
            fds[i].revents |= r;
        }
        fired.extend(during);
        fired.extend(kqueue_fired(timer).0);
        (n, fired)
    });
    watch(timer, urgent, hangup, false);
    r
}

/// The wait of [`wait_ready_urgent_ns`] on `all` (`fds`, then the wake
/// pipe, then the timer kqueue if it is watched): it ends too when the
/// kqueue, watching (`watched`) for urgent data and hang-ups, finds
/// urgent data, with the sockets it found it on, or an entry of `fds` has
/// hung up, its `POLLHUP` in its `revents`.
fn wait_on(
    fds: &mut [libc::pollfd],
    all: &mut [libc::pollfd],
    deadline: Option<std::time::Instant>,
    wake: i32,
    timer: i32,
    watched: bool,
) -> Result<(i32, Vec<i32>), i32> {
    use std::time::Instant;
    loop {
        // What woke it before is spent; a signal from now on writes again.
        spend_wakes(wake);
        // One that landed here for the process while this thread blocks
        // it: another thread that does not is woken to take it, as this
        // one waits on ([`post_landed`]).
        wake_others_if_asked(crate::host::WAKE_SIGNAL);
        crate::signal::drain_to_signalfd();
        if wait_ends() {
            return Err(fwe_abi::errno::EINTR);
        }
        let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
        let poll_ms = match left {
            None => -1,
            Some(l) if l.is_zero() => 0,
            Some(l) if timer >= 0 => {
                arm_timer(timer, l, watched);
                -1
            }
            Some(l) => l.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32,
        };
        for p in all.iter_mut() {
            p.revents = 0;
        }
        let n = if crate::inject::interrupted() {
            // As a signal that landed would end it.
            crate::host::set_errno(crate::host::HostErrno::new(libc::EINTR));
            -1
        } else {
            crate::host::sys::poll(all, poll_ms)
        };
        if n < 0 && !crate::host::last_errno().is(libc::EINTR) {
            return Err(crate::host::errno_to_linux(crate::host::last_errno()));
        }
        if n < 0 {
            // Interrupted (a signal of fwe's own, or one for the guest,
            // which the loop's top looks for): looked at again, even past
            // the deadline, as a wait that did not look tells nothing.
            continue;
        }
        let ready = all[..fds.len()].iter().filter(|p| p.revents != 0).count() as i32;
        if ready > 0 {
            for (f, a) in fds.iter_mut().zip(all.iter()) {
                f.revents = a.revents;
            }
            return Ok((ready, Vec::new()));
        }
        // Urgent data, a hang-up or data come (looked at for a hang-up),
        // or else the deadline's timer, taken from the kqueue.
        if watched && all.last().is_some_and(|p| p.revents != 0) {
            let (fired, read) = kqueue_fired(timer);
            let mut hung = 0;
            for f in fds.iter_mut().filter(|f| read.contains(&f.fd)) {
                f.revents = hung_up_now(f.fd);
                hung += i32::from(f.revents != 0);
            }
            if hung > 0 || !fired.is_empty() {
                return Ok((hung, fired));
            }
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok((0, Vec::new()));
        }
    }
}

/// The write end of the calling thread's wake pipe, which another thread
/// writes to end this one's [`nap_ns`] (-1 if it has none).
pub fn poke_fd() -> i32 {
    if wait_pipe().is_none() {
        return -1;
    }
    let me = self_id();
    wait_pipes()
        .iter()
        .find(|(t, ..)| t.load(Ordering::SeqCst) == me)
        .map_or(-1, |(_, _, w, _)| w.load(Ordering::SeqCst))
}

/// Sleep for up to `ns` nanoseconds on time ([`wait_ready_ns`]), or until
/// the thread's wake pipe is written: a signal, or another thread writing
/// to [`poke_fd`]. What woke it is spent.
pub fn nap_ns(ns: i64) {
    let after = std::time::Duration::from_nanos(ns.max(0) as u64);
    let Some((wake, timer)) = wait_pipe() else {
        crate::procstore::guest_sleep(after);
        return;
    };
    let mut all = [
        libc::pollfd { fd: wake, events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: timer, events: libc::POLLIN, revents: 0 },
    ];
    let (n, ms) = if timer >= 0 {
        arm_timer(timer, after, false);
        (2, -1)
    } else {
        (1, after.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32)
    };
    // SAFETY: [ffi] a valid array of at least `n` entries.
    unsafe { libc::poll(all.as_mut_ptr(), n, ms) };
    spend_wakes(wake);
    // As [`wait_ready_ns`]: one this thread blocks goes to another.
    wake_others_if_asked(crate::host::WAKE_SIGNAL);
}

/// Set the thread's timer kqueue `kq` to fire once, `after` from now, on
/// time (`NOTE_CRITICAL`), what it held before spent (but for urgent data
/// it watches for, `watched`, whose events stay).
#[cfg(target_os = "macos")]
fn arm_timer(kq: i32, after: std::time::Duration, watched: bool) {
    // SAFETY: [ffi] zeroed kevents are valid out-parameters; plain host calls
    // on the thread's own kqueue.
    unsafe {
        if !watched {
            spend(kq);
        }
        let ev = libc::kevent {
            ident: 1,
            filter: libc::EVFILT_TIMER,
            flags: libc::EV_ADD | libc::EV_ONESHOT,
            fflags: libc::NOTE_NSECONDS | libc::NOTE_CRITICAL,
            data: after.as_nanos().min(i64::MAX as u128) as isize,
            udata: std::ptr::null_mut(),
        };
        libc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
    }
}

#[cfg(not(target_os = "macos"))]
fn arm_timer(_: i32, _: std::time::Duration, _: bool) {}

/// Take what the thread's timer kqueue `kq` holds, so that it is not
/// readable for it.
#[cfg(target_os = "macos")]
fn spend(kq: i32) {
    let zero = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: [ffi] zeroed kevents are valid out-parameters; a plain host call
    // on the thread's own kqueue.
    unsafe {
        let mut spent: [libc::kevent; 16] = std::mem::zeroed();
        while libc::kevent(kq, std::ptr::null(), 0, spent.as_mut_ptr(), 16, &zero) == 16 {}
    }
}

/// Watch (`on`) or stop watching TCP sockets `urgent` for urgent data, and
/// descriptors `hangup` for a hang-up, on the thread's timer kqueue `kq`
/// ([`wait_ready_urgent_ns`]); what it held before is spent first, and
/// what fired after.
#[cfg(target_os = "macos")]
fn watch(kq: i32, urgent: &[i32], hangup: &[i32], on: bool) {
    spend(kq);
    // Cleared once taken: the exception filter fires as well at the end of
    // the socket's stream (`EV_EOF`, no `NOTE_OOB`), which is not urgent
    // data; the read filter fires once for data come, and again for a
    // hang-up.
    let flags = if on { libc::EV_ADD | libc::EV_CLEAR } else { libc::EV_DELETE };
    let event = |fd: i32, filter, fflags| libc::kevent {
        ident: fd as libc::uintptr_t,
        filter,
        flags: flags | libc::EV_RECEIPT,
        fflags,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    let changes: Vec<libc::kevent> = urgent
        .iter()
        .map(|&fd| event(fd, libc::EVFILT_EXCEPT, libc::NOTE_OOB))
        .chain(hangup.iter().map(|&fd| event(fd, libc::EVFILT_READ, 0)))
        .collect();
    // SAFETY: [ffi] zeroed kevents are valid out-parameters, one per change
    // (`EV_RECEIPT` reports each, a gone one's deletion too).
    unsafe {
        let mut out: Vec<libc::kevent> = vec![std::mem::zeroed(); changes.len()];
        libc::kevent(
            kq,
            changes.as_ptr(),
            changes.len() as libc::c_int,
            out.as_mut_ptr(),
            out.len() as libc::c_int,
            std::ptr::null(),
        );
    }
}

#[cfg(not(target_os = "macos"))]
fn watch(_: i32, _: &[i32], _: &[i32], _: bool) {}

/// The sockets the thread's timer kqueue `kq` saw urgent data on
/// (`NOTE_OOB`), and the descriptors its read filter fired for ([`watch`]),
/// taken from it (with whatever else it held).
#[cfg(target_os = "macos")]
fn kqueue_fired(kq: i32) -> (Vec<i32>, Vec<i32>) {
    let zero = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    let mut fired = Vec::new();
    let mut read = Vec::new();
    // SAFETY: [ffi] zeroed kevents are valid out-parameters; a plain host call
    // on the thread's own kqueue.
    unsafe {
        let mut out: [libc::kevent; 16] = std::mem::zeroed();
        loop {
            let n = libc::kevent(kq, std::ptr::null(), 0, out.as_mut_ptr(), 16, &zero);
            for e in &out[..n.max(0) as usize] {
                if e.filter == libc::EVFILT_EXCEPT && e.fflags & libc::NOTE_OOB != 0 {
                    fired.push(e.ident as i32);
                }
                if e.filter == libc::EVFILT_READ {
                    read.push(e.ident as i32);
                }
            }
            if n < 16 {
                return (fired, read);
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn kqueue_fired(_: i32) -> (Vec<i32>, Vec<i32>) {
    (Vec::new(), Vec::new())
}

/// What of a hang-up descriptor `fd` reports now (`POLLHUP`, `POLLERR`,
/// `POLLNVAL`): none if it has not hung up.
fn hung_up_now(fd: i32) -> libc::c_short {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    crate::host::sys::poll(std::slice::from_mut(&mut p), 0);
    p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)
}

/// A kqueue for the calling thread's timed waits (-1 where the host has
/// none, or it cannot be made).
fn wait_timer() -> i32 {
    #[cfg(target_os = "macos")]
    {
        crate::fdtable::reserve(crate::host::sys::kqueue()).unwrap_or(-1)
    }
    #[cfg(not(target_os = "macos"))]
    {
        -1
    }
}

/// In a fork child, as the fork returns: the parent's pending signals,
/// which a child does not inherit, are dropped. Async-signal-safe.
pub fn forked() {
    PROCESS.clear();
    crate::signote::job_reset();
    crate::signal::forget_group();
    crate::signote::forked();
    crate::procstore::not_busy();
    with_own(Pending::clear);
    // The parent's other threads' sets are not the child's. Only entries
    // ever taken are looked at, and only those in use written: a write to
    // each of the pool's pages would copy every one into the child.
    for q in used_pool() {
        if q.state.load(Ordering::Relaxed) != 0 {
            q.state.store(0, Ordering::Release);
        }
    }
    for (word, none) in [(&POOL_USED, 0), (&COUNT, 0)] {
        if word.load(Ordering::Relaxed) != none {
            word.store(none, Ordering::Relaxed);
        }
    }
    if HELD.load(Ordering::Relaxed) {
        HELD.store(false, Ordering::Relaxed);
    }
    crate::acct::forked_child();
    crate::aio::forget_all();
    // A restricted process's child is in its domain: it says so.
    crate::landlock::publish();
    // A new process starts with no robust list, as Linux's does.
    ROBUST_LIST.with(|c| c.set((0, 0)));
}

/// Linux's timer slack for a process that never set one, in nanoseconds.
pub const DEFAULT_SLACK: u64 = 50_000;

thread_local! {
    /// This thread's timer slack and its default (not the main thread's,
    /// which its process record holds, for `/proc/<pid>/timerslack_ns`).
    static SLACK: Cell<(u64, u64)> = const { Cell::new((DEFAULT_SLACK, DEFAULT_SLACK)) };
}

/// The timer slack of threads being created ([`register`]), until each
/// takes its own ([`set_tid`]).
static SLACK_HANDOFF: Mutex<Vec<(i32, u64)>> = Mutex::new(Vec::new());

/// This thread's timer slack (`PR_GET_TIMERSLACK`).
pub fn slack() -> u64 {
    if tid() == tgid() {
        crate::procreg::slack(crate::host::pid()).0
    } else {
        SLACK.with(Cell::get).0
    }
}

/// Set this thread's timer slack (`PR_SET_TIMERSLACK`; 0 restores its
/// default).
pub fn set_slack(value: u64) {
    if tid() == tgid() {
        let _ = crate::procreg::set_slack(crate::host::pid(), value);
    } else {
        SLACK.with(|s| {
            let (_, default) = s.get();
            s.set((if value == 0 { default } else { value }, default));
        });
    }
}

/// The thread-group id (what `getpid` returns).
pub fn tgid() -> i32 {
    TGID.load(Ordering::SeqCst)
}

/// The first thread id outside a pid namespace of fwe's: above every
/// host pid (macOS's end at 99999), so a thread's number never names
/// another process, and below Linux's largest `pid_max`, where the
/// numbers wrap.
const TID_FIRST: i32 = 100_000;
const TID_END: i32 = 4_194_304;

/// A thread id outside a pid namespace of fwe's: the next of a counter
/// every fwe process shares (in the process store), so no two live threads
/// have the same one. They are taken [`TID_BLOCK`] at a time, the block
/// marked this process's, and given out from the block.
fn shared_tid() -> i32 {
    let me = crate::host::pid().get();
    let mut block = TID_BLOCK_LEFT.lock().unwrap_or_else(|e| e.into_inner());
    // A fork child's block is its parent's.
    if block.0 == me && block.1 < block.2 {
        block.1 += 1;
        return block.1 - 1;
    }
    // Whose each block is, for another process to find it by
    // ([`owner_of_tid`]), beside the counter in the process store.
    let n = crate::procstore::take_tid_block(TID_FIRST, TID_END, TID_BLOCK);
    *block = (me, n + 1, n + TID_BLOCK);
    n
}

/// How many thread ids [`shared_tid`] takes at once: a change of the shared
/// counter for each block, not each thread.
const TID_BLOCK: i32 = 64;

/// The block of thread ids being given out: its process, the next, and
/// the end.
pub(crate) static TID_BLOCK_LEFT: Mutex<(i32, i32, i32)> = Mutex::new((0, 0, 0));

/// The host process thread `t` (other than a main thread) is in, if a
/// live one.
fn owner_of(t: Tid) -> Option<HostPid> {
    let id = t.get();
    if !(TID_FIRST..TID_END).contains(&id) {
        return None;
    }
    let block = ((id - TID_FIRST) / TID_BLOCK) as usize;
    let pid = HostPid::new(crate::procstore::tid_block_owner(block))?;
    (crate::host::probe(pid).exists() && published_tids(pid).contains(&t)).then_some(pid)
}

/// The thread the caller names `n` (a thread id as its pid namespace
/// numbers it), other than a process's main thread: its [`Tid`] and the
/// host process it is in, if a live one.
pub fn named(n: i32) -> Option<(Tid, HostPid)> {
    let t = if crate::pidns::nested() { crate::pidns::thread_of(n)? } else { Tid::new(n)? };
    owner_of(t).map(|p| (t, p))
}

/// The threads another process published ([`publish_tids`]), its main
/// thread's first.
pub fn published_tids(pid: HostPid) -> Vec<Tid> {
    let b = crate::procstore::get_of(crate::procstore::Kind::Threads, pid).unwrap_or_default();
    b.as_chunks::<4>().0.iter().filter_map(|c| Tid::new(i32::from_ne_bytes(*c))).collect()
}

/// Whether this process published its threads ([`publish_tids`]), and
/// which process that was (a fork child's is its parent's).
// fork: held across a fork by `thread::hold`, before `THREADS`.
static PUBLISHED: Mutex<i32> = Mutex::new(0);

/// The process is ending: its thread list is written no more.
static TIDS_ENDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Publish this process's threads, for another process to list
/// (`/proc/<pid>/task`) and name (a thread-directed signal, ptrace): from
/// when it first has more than its main thread, in its entry of the
/// process store ([`crate::procstore`]), which only it writes.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn publish_tids() {
    if TIDS_ENDED.load(Ordering::SeqCst) {
        return;
    }
    // How many, for `RLIMIT_NPROC`: counted, the list made only to be
    // published (a fork child's first allocation would be its list of
    // one, every page of the host allocator's it touches a fault).
    let main = Tid::main_of(crate::host::pid());
    let n = 1 + THREADS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|r| r.id != main)
        .count();
    crate::procstore::set_own_threads(n as u32);
    let me = crate::host::pid().get();
    // Its threads take turns.
    let published = PUBLISHED.lock().unwrap_or_else(|e| e.into_inner());
    // A process that never had another thread has no list; one that had
    // keeps it, with the main thread alone in it again. One ending has
    // none ([`process_ending`], in this turn).
    if n <= 1 && *published != me || TIDS_ENDED.load(Ordering::SeqCst) {
        return;
    }
    publish_list(published, me);
}

/// [`publish_tids`]'s list, published by `me` with the turn `published`.
#[inline(never)]
fn publish_list(mut published: std::sync::MutexGuard<'_, i32>, me: i32) {
    *published = me;
    let b: Vec<u8> = ids().iter().flat_map(|t| t.get().to_ne_bytes()).collect();
    crate::procstore::put_own(crate::procstore::Kind::Threads, Some(&b));
}

/// What host process `pid` (this one, or a parent's child, just forked and
/// waiting to go on) shows of its threads is none an earlier process of
/// its number left: one thread, no list, no robust lists or names, no end,
/// no read of a FIFO under way ([`crate::fifo::left_by`]). A parent does it
/// for its child where every page it touches is mapped, of which each is a
/// fault in the child.
pub fn clear_left_for(pid: crate::ids::HostPid) {
    use crate::procstore::Kind;
    crate::procreg::forget_end(pid);
    crate::fifo::left_by(pid);
    crate::procstore::set_threads_of(pid, 1);
    for kind in [Kind::Threads, Kind::Robust, Kind::ThreadNames] {
        crate::procstore::clear_for(kind, pid);
    }
}

/// A new thread's numbers ([`alloc_tid`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewThread {
    /// Its thread id as its process's pid namespace numbers it (`gettid`).
    pub tid: i32,
    /// It to every process.
    pub id: Tid,
}

/// Allocate a new thread's numbers: its [`Tid`], a number no host process
/// has ([`shared_tid`]), which is also its thread id outside a pid
/// namespace of fwe's; in one, its thread id is a number from it (threads
/// and processes share the numbers).
pub fn alloc_tid() -> NewThread {
    let n = shared_tid();
    let id = Tid::new(n).expect("the shared counter's numbers are above 0");
    if crate::pidns::nested() {
        let host = crate::host::pid().get();
        if let Ok(nums) = crate::pidns::alloc(&crate::pidns::current(), host, Some(id)) {
            crate::pidns::remember_thread(nums[0], nums.clone());
            return NewThread { tid: nums[0], id };
        }
    }
    NewThread { tid: n, id }
}

/// Record this host thread's numbers (called when a thread starts).
pub fn set_tid(new: NewThread) {
    let tid = new.tid;
    TID.with(|t| t.set(tid));
    ID.with(|t| t.set(new.id.get()));
    // A thread a tracer follows begins traced.
    crate::ptrace::thread_started(tid);
    // A new thread: its creator's timer slack, as its own and its default.
    let mut handoff = SLACK_HANDOFF.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(i) = handoff.iter().position(|&(t, _)| t == tid) {
        let (_, s) = handoff.swap_remove(i);
        SLACK.with(|c| c.set((s, s)));
    }
}

/// Whether the calling thread is one a host library made: no guest
/// thread's (none registered on it), and not the process's first. fwe's
/// own threads, and a guest thread until it is registered, block every
/// signal, so a signal handled on a thread that is not a guest's is on
/// one of these. Async-signal-safe.
pub fn foreign() -> bool {
    #[cfg(target_os = "macos")]
    // SAFETY: [ffi] reads the calling thread's own state.
    let first = unsafe { libc::pthread_main_np() } != 0;
    // The native backend, whose handlers ask, is macOS's.
    #[cfg(not(target_os = "macos"))]
    let first = true;
    HOT.with(|h| h.own.get().is_null()) && tid() == 0 && !first
}

/// This thread's guest thread id (`gettid`).
pub fn tid() -> i32 {
    TID.with(Cell::get)
}

/// This thread to every process: its [`Tid`].
pub fn id() -> Tid {
    match Tid::new(ID.with(Cell::get)) {
        Some(t) => t,
        None => Tid::main_of(crate::host::pid()),
    }
}

pub fn set_clear_child_tid(addr: u64) {
    CLEAR_CHILD_TID.with(|c| c.set(addr));
}

pub fn clear_child_tid() -> u64 {
    CLEAR_CHILD_TID.with(Cell::get)
}

/// Record this thread's robust-futex list (`set_robust_list`): for its
/// process's other threads in its registry entry, for other processes in
/// the shared record ([`publish_robust`]).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn set_robust_list(head: u64, len: u64) {
    ROBUST_LIST.with(|c| c.set((head, len)));
    let me = tid();
    let mut threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(r) = threads.iter_mut().find(|r| r.tid == me) {
        r.robust = head;
    }
    drop(threads);
    publish_robust(id(), head);
}

pub fn robust_list() -> (u64, u64) {
    ROBUST_LIST.with(Cell::get)
}

/// This thread's robust-list head, taken as it ends (its futexes are
/// released once).
pub fn take_robust_list() -> u64 {
    ROBUST_LIST.with(|c| c.replace((0, 0))).0
}

/// The process's other threads' robust-list heads, with their tids, taken
/// as the process ends or runs another program.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn take_others_robust() -> Vec<(i32, u64)> {
    let me = tid();
    let mut threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    threads
        .iter_mut()
        .filter(|r| r.tid != me && r.robust != 0)
        .map(|r| (r.tid, std::mem::take(&mut r.robust)))
        .collect()
}

/// Another thread of this process's robust-list head, if it is one.
pub fn robust_list_of(tid: i32) -> Option<u64> {
    let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    threads.iter().find(|r| r.tid == tid).map(|r| r.robust)
}

// Robust-list heads for other processes to read (`get_robust_list`): the
// process's entry of them in the process store ([`crate::procstore`]),
// which only it writes, as ([`Tid`], head) pairs.

/// The heads this process published, by id.
pub(crate) static ROBUST: crate::firstlock::Mutex<Vec<(i32, u64)>> =
    crate::firstlock::Mutex::new(Vec::new());

/// Record thread `t`'s robust-list head (0: none).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn publish_robust(t: Tid, head: u64) {
    let id = t.get();
    let mut heads = ROBUST.lock().unwrap_or_else(|e| e.into_inner());
    // An ending process has none ([`process_ending`], in this turn).
    if TIDS_ENDED.load(Ordering::SeqCst) {
        return;
    }
    let had = heads.iter().position(|&(i, _)| i == id);
    match (had, head) {
        (Some(i), 0) => {
            heads.swap_remove(i);
        }
        (Some(i), h) => heads[i].1 = h,
        (None, 0) => return,
        (None, h) => heads.push((id, h)),
    }
    // A few threads' heads are put together on the stack: a fork child,
    // whose C library sets its one thread's as it starts, allocates
    // nothing (which would take `malloc`'s pages and code).
    let mut few = [0u8; 8 * 16];
    let many: Vec<u8>;
    let b: &[u8] = if heads.len() * 16 <= few.len() {
        for (at, &(i, h)) in few.as_chunks_mut::<16>().0.iter_mut().zip(heads.iter()) {
            at[..8].copy_from_slice(&(i as u64).to_ne_bytes());
            at[8..].copy_from_slice(&h.to_ne_bytes());
        }
        &few[..heads.len() * 16]
    } else {
        many = heads
            .iter()
            .flat_map(|&(i, h)| (i as u64).to_ne_bytes().into_iter().chain(h.to_ne_bytes()))
            .collect();
        &many
    };
    crate::procstore::put_own(crate::procstore::Kind::Robust, Some(b));
}

/// Thread `t`'s robust-list head, as its process `host` published it.
/// `None` if it published none.
pub fn published_robust(t: Tid, host: HostPid) -> Option<u64> {
    let id = t.get();
    let b = crate::procstore::get_of(crate::procstore::Kind::Robust, host)?;
    b.as_chunks::<16>().0.iter().find_map(|c| {
        let i = u64::from_ne_bytes(c[..8].try_into().unwrap()) as i32;
        (i == id).then(|| u64::from_ne_bytes(c[8..].try_into().unwrap()))
    })
}

/// What a pending signal carries into the handler's `siginfo`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigInfo {
    pub code: i32,
    pub pid: i32,
    pub uid: u32,
    /// Exit status or signal (`SIGCHLD`).
    pub status: i32,
    /// The value a queued signal carries (`si_value`: `SI_QUEUE`,
    /// `SI_MESGQ`).
    pub value: u64,
    /// For a signal of I/O readiness (an owned descriptor's `F_SETSIG`
    /// signal): the descriptor, and the events (`si_band`).
    pub poll: Option<(i32, i64)>,
}

#[derive(Default)]
struct SigSlot {
    code: AtomicI32,
    pid: AtomicI32,
    uid: AtomicU32,
    status: AtomicI32,
    value: AtomicU64,
    /// `poll`'s descriptor (-1: none) and events.
    poll_fd: AtomicI32,
    band: AtomicI64,
}

impl SigSlot {
    const fn new() -> SigSlot {
        SigSlot {
            code: AtomicI32::new(0),
            pid: AtomicI32::new(0),
            uid: AtomicU32::new(0),
            status: AtomicI32::new(0),
            value: AtomicU64::new(0),
            poll_fd: AtomicI32::new(-1),
            band: AtomicI64::new(0),
        }
    }
}

/// A real-time signal queued behind the one pending of its number, in
/// the process's [`POOL`].
struct Queued {
    /// 0: free; [`CLAIMED`] while it is written or read; else the order it
    /// was queued in, from 2 up.
    state: AtomicU64,
    /// The set it is queued in (its address).
    owner: AtomicUsize,
    sig: AtomicU64,
    info: SigSlot,
}

const CLAIMED: u64 = 1;

/// How many real-time signals the process queues behind the one pending
/// of each number, in all its sets: where `RLIMIT_SIGPENDING` is higher,
/// this is the process's limit.
pub const QUEUE_MAX: usize = 4096;

/// The real-time signals queued behind the one pending of each number, in
/// every set of the process. Shared, so a set can queue as many as the
/// process can.
static POOL: [Queued; QUEUE_MAX] = [const {
    Queued {
        state: AtomicU64::new(0),
        owner: AtomicUsize::new(0),
        sig: AtomicU64::new(0),
        info: SigSlot::new(),
    }
}; QUEUE_MAX];

/// The order the next queued signal takes.
static ORDER: AtomicU64 = AtomicU64::new(2);

/// How many entries of [`POOL`] are in use.
static POOL_USED: AtomicU64 = AtomicU64::new(0);

/// How many entries of [`POOL`] from its start were ever taken; none past
/// them was.
static POOL_HIGH: AtomicU64 = AtomicU64::new(0);

/// The entries of [`POOL`] ever taken: those past them hold nothing, and
/// are never read (a fork child would map in their pages to read them).
fn used_pool() -> &'static [Queued] {
    &POOL[..(POOL_HIGH.load(Ordering::SeqCst) as usize).min(QUEUE_MAX)]
}

/// How many signals are pending in the process, in all its sets: each
/// number pending, and each queued behind it. What `RLIMIT_SIGPENDING`
/// bounds ([`may_queue`]).
static COUNT: AtomicU64 = AtomicU64::new(0);

/// The wake handler left signals another process queued in the mailbox,
/// the process being at its limit ([`admits`]): it takes them once one is
/// taken.
static HELD: AtomicBool = AtomicBool::new(false);

/// A slot of a [`Pending`] set holds no signal.
const EMPTY: u32 = 0;
/// A post is writing the slot's `siginfo` (its bit set before it is full).
const WRITING: u32 = 1;
/// The slot holds a pending signal, its bit set.
const FULL: u32 = 2;
/// A take is reading the slot's `siginfo`, with every host signal blocked
/// on its thread: no handler of that thread waits for it.
const TAKING: u32 = 3;

/// A set of pending signals with the `siginfo` each was raised with: one
/// of each standard signal, and the real-time signals queued, as Linux
/// queues them (one of each number in `info`, the rest behind it in the
/// process's [`POOL`], oldest first). The pool names a set by its
/// address, so a set never moves once it holds signals: it lives in a
/// static or an `Arc`.
///
/// Posts and takes come from many threads and signal handlers at once
/// (every thread takes from the process's set). Each slot's `state` hands
/// it between them: a post writes only a slot it claimed [`EMPTY`] (or,
/// replacing a `SIGCHLD`, [`FULL`]), and a take reads only a slot it
/// claimed full, so each signal is taken once, with the `siginfo` it was
/// posted with. `bits` mirrors the full slots, for a look without them.
pub struct Pending {
    bits: AtomicU64,
    /// The mask of the thread whose set this is, as it last set it: what
    /// its `/proc/<pid>/task/<tid>/status` shows (`SigBlk`).
    blocked: AtomicU64,
    /// Each time the thread whose set this is begins or ends a call a
    /// signal ends ([`InCall`]): odd while it is in one. Moved on by two
    /// each time it begins or ends fwe's own work ([`own_busy_enter`]).
    calls: AtomicU64,
    /// The thread's fwe work under way ([`crate::procstore::Busy`]).
    busy: AtomicU32,
    state: [AtomicU32; signal::NSIG as usize],
    info: [SigSlot; signal::NSIG as usize],
}

impl Pending {
    pub const fn new() -> Pending {
        Pending {
            bits: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            calls: AtomicU64::new(0),
            busy: AtomicU32::new(0),
            state: [const { AtomicU32::new(EMPTY) }; signal::NSIG as usize],
            info: [const { SigSlot::new() }; signal::NSIG as usize],
        }
    }

    fn id(&self) -> usize {
        self as *const Pending as usize
    }

    /// Queue real-time `sig` with `info` behind the one pending: false
    /// when the pool is full. Async-signal-safe.
    fn enqueue(&self, sig: u64, info: &SigInfo) -> bool {
        for (i, q) in POOL.iter().enumerate() {
            if q.state.compare_exchange(0, CLAIMED, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                POOL_HIGH.fetch_max(i as u64 + 1, Ordering::SeqCst);
                q.owner.store(self.id(), Ordering::Relaxed);
                q.sig.store(sig, Ordering::Relaxed);
                store_slot(&q.info, info);
                POOL_USED.fetch_add(1, Ordering::Relaxed);
                COUNT.fetch_add(1, Ordering::Relaxed);
                let order = ORDER.fetch_add(1, Ordering::Relaxed);
                // In one order with the slot's claims and the look a
                // promotion takes as it leaves the slot empty
                // ([`Pending::promote`]).
                q.state.store(order, Ordering::SeqCst);
                return true;
            }
        }
        false
    }

    /// The signals queued of number `sig`, each with the order it was
    /// queued in.
    fn queued(&self, sig: u64) -> impl Iterator<Item = (u64, &'static Queued)> {
        let me = self.id();
        used_pool().iter().filter_map(move |q| {
            let s = q.state.load(Ordering::SeqCst);
            (s > CLAIMED
                && q.owner.load(Ordering::Relaxed) == me
                && q.sig.load(Ordering::Relaxed) == sig)
                .then_some((s, q))
        })
    }

    /// The oldest signal queued of number `sig`, taken off the queue. Only
    /// the claim of the slot dequeues (a post's, a take's or a
    /// promotion's), but posts queue as the pool is looked over: one can
    /// queue a signal behind the look and then a newer one ahead of it. So
    /// the oldest found is taken once a second look finds none older:
    /// whatever was queued before it is seen by then.
    fn dequeue(&self, sig: u64) -> Option<SigInfo> {
        let oldest = || self.queued(sig).min_by_key(|&(s, _)| s);
        let mut found = oldest()?;
        loop {
            let again = oldest()?;
            if again.0 != found.0 {
                found = again;
                continue;
            }
            let (s, q) = found;
            if q.state.compare_exchange(s, CLAIMED, Ordering::Acquire, Ordering::Relaxed).is_err() {
                found = oldest()?;
                continue;
            }
            let info = load_slot(&q.info);
            q.state.store(0, Ordering::Release);
            POOL_USED.fetch_sub(1, Ordering::Relaxed);
            uncount(1);
            return Some(info);
        }
    }

    /// Mark `bit` pending, counted if it was not.
    fn set_bit(&self, bit: u64) {
        if self.bits.fetch_or(bit, Ordering::Release) & bit == 0 {
            COUNT.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Mark `sig` pending. A standard signal already pending keeps the
    /// `siginfo` it was first raised with, as Linux drops a second instance
    /// of one (real-time signals, which Linux queues, keep the latest).
    /// The exception is an adopted process's `SIGCHLD`, which takes the
    /// place of its former parent's ([`crate::reaper::precedes`]): Linux
    /// sends it as the parent ends, before the parent's own. Async-signal-
    /// safe.
    pub fn post(&self, sig: u64, info: SigInfo) {
        if !(1..=signal::NSIG).contains(&sig) {
            return;
        }
        if sig == signal::SIGCHLD && crate::reaper::superseded(info.pid) {
            return;
        }
        let i = (sig - 1) as usize;
        let (state, slot) = (&self.state[i], &self.info[i]);
        // Queued behind the one pending: a real-time signal, and a POSIX
        // timer's of any number, as Linux queues each timer's own entry
        // (two timers of one standard signal each have theirs taken).
        let queues = sig >= signal::SIGRTMIN || info.code == signal::SI_TIMER;
        loop {
            match state.load(Ordering::SeqCst) {
                EMPTY => {
                    if state
                        .compare_exchange(EMPTY, WRITING, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                    {
                        // A signal queued before the slot was emptied, and
                        // not yet brought in by the take that emptied it
                        // ([`Pending::promote`]), comes first: this one
                        // waits behind it, or, standard and no timer's, is
                        // one with it.
                        match self.dequeue(sig) {
                            Some(older) => {
                                store_slot(slot, &older);
                                if queues && (info.code != signal::SI_USER || room(0)) {
                                    self.enqueue(sig, &info);
                                }
                            }
                            None => store_slot(slot, &info),
                        }
                        // The bit before the state: no take empties a slot
                        // whose bit is still to be set.
                        self.set_bit(1 << i);
                        state.store(FULL, Ordering::SeqCst);
                        return;
                    }
                }
                // Being taken, by another thread (a take blocks its own
                // thread's handlers), which finishes without waiting: this
                // one is pending after it.
                TAKING => std::hint::spin_loop(),
                // Pending, or being written by another post (perhaps one
                // this handler interrupted): a standard signal is one with
                // it, as Linux keeps one of each; the exceptions are a
                // timer's (queued, below) and an adopted process's
                // `SIGCHLD`, which takes the place of its former parent's.
                pending if !queues => {
                    let replaces =
                        || crate::reaper::precedes(info.pid, slot.pid.load(Ordering::SeqCst));
                    if !(sig == signal::SIGCHLD && pending == FULL && replaces()) {
                        return;
                    }
                    if state
                        .compare_exchange(FULL, WRITING, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                    {
                        // Still the one it replaces, now that it is claimed.
                        if replaces() {
                            store_slot(slot, &info);
                        }
                        state.store(FULL, Ordering::SeqCst);
                        return;
                    }
                }
                // A real-time signal, or a timer's, pending or being
                // written: this one waits behind it (a sender checked there
                // was room, [`may_queue`]). A `kill`'s, past
                // `RLIMIT_SIGPENDING`, is merged into the one pending, as
                // Linux merges it.
                _ => {
                    if (info.code != signal::SI_USER || room(0)) && self.enqueue(sig, &info) {
                        self.promote(sig);
                    }
                    return;
                }
            }
        }
    }

    /// [`Pending::dequeue`], for a real-time signal only.
    /// `sig` (real-time, or a timer's) was queued as the one pending of its
    /// number might have been taken, its slot emptied: the oldest queued
    /// takes the slot.
    /// Async-signal-safe.
    fn promote(&self, sig: u64) {
        let i = (sig - 1) as usize;
        let (state, slot) = (&self.state[i], &self.info[i]);
        loop {
            // Pending still, or a post or take is there (a take brings the
            // oldest queued in as it ends).
            if state.compare_exchange(EMPTY, WRITING, Ordering::SeqCst, Ordering::SeqCst).is_err() {
                return;
            }
            if let Some(next) = self.dequeue(sig) {
                store_slot(slot, &next);
                self.set_bit(1 << i);
                state.store(FULL, Ordering::SeqCst);
                return;
            }
            state.store(EMPTY, Ordering::SeqCst);
            // A post that queued one as the slot was claimed here, and
            // found it claimed, left it to this promotion: queued in one
            // order with the claims and this look, it is seen here, or its
            // own promotion finds the slot empty.
            if self.queued(sig).next().is_none() {
                return;
            }
        }
    }

    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn take(&self, sig: u64) -> Option<SigInfo> {
        let i = (sig - 1) as usize;
        let bit = 1 << i;
        let (state, slot) = (&self.state[i], &self.info[i]);
        if self.bits.load(Ordering::SeqCst) & bit == 0 {
            return None;
        }
        // No handler of this thread runs while the slot is claimed: a post
        // to it would wait for this take.
        let _blocked = crate::host::MaskGuard::block(&crate::host::full_sigset());
        // Not pending, or being written, or taken by another thread.
        if state.compare_exchange(FULL, TAKING, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return None;
        }
        let mut info = load_slot(slot);
        // The next queued (a real-time signal, or a timer's) takes its
        // place.
        let next = self.dequeue(sig);
        if let Some(next) = next {
            store_slot(slot, &next);
            state.store(FULL, Ordering::SeqCst);
        } else {
            self.bits.fetch_and(!bit, Ordering::SeqCst);
            state.store(EMPTY, Ordering::SeqCst);
            uncount(1);
            // One queued as the slot was emptied. Of a standard signal only
            // when a timer's is queued: a promotion holds the empty slot as
            // it looks, and a standard post that meets it is one with what
            // it takes for a signal being written. (A timer's queued after
            // this look promotes itself, as a real-time post does.)
            if sig >= signal::SIGRTMIN || self.queued(sig).next().is_some() {
                self.promote(sig);
            }
        }
        // A POSIX timer's signal: its overrun as it is taken.
        if info.code == fwe_abi::signal::SI_TIMER {
            info.uid = crate::posixtimer::delivered(info.pid);
        }
        Some(info)
    }

    fn bits(&self) -> u64 {
        self.bits.load(Ordering::Acquire)
    }

    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn clear(&self) {
        // Only what holds something is written: in a fork child each page
        // written is a copy of the parent's.
        if self.bits.load(Ordering::Acquire) != 0 {
            uncount(u64::from(self.bits.swap(0, Ordering::AcqRel).count_ones()));
        }
        // (In a fork child, a slot another thread of the parent held.)
        for state in &self.state {
            if state.load(Ordering::SeqCst) != EMPTY {
                state.store(EMPTY, Ordering::SeqCst);
            }
        }
        let me = self.id();
        for q in used_pool() {
            let s = q.state.load(Ordering::Acquire);
            if s > CLAIMED
                && q.owner.load(Ordering::Relaxed) == me
                && q.state.compare_exchange(s, 0, Ordering::AcqRel, Ordering::Relaxed).is_ok()
            {
                POOL_USED.fetch_sub(1, Ordering::Relaxed);
                uncount(1);
            }
        }
    }
}

impl Drop for Pending {
    /// A thread's set goes with the thread, and the signals queued in it.
    fn drop(&mut self) {
        self.clear();
    }
}

/// `n` signals pending are taken ([`room_freed`]). Async-signal-safe.
fn uncount(n: u64) {
    if n == 0 {
        return;
    }
    COUNT.fetch_sub(n, Ordering::SeqCst);
    room_freed();
}

/// Room under the limit was freed (a signal taken, a POSIX timer deleted):
/// if the wake handler left signals in the mailbox for want of it
/// ([`admits`]), it is woken to take them now. The wake goes to the
/// process, which the host gives a thread not blocking it: the calling
/// thread might block it (the POSIX timers' thread blocks every signal)
/// or be ending. After the room's change, in one order with the hold's
/// mark and look (`verify/tla/SignalHold.tla`). Async-signal-safe.
pub(crate) fn room_freed() {
    if HELD.swap(false, Ordering::SeqCst) {
        crate::host::kill_self(crate::host::WAKE_SIGNAL);
    }
}

fn store_slot(slot: &SigSlot, info: &SigInfo) {
    slot.code.store(info.code, Ordering::Relaxed);
    slot.pid.store(info.pid, Ordering::Relaxed);
    slot.uid.store(info.uid, Ordering::Relaxed);
    slot.status.store(info.status, Ordering::Relaxed);
    slot.value.store(info.value, Ordering::Relaxed);
    let (fd, band) = info.poll.unwrap_or((-1, 0));
    slot.poll_fd.store(fd, Ordering::Relaxed);
    slot.band.store(band, Ordering::Relaxed);
}

fn load_slot(slot: &SigSlot) -> SigInfo {
    SigInfo {
        code: slot.code.load(Ordering::Relaxed),
        pid: slot.pid.load(Ordering::Relaxed),
        uid: slot.uid.load(Ordering::Relaxed),
        status: slot.status.load(Ordering::Relaxed),
        value: slot.value.load(Ordering::Relaxed),
        poll: match slot.poll_fd.load(Ordering::Relaxed) {
            -1 => None,
            fd => Some((fd, slot.band.load(Ordering::Relaxed))),
        },
    }
}

impl Default for Pending {
    fn default() -> Self {
        Pending::new()
    }
}

/// Signals pending against the whole process that the host could not carry
/// (those with no host equivalent, such as the real-time signals).
static PROCESS: Pending = Pending::new();

struct Registered {
    tid: i32,
    /// It to every process.
    id: Tid,
    pending: Arc<Pending>,
    /// The host thread, or 0 while it is being created.
    host: libc::pthread_t,
    /// Its robust-futex list's head (`set_robust_list`).
    robust: u64,
    /// Its name ([`name`]).
    name: Option<Name>,
    /// Its scheduling policy and attributes (the main thread's are its
    /// process's, in its record: [`sched_of`]).
    sched: Sched,
}

/// Every live guest thread's pending set, by tid.
// fork: held across a fork by `thread::hold`.
static THREADS: Mutex<Vec<Registered>> = Mutex::new(Vec::new());

/// The guest's threads, by tid, the main thread's (the process's) first.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn tids() -> Vec<i32> {
    let me = tgid();
    let mut out = vec![me];
    let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    out.extend(threads.iter().map(|r| r.tid).filter(|&t| t != me));
    out
}

/// The guest's threads, by [`Tid`], the main thread's first.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn ids() -> Vec<Tid> {
    let main = Tid::main_of(crate::host::pid());
    let mut out = vec![main];
    let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    out.extend(threads.iter().map(|r| r.id).filter(|&t| t != main));
    out
}

/// How many guest threads the process has.
pub fn live_threads() -> usize {
    THREADS.lock().unwrap_or_else(|e| e.into_inner()).len().max(1)
}

const UNBLOCKABLE: u64 = (1 << (signal::SIGKILL - 1)) | (1 << (signal::SIGSTOP - 1));

/// The signal state every system call looks at, in one thread-local so
/// that a call looks it up once (each lookup is a call into the host's
/// dynamic linker).
struct Hot {
    mask: Cell<u64>,
    /// The mask `rt_sigsuspend` replaced, restored once the call ends.
    saved_mask: Cell<Option<u64>>,
    /// This thread's registered pending set (owned by [`THREADS`]).
    own: Cell<*const Pending>,
    /// A process signal landed here while this thread blocked it: the
    /// other threads are to be woken to take it ([`post_landed`]).
    wake_others: Cell<bool>,
    /// The thread is in a call a signal ends ([`InCall`]).
    calling: Cell<bool>,
}

thread_local! {
    static HOT: Hot = const {
        Hot {
            mask: Cell::new(0),
            saved_mask: Cell::new(None),
            own: Cell::new(std::ptr::null()),
            wake_others: Cell::new(false),
            calling: Cell::new(false),
        }
    };
    static ALTSTACK: Cell<Stack> = const {
        Cell::new(Stack { ss_sp: 0, ss_flags: signal::SS_DISABLE, _pad: 0, ss_size: 0 })
    };
}

/// This host thread starts another guest thread ([`crate::thread_reused`]):
/// its state is a new thread's.
pub(crate) fn thread_reused() {
    TID.with(|t| t.set(0));
    ID.with(|t| t.set(0));
    CLEAR_CHILD_TID.with(|c| c.set(0));
    ROBUST_LIST.with(|r| r.set((0, 0)));
    SLACK.with(|s| s.set((DEFAULT_SLACK, DEFAULT_SLACK)));
    HOT.with(|h| {
        h.mask.set(0);
        h.saved_mask.set(None);
        h.own.set(std::ptr::null());
        h.wake_others.set(false);
        h.calling.set(false);
    });
    ALTSTACK.with(|a| a.set(Stack { ss_sp: 0, ss_flags: signal::SS_DISABLE, _pad: 0, ss_size: 0 }));
}

/// After a system call: wake the other threads if a signal for them landed
/// here, and the calling thread's pending signals, mask and saved mask
/// (see [`save_mask`]), in one look.
pub fn after_call(sig: libc::c_int) -> (u64, u64, Option<u64>) {
    let (wake, own, mask, saved) =
        HOT.with(|h| (h.wake_others.replace(false), h.own.get(), h.mask.get(), h.saved_mask.get()));
    if wake {
        wake_others(sig);
    }
    (own_bits(own) | PROCESS.bits(), mask, saved)
}

/// The calling thread's pending signals and mask, in one look.
pub fn state() -> (u64, u64) {
    let (own, mask) = HOT.with(|h| (h.own.get(), h.mask.get()));
    (own_bits(own) | PROCESS.bits(), mask)
}

/// The bits pending in `own` (the process's set when it is null).
fn own_bits(own: *const Pending) -> u64 {
    if own.is_null() {
        PROCESS.bits()
    } else {
        // SAFETY: [ptr] the pointer is cleared before the registry drops its
        // Arc.
        unsafe { &*own }.bits()
    }
}

/// Run `f` holding the thread registry lock (see [`crate::fork_locked`]),
/// and before it the turn of the thread list's publishers, in the order
/// [`publish_tids`] takes them: a fork that took the registry first and
/// waited for the turn would wait for good on a publisher waiting for the
/// registry.
pub(crate) fn hold<R>(f: impl FnOnce() -> R) -> R {
    let _turn = PUBLISHED.lock().unwrap_or_else(|e| e.into_inner());
    let _g = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

/// Register the calling host thread as guest thread [`tid`], so signals can
/// be directed at it. Called when a guest thread starts.
pub fn register_current() {
    register_current_with(None);
}

/// [`register_current`], with the set `reused` if one is given.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn register_current_with(reused: Option<Arc<Pending>>) {
    let pending = register_with(NewThread { tid: tid(), id: id() }, reused);
    adopt(&pending);
    set_host_thread(&pending, crate::host::sys::pthread_self());
}

/// Register guest thread `tid` before its host thread exists, so a signal
/// sent to it the moment `clone` returns is kept for it. The new thread
/// [`adopt`]s the returned set; its creator calls [`set_host_thread`] once
/// the host thread exists.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn register(new: NewThread) -> Arc<Pending> {
    register_with(new, None)
}

/// [`register`], its pending set `reused` if one is given (empty).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn register_with(new: NewThread, reused: Option<Arc<Pending>>) -> Arc<Pending> {
    let tid = new.tid;
    let (name, sched) = if tid != tgid() { inherit(&new) } else { (None, Sched::default()) };
    let pending = reused.unwrap_or_else(|| Arc::new(Pending::new()));
    let entry =
        Registered { tid, id: new.id, pending: pending.clone(), host: 0, robust: 0, name, sched };
    let mut threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    threads.push(entry);
    if name.is_some() {
        publish_names(&threads);
    }
    drop(threads);
    directed_add(new.id, Arc::as_ptr(&pending));
    publish_tids();
    pending
}

/// [`register_with`], of thread `new` other than the main one: what it
/// takes of its creator's, the calling thread's. Its name and scheduling,
/// returned.
#[inline(never)]
fn inherit(new: &NewThread) -> (Option<Name>, Sched) {
    let s = slack();
    SLACK_HANDOFF.lock().unwrap_or_else(|e| e.into_inner()).push((new.tid, s));
    // Its filesystem view and namespaces are its creator's.
    crate::threadfs::started(new.tid);
    // Its creator's nice value, scheduling and name, as Linux's thread
    // inherits them (`sched_fork`'s reset on fork as well).
    let me = self::tid();
    let (sched, nice) = if me == tgid() {
        crate::procreg::sched_and_nice(crate::host::pid())
    } else {
        (sched_of(me).unwrap_or_default(), nice_of(me))
    };
    let (sched, nice) = crate::procreg::passed_on(sched, nice);
    set_thread_nice(new.id, nice);
    (name(), sched)
}

/// Thread `tid` of this process's scheduling policy and attributes: the
/// main thread's are the process's, in its record
/// ([`crate::procreg::sched`]), which other processes read and set. None
/// for a tid not of this process.
pub fn sched_of(tid: i32) -> Option<Sched> {
    if tid == tgid() {
        return Some(crate::procreg::sched(crate::host::pid()).unwrap_or_default());
    }
    let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    threads.iter().find(|r| r.tid == tid).map(|r| r.sched)
}

/// Change thread `tid` of this process's scheduling and nice value with
/// `f`, as [`crate::procreg::change_sched`] changes the process's (the
/// main thread's), and have the host schedule its host thread as its
/// policy asks ([`crate::host::set_thread_realtime`]). `ESRCH` for a tid
/// not of this process.
pub fn change_sched_of(
    tid: i32,
    f: impl FnOnce(&Sched, i32) -> Result<(Sched, i32), i32>,
) -> Result<(), i32> {
    if tid == tgid() {
        let mut realtime = None;
        crate::procreg::change_sched(crate::host::pid(), |cur, nice| {
            let r = f(cur, nice)?;
            realtime = Some((cur.realtime(), r.0.realtime()));
            Ok(r)
        })?;
        if let Some((was, now)) = realtime.filter(|&(was, now)| was || now) {
            let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(host) = host_of(&threads, tid) {
                host_realtime(tid, host, now, was);
            }
        }
        return Ok(());
    }
    let mut threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    let i = threads.iter().position(|r| r.tid == tid).ok_or(fwe_abi::errno::ESRCH)?;
    let r = &mut threads[i];
    let (new, nice) = f(&r.sched, thread_nice(r.id))?;
    let was = r.sched.realtime();
    r.sched = new;
    set_thread_nice(r.id, nice);
    if (was || new.realtime())
        && let Some(host) = host_of(&threads, tid)
    {
        host_realtime(tid, host, new.realtime(), was);
    }
    Ok(())
}

/// Guest thread `tid`'s host thread, the registry `threads` held: the
/// calling thread's own, or another's once it is recorded.
#[allow(clippy::unnecessary_cast)] // `pthread_t` is a pointer on macOS
fn host_of(threads: &[Registered], tid: i32) -> Option<libc::pthread_t> {
    if tid == self::tid() {
        return Some(crate::host::sys::pthread_self());
    }
    threads.iter().find(|r| r.tid == tid).map(|r| r.host).filter(|&h| h != 0 as libc::pthread_t)
}

/// Have the host schedule guest thread `tid`'s host thread `host` as
/// real-time work (`realtime`) or not ([`crate::host::set_thread_realtime`]),
/// it having been real-time if `was`; held alive by the caller (the
/// registry held, which a thread leaves before it ends). Noted in fwe's
/// trace.
#[inline(never)]
fn host_realtime(tid: i32, host: libc::pthread_t, realtime: bool, was: bool) {
    let r = crate::host::set_thread_realtime(host, realtime);
    if crate::trace::noting() {
        let how = if realtime { "real-time work" } else { "any other" };
        crate::trace::note(&match r {
            Ok(()) => format!("thread {tid}: the host schedules it as {how}"),
            Err(kr) => format!(
                "thread {tid}: the host refused to schedule it as {how} ({kr:#x}; real-time: {was})"
            ),
        });
    }
}

/// The calling thread, the one a fork child starts with: the host
/// schedules it as real-time work if `s` (the child's) asks it to, set
/// again rather than left to what the host's fork gives its thread.
#[inline(never)]
pub fn forked_sched(s: &Sched) {
    if s.realtime() {
        host_realtime(tid(), crate::host::sys::pthread_self(), true, false);
    }
}

/// Thread `tid` of this process's nice value: the main thread's is the
/// process's, in its record ([`crate::procreg::nice`]).
pub fn nice_of(tid: i32) -> i32 {
    if tid == tgid() {
        return crate::procreg::nice(crate::host::pid());
    }
    let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    threads.iter().find(|r| r.tid == tid).map_or(0, |r| thread_nice(r.id))
}

/// Set the nice value of thread `tid` of this process, other than the
/// main one: whether it is one.
pub fn set_nice_of(tid: i32, nice: i32) -> bool {
    let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    threads.iter().find(|r| r.tid == tid).map(|r| set_thread_nice(r.id, nice)).is_some()
}

/// Bytes of the process store's table of thread nice values
/// ([`crate::procstore::Area::ThreadNice`]): one for each thread id
/// [`shared_tid`] gives out.
pub(crate) const NICE_BYTES: usize = (TID_END - TID_FIRST) as usize;

/// The word of the nice-value table holding thread `t`'s (another than a
/// main thread, whose nice value is its process's), and its byte's shift
/// in it.
fn nice_slot(t: Tid) -> Option<(&'static std::sync::atomic::AtomicU64, u32)> {
    let i = usize::try_from(t.get().checked_sub(TID_FIRST)?).ok().filter(|&i| i < NICE_BYTES)?;
    let words = crate::procstore::area(crate::procstore::Area::ThreadNice);
    Some((&words[i / 8], (i % 8) as u32 * 8))
}

/// Thread `t`'s nice value, a thread of any process but its main one: in
/// the process store, so that a process sets another's thread's as Linux
/// lets it (`setpriority` of its tid) and each reads it.
pub fn thread_nice(t: Tid) -> i32 {
    nice_slot(t).map_or(0, |(w, shift)| i32::from((w.load(Ordering::Acquire) >> shift) as u8 as i8))
}

/// Thread `t` (as [`thread_nice`]) takes nice value `nice` (-20..19).
pub fn set_thread_nice(t: Tid, nice: i32) {
    let Some((w, shift)) = nice_slot(t) else { return };
    let byte = u64::from(nice.clamp(-20, 19) as i8 as u8) << shift;
    let mut v = w.load(Ordering::Acquire);
    while let Err(now) =
        w.compare_exchange_weak(v, v & !(0xff << shift) | byte, Ordering::AcqRel, Ordering::Acquire)
    {
        v = now;
    }
}

/// Make `pending` (from [`register`]) the calling thread's own set.
pub fn adopt(pending: &Arc<Pending>) {
    HOT.with(|h| {
        pending.blocked.store(h.mask.get(), Ordering::Relaxed);
        h.own.set(Arc::as_ptr(pending));
    });
    crate::threadfs::enter(tid());
}

/// Record the host thread of the registration owning `pending`. Does
/// nothing if that thread has already exited.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn set_host_thread(pending: &Arc<Pending>, host: libc::pthread_t) {
    let mut threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(r) = threads.iter_mut().find(|r| Arc::ptr_eq(&r.pending, pending)) {
        r.host = host;
        directed_host(r.id, host);
        // A real-time thread's host thread is scheduled so from its start
        // (one set while it was made, before it had one, too).
        if r.sched.realtime() {
            host_realtime(r.tid, host, true, false);
        }
    }
}

/// Drop the registration owning `pending` (a thread that never started).
pub fn unregister(pending: &Arc<Pending>) {
    let gone: Vec<(i32, Tid)> = {
        let mut t = THREADS.lock().unwrap_or_else(|e| e.into_inner());
        let gone =
            t.iter().filter(|r| Arc::ptr_eq(&r.pending, pending)).map(|r| (r.tid, r.id)).collect();
        let named = t.iter().any(|r| Arc::ptr_eq(&r.pending, pending) && r.name.is_some());
        t.retain(|r| !Arc::ptr_eq(&r.pending, pending));
        if named {
            publish_names(&t);
        }
        gone
    };
    for (tid, id) in gone {
        directed_remove(id);
        crate::threadfs::forget(tid);
    }
    publish_tids();
}

/// Forget the calling thread's registration as it exits.
pub fn unregister_current() {
    // Its process descriptors (`PIDFD_THREAD`) say it has ended.
    crate::pidfd::thread_gone(tid());
    drop_wait_pipe();
    let own = HOT.with(|h| h.own.replace(std::ptr::null()));
    directed_remove(id());
    let mut threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    let named = threads.iter().any(|r| Arc::as_ptr(&r.pending) == own && r.name.is_some());
    threads.retain(|r| Arc::as_ptr(&r.pending) != own);
    if named {
        publish_names(&threads);
    }
    drop(threads);
    publish_tids();
    if tid() != tgid() {
        publish_robust(id(), 0);
    }
}

/// As the process ends: its published threads go, and are written no
/// more.
pub fn process_ending() {
    use crate::procstore::{Kind, put_own};
    TIDS_ENDED.store(true, Ordering::SeqCst);
    // An ended process counts as one task until it is reaped.
    crate::procstore::set_own_threads(1);
    // Each cleared in the turn its publishers take, which look again
    // under it whether the process ends: two writers of one entry at once
    // could leave a reader a torn one, and a list published after this
    // would outlive the process.
    {
        let _turn = PUBLISHED.lock().unwrap_or_else(|e| e.into_inner());
        put_own(Kind::Threads, None);
    }
    {
        let _turn = ROBUST.lock().unwrap_or_else(|e| e.into_inner());
        put_own(Kind::Robust, None);
    }
    let _turn = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    put_own(Kind::ThreadNames, None);
}

// --- signals for a named thread, from a handler ------------------------------------
//
// A signal another process sends one thread of this one comes through the
// wake signal's handler ([`crate::signote`]), which MUST NOT take the
// registry's lock: each thread's pending set and host thread are also kept
// in a table it reads without one, an entry counting its readers so it is
// not taken away while one reads it.

const DIRECTED_SLOTS: usize = 4096;

struct Directed {
    /// The thread's [`Tid`] (0: a free slot; [`SLOT_TAKING`]: being filled in or
    /// let go, named by no reader).
    tid: AtomicI32,
    readers: AtomicU32,
    pending: std::sync::atomic::AtomicPtr<Pending>,
    host: std::sync::atomic::AtomicUsize,
}

static DIRECTED: [Directed; DIRECTED_SLOTS] = [const {
    Directed {
        tid: AtomicI32::new(0),
        readers: AtomicU32::new(0),
        pending: std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()),
        host: std::sync::atomic::AtomicUsize::new(0),
    }
}; DIRECTED_SLOTS];

/// How many of [`DIRECTED`]'s slots were ever taken: every slot from here
/// on was never written, so a fork child's reset reads none of their pages
/// (each would be a fault). Raised before a slot is taken.
static DIRECTED_HIGH: AtomicUsize = AtomicUsize::new(0);

/// A [`Directed`] slot's thread while it is filled in or let go.
const SLOT_TAKING: i32 = -1;

/// The slots of [`DIRECTED`] ever taken. Async-signal-safe.
fn directed() -> &'static [Directed] {
    &DIRECTED[..DIRECTED_HIGH.load(Ordering::Acquire)]
}

/// Fill in a free slot for thread `t`: taken first ([`SLOT_TAKING`]), so no
/// other thread fills in the same one, and named last, so no reader finds
/// it half filled in.
fn directed_add(t: Tid, pending: *const Pending) {
    let tid = t.get();
    for (i, d) in DIRECTED.iter().enumerate() {
        if d.tid.load(Ordering::Acquire) != 0 {
            continue;
        }
        // Raised before it is taken: a fork child resets every slot below.
        DIRECTED_HIGH.fetch_max(i + 1, Ordering::AcqRel);
        if d.tid.compare_exchange(0, SLOT_TAKING, Ordering::AcqRel, Ordering::Acquire).is_err() {
            continue;
        }
        d.pending.store(pending as *mut Pending, Ordering::Release);
        d.host.store(0, Ordering::Release);
        d.tid.store(tid, Ordering::Release);
        return;
    }
}

#[allow(clippy::unnecessary_cast)] // `pthread_t` is a pointer on macOS
fn directed_host(t: Tid, host: libc::pthread_t) {
    let tid = t.get();
    if let Some(d) = directed().iter().find(|d| d.tid.load(Ordering::Acquire) == tid) {
        d.host.store(host as usize, Ordering::Release);
    }
}

/// Let thread `t`'s slot go: named by no reader first ([`SLOT_TAKING`]), then
/// emptied once no handler reads it, then free for another thread.
fn directed_remove(t: Tid) {
    let tid = t.get();
    if let Some(d) = directed().iter().find(|d| d.tid.load(Ordering::Acquire) == tid) {
        d.tid.store(SLOT_TAKING, Ordering::Release);
        // Until no handler reads it.
        while d.readers.load(Ordering::Acquire) != 0 {
            std::hint::spin_loop();
        }
        d.pending.store(std::ptr::null_mut(), Ordering::Release);
        d.host.store(0, Ordering::Release);
        d.tid.store(0, Ordering::Release);
    }
}

/// This process's threads' signal sets, as another process's `status` of
/// them shows them: `each` given each thread's [`Tid`] number, its
/// pending set and its mask as it last set it. Async-signal-safe (as
/// `each` is): it reads the table [`post_directed`] does, as it does.
pub fn signal_sets(mut each: impl FnMut(i32, u64, u64)) {
    for d in directed() {
        let tid = d.tid.load(Ordering::Acquire);
        if tid == 0 || tid == SLOT_TAKING {
            continue;
        }
        d.readers.fetch_add(1, Ordering::AcqRel);
        let p = d.pending.load(Ordering::Acquire);
        if d.tid.load(Ordering::Acquire) == tid && !p.is_null() {
            // SAFETY: [ptr] the set lives while its entry names it, and the
            // entry is not taken away while a reader is counted.
            let p = unsafe { &*p };
            each(tid, p.bits(), p.blocked.load(Ordering::Relaxed));
        }
        d.readers.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Post `sig` for thread `t` of this process and wake it: whether it was
/// there. Async-signal-safe.
#[allow(clippy::unnecessary_cast)] // `pthread_t` is a pointer on macOS
pub fn post_directed(t: Tid, sig: u64, info: SigInfo) -> bool {
    let tid = t.get();
    for d in directed() {
        if d.tid.load(Ordering::Acquire) != tid {
            continue;
        }
        d.readers.fetch_add(1, Ordering::AcqRel);
        crate::inject::point();
        let p = d.pending.load(Ordering::Acquire);
        let ok = d.tid.load(Ordering::Acquire) == tid && !p.is_null();
        if ok {
            // SAFETY: [ptr] the set lives while its entry names it, and the
            // entry is not taken away while a reader is counted.
            unsafe { (*p).post(sig, info) };
            let host = d.host.load(Ordering::Acquire);
            if host != 0 && host != crate::host::sys::pthread_self() as usize {
                // SAFETY: [ffi] a registered thread, live while its entry is.
                unsafe { libc::pthread_kill(host as libc::pthread_t, crate::host::WAKE_SIGNAL) };
            }
        }
        d.readers.fetch_sub(1, Ordering::AcqRel);
        return ok;
    }
    false
}

fn with_own<R>(f: impl FnOnce(&Pending) -> R) -> R {
    let p = HOT.with(|h| h.own.get());
    if p.is_null() {
        f(&PROCESS)
    } else {
        // SAFETY: [ptr] the pointer is cleared before the registry drops its
        // Arc.
        f(unsafe { &*p })
    }
}

/// Record `sig` as pending against the calling thread. Async-signal-safe:
/// the backend calls it from its host signal handler.
pub fn post_self(sig: u64, info: SigInfo) {
    with_own(|p| p.post(sig, info));
}

/// Record a signal the host delivered to the calling thread, with its
/// sender. A signal this thread accepts is its own. One it blocks is the
/// process's, as Linux keeps a process signal for a thread that accepts it:
/// the other threads are woken to take it by [`wake_others_if_asked`],
/// where no lock is held. `SIGPIPE` and `SIGXFSZ` are the exception: the
/// host directs them at the thread whose write caused them, as Linux does.
/// (A `tgkill` from another thread is posted to this one directly, not
/// through here.) Async-signal-safe: the backend's host signal handler
/// calls it.
pub fn post_landed(sig: u64, info: SigInfo) {
    use fwe_abi::wait::{CLD_DUMPED, CLD_EXITED, CLD_KILLED};
    // A child changed: the threads in `wait` look again, whichever thread
    // this signal came to, as Linux's `wait` wakes on the change itself.
    if sig == signal::SIGCHLD {
        crate::reaper::wake_waiters();
    }
    // A child's end that Linux tells with its own exit signal (or none).
    let sig = match sig {
        signal::SIGCHLD if matches!(info.code, CLD_EXITED | CLD_KILLED | CLD_DUMPED) => {
            let note = |told: i64| {
                crate::trace::note_raw(&[
                    ("a child's end landed: pid ", i64::from(info.pid)),
                    (", told with ", told),
                    (" (-1: given by its wait), on thread ", i64::from(tid())),
                ]);
            };
            if crate::reaper::child_signal_landed(info.pid) {
                // Given already, by the `wait` that reaped it.
                note(-1);
                return;
            }
            let told = match crate::reaper::exit_signal(info.pid) {
                Some(None) => 0,
                Some(Some(s)) => s.get(),
                None => sig,
            };
            note(told as i64);
            if told == 0 {
                return;
            }
            told
        }
        _ => sig,
    };
    let unblocked = (1..=signal::NSIG).contains(&sig) && mask() & (1 << (sig - 1)) == 0;
    if unblocked && crate::signal::ignored() & (1 << (sig - 1)) != 0 {
        // Ignored, and not held: gone, as Linux drops it.
        return;
    }
    let own = matches!(sig, signal::SIGPIPE | signal::SIGXFSZ);
    if own || (1..=signal::NSIG).contains(&sig) && mask() & (1 << (sig - 1)) == 0 {
        post_self(sig, info);
    } else {
        PROCESS.post(sig, info);
        HOT.with(|h| h.wake_others.set(true));
    }
}

/// Wake the other threads if a process signal landed on this one while it
/// blocked it ([`post_landed`]). Takes the thread registry lock: called
/// where this thread holds none of fwe's locks.
pub fn wake_others_if_asked(sig: libc::c_int) {
    if HOT.with(|h| h.wake_others.replace(false)) {
        wake_others(sig);
    }
}

/// Drop `sig` if it is pending for the process. Async-signal-safe.
pub fn discard_process(sig: u64) {
    let _ = PROCESS.take(sig);
}

/// Record `sig` as pending against the process; any thread that does not
/// block it takes it at its next system call.
pub fn post_process(sig: u64, info: SigInfo) {
    PROCESS.post(sig, info);
}

/// A guest's `SIGKILL` for this process (the backend's relay of it,
/// [`crate::host::KILL_RELAY`]): pending for the process, whose first
/// thread to come to it ends it, the others woken to come to it as this
/// one next delivers ([`wake_others_if_asked`]), as Linux's `SIGKILL`
/// reaches every thread. A stop of fwe's this process is in is woken to
/// see it: the relay can land on another thread after the stop looked for
/// it on the host, and before this posts it (verify/tla/StopKill.tla,
/// `NudgeOnPost`). Async-signal-safe.
pub fn post_kill(info: SigInfo) {
    PROCESS.post(signal::SIGKILL, info);
    HOT.with(|h| h.wake_others.set(true));
    crate::signote::nudge_stopped(crate::host::pid_now());
    crate::trace::note_raw(&[("SIGKILL pending for the process, from ", i64::from(info.pid))]);
}

/// From a thread of fwe's own (the reaper's watcher, the parent-death
/// watcher): [`post_process`], and every guest thread woken. A wake sent
/// to the process would reach one thread the host picks, which might block
/// `sig` and wait on, leaving the one that takes it asleep.
pub fn post_process_waking(sig: u64, info: SigInfo) {
    if sig == signal::SIGCHLD && crate::trace::file().is_some() {
        crate::trace::note_to_file(&format!(
            "signal: SIGCHLD from {} posted (pending {:#x})",
            info.pid,
            PROCESS.bits()
        ));
    }
    post_process(sig, info);
    wake_others(crate::host::WAKE_SIGNAL);
}

/// Record `sig` as pending against thread `tid` of this process. Returns
/// the host thread to wake, or `None` if there is no such thread.
pub fn post_thread(tid: i32, sig: u64, info: SigInfo) -> Option<libc::pthread_t> {
    let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    let r = threads.iter().find(|r| r.tid == tid)?;
    r.pending.post(sig, info);
    Some(r.host)
}

/// Send host signal `sig` to this thread: taken as it unblocks it.
/// Async-signal-safe.
pub fn wake_self(sig: libc::c_int) {
    // SAFETY: [ffi] this thread, live.
    unsafe { libc::pthread_kill(libc::pthread_self(), sig) };
}

/// Send host signal `sig` to every other registered thread, to interrupt
/// what it is waiting in.
pub fn wake_others(sig: libc::c_int) {
    let me = tid();
    let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    for r in threads.iter().filter(|r| r.tid != me && r.host != 0) {
        // SAFETY: [ffi] a registered thread is live until it unregisters, which
        // needs this lock.
        unsafe { libc::pthread_kill(r.host, sig) };
    }
}

/// The host thread running guest thread `tid` of this process: `Some(0)`
/// while it is still being created.
pub fn host_thread(tid: i32) -> Option<libc::pthread_t> {
    let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    threads.iter().find(|r| r.tid == tid).map(|r| r.host)
}

/// Guest thread `tid`'s CPU time (user, system, in nanoseconds) and state
/// letter, as the host reports its thread ([`crate::host::HeldThread`]):
/// held while the thread is registered (one that ends unregisters first),
/// asked with the record let go. A thread waiting for the record (its
/// `clone` naming the thread it made, say) would otherwise wait for this
/// look, and the host show it waiting. The calling thread's own too.
///
/// A host wait is the guest's (`S`) only where the thread was in one call
/// a signal ends ([`InCall`]), doing none of fwe's own work
/// ([`own_busy_enter`]), all through the look: its marks are read before
/// and after the host's state. Any other is fwe's own work (a
/// lock, a `clone` waiting for the thread it made to start), which shows
/// it running, as Linux shows a thread doing its kernel's work: a program
/// waiting for a thread to sleep in a call (to interrupt it there) would
/// otherwise take fwe's wait on its way to the call for it.
pub fn host_state(tid: i32) -> Option<(u64, u64, u8)> {
    if tid == self::tid() {
        return crate::host::own_thread_state();
    }
    let (held, pending) = {
        let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
        let r = threads.iter().find(|r| r.tid == tid)?;
        if r.host == 0 as libc::pthread_t {
            return None;
        }
        // SAFETY: [ffi] a registered thread's host thread is live.
        (unsafe { crate::host::HeldThread::hold(r.host) }?, r.pending.clone())
    };
    let before = pending.calls.load(Ordering::SeqCst);
    let busy = pending.busy.load(Ordering::SeqCst);
    let (user, system, state) = held.state()?;
    let after = pending.calls.load(Ordering::SeqCst);
    // (fwe's work begun or ended meanwhile moves `calls` on.)
    let in_call = before == after && before % 2 == 1 && busy == 0;
    Some((user, system, if state == b'S' && !in_call { b'R' } else { state }))
}

/// The calling thread begins fwe's own work ([`crate::procstore::Busy`]):
/// a host wait of its until [`own_busy_leave`] is fwe's, which `/proc`
/// shows running, in a call too ([`host_state`]). Its registered set, for
/// [`own_busy_leave`] (null for a thread of fwe's own).
pub(crate) fn own_busy_enter() -> *const Pending {
    // (None once the thread's own state is gone, as it ends.)
    let own = HOT.try_with(|h| h.own.get()).unwrap_or(std::ptr::null());
    if !own.is_null() {
        // SAFETY: [ptr] the pointer is cleared before the registry drops its
        // Arc.
        let p = unsafe { &*own };
        p.busy.fetch_add(1, Ordering::SeqCst);
        p.calls.fetch_add(2, Ordering::SeqCst);
    }
    own
}

/// The calling thread's fwe work that [`own_busy_enter`] began (`own`, as
/// it returned) ends.
pub(crate) fn own_busy_leave(own: *const Pending) {
    let _ = HOT.try_with(|h| {
        if !own.is_null() && h.own.get() == own {
            // SAFETY: [ptr] still the thread's registered set: the pointer is
            // cleared before the registry drops its Arc.
            let p = unsafe { &*own };
            p.busy.fetch_sub(1, Ordering::SeqCst);
            p.calls.fetch_add(2, Ordering::SeqCst);
        }
    });
}

/// While one lives, the calling thread is in a call of the guest's that a
/// signal ends (one that can block, a wait): a host wait then is the
/// guest's, which `/proc` shows asleep ([`host_state`],
/// [`crate::procstore::call_enter`]). Calls in it make no more of one.
/// The mark is its thread's (neither `Send` nor `Sync`).
pub struct InCall {
    own: *const Pending,
    outer: bool,
}

impl InCall {
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub fn begin() -> InCall {
        let (own, outer) = HOT.with(|h| (h.own.get(), !h.calling.replace(true)));
        if outer {
            if !own.is_null() {
                // SAFETY: [ptr] the pointer is cleared before the registry
                // drops its Arc.
                unsafe { &*own }.calls.fetch_add(1, Ordering::SeqCst);
            }
            crate::procstore::call_enter();
        }
        InCall { own, outer }
    }
}

impl Drop for InCall {
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn drop(&mut self) {
        if !self.outer {
            return;
        }
        crate::procstore::call_leave();
        HOT.with(|h| {
            h.calling.set(false);
            if !self.own.is_null() && h.own.get() == self.own {
                // SAFETY: [ptr] still the thread's registered set: the pointer
                // is cleared before the registry drops its Arc.
                unsafe { &*self.own }.calls.fetch_add(1, Ordering::SeqCst);
            }
        });
    }
}

/// Whether one more signal can be queued with `extra` more already on
/// their way: fewer are pending in the process, with its POSIX timers'
/// (each holds one, as Linux allocates it), than `RLIMIT_SIGPENDING`
/// allows and the pool holds. Linux counts those of the user's processes;
/// those of this process are counted here. Async-signal-safe.
fn room(extra: u64) -> bool {
    let used = COUNT.load(Ordering::SeqCst) + crate::posixtimer::count() as u64 + extra;
    used < crate::rlimits::sigpending()
        && POOL_USED.load(Ordering::SeqCst) + extra < QUEUE_MAX as u64
}

/// The signals pending and queued, as `status`'s `SigQ` counts them:
/// those held against `RLIMIT_SIGPENDING` ([`room`]'s: each pending and
/// each queued in the process's sets, and a signal for each POSIX timer,
/// which Linux allocates as it makes one), and those the host holds
/// pending for the process or the calling thread (a relayed signal the
/// guest blocks) that no set of fwe's holds. Async-signal-safe.
pub fn queued() -> u64 {
    let host = crate::host::pending_signals() & !pending();
    COUNT.load(Ordering::SeqCst) + crate::posixtimer::count() as u64 + u64::from(host.count_ones())
}

/// Whether signal `sig` sent with `si_code` `code` can be queued: Linux
/// refuses a real-time one (`EAGAIN`) past `RLIMIT_SIGPENDING`, unless a
/// `kill` sent it (`SI_USER`), which is merged into the one pending
/// instead; a standard signal is always taken, one of each number.
pub fn may_queue(sig: u64, code: i32) -> bool {
    sig < signal::SIGRTMIN || code == signal::SI_USER || room(0)
}

/// Whether a POSIX timer can be made: it holds a signal of the limit's
/// from the start, as Linux allocates it then.
pub fn may_add_timer() -> bool {
    room(0)
}

/// In the wake handler, for signal `sig` with `code` another process
/// queued in the mailbox, `taken` taken in this drain already, `holding`
/// whether the drain holds one already: whether it can be taken now
/// ([`may_queue`]). One that cannot stays in the mailbox, and is taken
/// once room is freed ([`room_freed`]): the sender found room in the
/// mailbox, so it is not lost. The hold is marked before the look for
/// room: room freed after the look finds the mark and wakes the handler,
/// where a mark after the look could follow a take that found none, and
/// the signal wait for good (`verify/tla/SignalHold.tla`). A look that
/// finds room clears the mark again unless the drain holds another (each
/// drain looks at every signal queued): room freed in between brings only
/// a wake that finds nothing held. Async-signal-safe.
pub fn admits(sig: u64, code: i32, taken: u64, holding: bool) -> bool {
    if sig < signal::SIGRTMIN || code == signal::SI_USER {
        return true;
    }
    HELD.store(true, Ordering::SeqCst);
    if !room(taken) {
        return false;
    }
    if !holding {
        HELD.store(false, Ordering::SeqCst);
    }
    true
}

/// Signals pending against the calling thread or the process.
pub fn pending() -> u64 {
    with_own(Pending::bits) | PROCESS.bits()
}

/// Take pending signal `sig`, preferring the thread's own over the
/// process's.
pub fn take_pending(sig: u64) -> Option<SigInfo> {
    with_own(|p| p.take(sig)).or_else(|| PROCESS.take(sig))
}

/// Signals that are pending and not blocked by the calling thread.
pub fn deliverable() -> u64 {
    pending() & !mask()
}

/// Whether a wait for the guest ends (`EINTR`): a signal it takes is
/// pending, one whose delivery does something
/// ([`crate::signal::without_effect`]: an ignored one would end the wait
/// only for the call to run again, its timeout counted anew), or the
/// process is moving into a fresh fwe, where the call, which no handler
/// interrupted, runs again ([`crate::moving`]).
pub fn wait_ends() -> bool {
    deliverable() & !crate::signal::without_effect() != 0 || crate::moving::requested()
}

/// The signals of a fault or of seccomp, raised by the instruction the
/// thread stopped at: Linux's `SYNCHRONOUS_MASK`.
const SYNCHRONOUS: u64 = 1 << (signal::SIGSEGV - 1)
    | 1 << (signal::SIGBUS - 1)
    | 1 << (signal::SIGILL - 1)
    | 1 << (signal::SIGTRAP - 1)
    | 1 << (signal::SIGFPE - 1)
    | 1 << (signal::SIGSYS - 1);

/// Of the signals in `set`, the one Linux's `next_signal` takes first: a
/// synchronous one before any other, so that a handler sees the
/// registers of the instruction that raised it (a trapped system call's,
/// say, before a `SIGCHLD` handler takes them as they stand), and the
/// lowest numbered of those. 0 for an empty set.
pub fn first_of(set: u64) -> u64 {
    let s = if set & SYNCHRONOUS != 0 { set & SYNCHRONOUS } else { set };
    if s == 0 { 0 } else { u64::from(s.trailing_zeros()) + 1 }
}

/// The pending signal of those in `want` that Linux's `dequeue_signal`
/// takes next: the thread's own before the process's, each set by
/// [`first_of`]; [`take_pending`] takes it from the same set. 0 if none.
pub fn next_pending(want: u64) -> u64 {
    let own = with_own(Pending::bits) & want;
    first_of(if own != 0 { own } else { PROCESS.bits() & want })
}

/// The calling thread's blocked-signal mask.
pub fn mask() -> u64 {
    HOT.with(|h| h.mask.get())
}

/// Replace the calling thread's mask; `SIGKILL` and `SIGSTOP` cannot be
/// blocked.
pub fn set_mask(mask: u64) {
    HOT.with(|h| {
        let mask = mask & !UNBLOCKABLE;
        h.mask.set(mask);
        let own = h.own.get();
        if !own.is_null() {
            // SAFETY: [ptr] the pointer is cleared before the registry drops
            // its Arc.
            unsafe { &*own }.blocked.store(mask, Ordering::Relaxed);
        }
    });
}

/// Thread `tid` of this process's pending set and mask, as its `status`
/// shows them (`SigPnd`, `SigBlk`): the calling thread's own, or another
/// registered thread's as it last set its mask. None for no such thread.
pub fn signals_of(tid: i32) -> Option<(u64, u64)> {
    if tid == self::tid() {
        // A thread with no set of its own has no signals of its own: what
        // [`with_own`] gives it then is the process's.
        let own = HOT.with(|h| h.own.get());
        // SAFETY: [ptr] the pointer is cleared before the registry drops its
        // Arc.
        let bits = if own.is_null() { 0 } else { unsafe { &*own }.bits() };
        return Some((bits, mask()));
    }
    let threads = THREADS.lock().unwrap_or_else(|e| e.into_inner());
    threads
        .iter()
        .find(|r| r.tid == tid)
        .map(|r| (r.pending.bits(), r.pending.blocked.load(Ordering::Relaxed)))
}

/// Signals pending against the process as a whole (`ShdPnd`), those the
/// host holds for it among them.
pub fn shared_pending() -> u64 {
    PROCESS.bits() | crate::host::pending_signals()
}

/// Remember the mask to restore when `rt_sigsuspend` ends.
pub fn save_mask(mask: u64) {
    HOT.with(|h| h.saved_mask.set(Some(mask)));
}

/// The mask saved by `rt_sigsuspend`, if the call is still in progress.
pub fn take_saved_mask() -> Option<u64> {
    HOT.with(|h| h.saved_mask.take())
}

/// A thread's own state, which it keeps as its process moves into a fresh
/// fwe ([`crate::moving`]).
pub struct OwnState {
    pub tid: i32,
    /// Its [`Tid`]'s number; 0 for a main thread.
    pub id: i32,
    pub clear_child_tid: u64,
    /// Its robust list: head and length.
    pub robust: (u64, u64),
    /// Its timer slack and the default it returns to (a main thread's is
    /// its process's record's).
    pub slack: (u64, u64),
    pub mask: u64,
    /// The mask `rt_sigsuspend` put aside, while the call is under way.
    pub saved_mask: Option<u64>,
    pub altstack: Stack,
}

/// The calling thread's [`OwnState`].
pub fn own_state() -> OwnState {
    OwnState {
        tid: tid(),
        id: ID.with(Cell::get),
        clear_child_tid: clear_child_tid(),
        robust: ROBUST_LIST.with(Cell::get),
        slack: SLACK.with(Cell::get),
        mask: mask(),
        saved_mask: HOT.with(|h| h.saved_mask.get()),
        altstack: altstack(),
    }
}

/// Every signal pending for the calling thread alone, taken.
pub fn take_own_pending() -> Vec<(u64, SigInfo)> {
    let own = HOT.with(|h| h.own.get());
    if own.is_null() {
        return Vec::new();
    }
    // SAFETY: [ptr] the pointer is cleared before the registry drops its Arc.
    drain(unsafe { &*own })
}

/// Post `sig` for the calling thread alone.
pub fn post_own(sig: u64, info: SigInfo) {
    with_own(|p| p.post(sig, info));
}

/// Every signal pending for the whole process, taken.
pub fn take_process_pending() -> Vec<(u64, SigInfo)> {
    drain(&PROCESS)
}

fn drain(p: &Pending) -> Vec<(u64, SigInfo)> {
    let mut out = Vec::new();
    for s in 1..=signal::NSIG {
        while let Some(i) = p.take(s) {
            out.push((s, i));
        }
    }
    out
}

/// The calling host thread becomes the thread `s` describes, its signals
/// `pending` pending for it: a thread of a process that moved into this
/// fwe ([`crate::moving`]). A main thread's numbers are set already
/// ([`init_main`]); another's are taken here and it registers.
pub fn take_own_state(s: &OwnState, pending: &[(u64, SigInfo)]) {
    if s.tid != tgid() {
        let id = Tid::new(s.id).unwrap_or_else(|| Tid::main_of(crate::host::pid()));
        set_tid(NewThread { tid: s.tid, id });
        register_current();
        SLACK.with(|c| c.set(s.slack));
    }
    set_clear_child_tid(s.clear_child_tid);
    if s.robust.0 != 0 {
        set_robust_list(s.robust.0, s.robust.1);
    }
    set_mask(s.mask);
    HOT.with(|h| h.saved_mask.set(s.saved_mask));
    set_altstack(s.altstack);
    for &(sig, info) in pending {
        with_own(|p| p.post(sig, info));
    }
}

/// The calling thread's alternate signal stack.
pub fn altstack() -> Stack {
    ALTSTACK.with(Cell::get)
}

pub fn set_altstack(stack: Stack) {
    ALTSTACK.with(|a| a.set(stack));
}

/// Held by every unit test that touches the process's pending signals or
/// signal queues, which all of a test process's threads share.
#[cfg(test)]
pub(crate) fn signals_held() -> std::sync::MutexGuard<'static, ()> {
    static HELD: std::sync::Mutex<()> = std::sync::Mutex::new(());
    HELD.lock().unwrap_or_else(|e| e.into_inner())
}

/// This module's locks a fork holds ([`crate::forklock`]): threads take
/// them outside the kernel lock, and a fork child takes them.
pub(crate) fn fork_locks() -> Vec<&'static dyn crate::forklock::ForkLock> {
    vec![&SLACK_HANDOFF]
}
#[cfg(test)]
mod tests {
    use super::*;

    /// A fault's or seccomp's signal is taken before others, the lowest
    /// numbered first within each kind, as Linux's `next_signal`.
    #[test]
    fn a_synchronous_signal_is_taken_first() {
        let b = |sig: u64| 1u64 << (sig - 1);
        assert_eq!(first_of(b(signal::SIGCHLD) | b(signal::SIGSYS)), signal::SIGSYS);
        assert_eq!(first_of(b(signal::SIGSYS) | b(signal::SIGSEGV)), signal::SIGSEGV);
        assert_eq!(first_of(b(signal::SIGUSR1) | b(signal::SIGCHLD)), signal::SIGUSR1);
        assert_eq!(first_of(b(signal::SIGRTMIN) | b(signal::SIGTRAP)), signal::SIGTRAP);
        assert_eq!(first_of(0), 0);
    }

    /// A wake written between waits (a signal handled after the last
    /// wait's host wait returned) is spent before the next wait looks; one
    /// written after that stays for the wait.
    #[test]
    fn a_wake_between_waits_is_spent_and_one_after_stays() {
        // On a thread of its own, whose wake pipe goes as it ends.
        std::thread::spawn(|| {
            let (wake, _) = wait_pipe().expect("a wake pipe");
            let read_one = || {
                let mut b = [0u8; 1];
                // SAFETY: [ffi] the thread's own non-blocking pipe, a buffer of
                // one.
                unsafe { libc::read(wake, b.as_mut_ptr().cast(), 1) }
            };
            poke_wait();
            spend_stale_wakes();
            assert_eq!(read_one(), -1, "the wake written before is spent");
            spend_stale_wakes();
            poke_wait();
            assert_eq!(read_one(), 1, "the wake written after stays");
            drop_wait_pipe();
        })
        .join()
        .expect("the thread ran");
    }

    /// A thread's number is no host process's (macOS's pids end at
    /// 99999), and no two are given out alike.
    #[test]
    fn thread_ids_never_name_a_host_process() {
        let (a, b) = (alloc_tid(), alloc_tid());
        for t in [a, b] {
            assert!((TID_FIRST..TID_END).contains(&t.id.get()), "{t:?}");
            // Outside a pid namespace, its id is its thread id.
            assert_eq!(t.tid, t.id.get());
        }
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn pending_is_per_thread_and_carries_info() {
        let _held = crate::thread::signals_held();
        register_current();
        let info = SigInfo { code: -6, pid: 7, uid: 8, status: 0, value: 9, poll: None };
        post_self(signal::SIGUSR1, info);
        assert_eq!(pending() & (1 << (signal::SIGUSR1 - 1)), 1 << (signal::SIGUSR1 - 1));
        // Another thread does not see it.
        let other = std::thread::spawn(|| {
            register_current();
            let seen = pending() & (1 << (signal::SIGUSR1 - 1));
            unregister_current();
            seen
        })
        .join()
        .unwrap();
        assert_eq!(other, 0);
        assert_eq!(take_pending(signal::SIGUSR1), Some(info));
        assert_eq!(take_pending(signal::SIGUSR1), None);
        unregister_current();
    }

    #[test]
    fn mask_never_blocks_kill_or_stop() {
        set_mask(u64::MAX);
        assert_eq!(mask() & UNBLOCKABLE, 0);
        set_mask(0);
    }

    /// A set queues as many real-time signals as the process's pool
    /// holds, not a fixed few, and a set that goes frees what it queued.
    #[test]
    fn real_time_signals_queue_past_a_few() {
        let rt = signal::SIGRTMIN + 2;
        let p = Pending::new();
        for v in 0..300 {
            p.post(rt, valued(v));
        }
        let taken: Vec<u64> = std::iter::from_fn(|| p.take(rt)).map(|i| i.value).collect();
        assert_eq!(taken, (0..300).collect::<Vec<_>>());
        let q = Arc::new(Pending::new());
        for v in 0..10 {
            q.post(rt, valued(v));
        }
        let mine = |id: usize| {
            POOL.iter()
                .filter(|e| e.state.load(Ordering::Acquire) > CLAIMED)
                .filter(|e| e.owner.load(Ordering::Relaxed) == id)
                .count()
        };
        let id = q.id();
        assert_eq!(mine(id), 9);
        drop(q);
        assert_eq!(mine(id), 0);
    }

    fn valued(value: u64) -> SigInfo {
        SigInfo { code: signal::SI_QUEUE, value, ..SigInfo::default() }
    }

    /// Two POSIX timers' signals of one standard number are each taken,
    /// with its own `siginfo`, as Linux queues each timer's entry; another
    /// sender's is one with the one pending.
    #[test]
    fn timers_of_one_standard_signal_are_each_taken() {
        let _held = signals_held();
        let p = Pending::new();
        let timer = |value: u64| SigInfo {
            code: signal::SI_TIMER,
            pid: 1000 + value as i32,
            value,
            ..SigInfo::default()
        };
        p.post(signal::SIGALRM, timer(1));
        p.post(signal::SIGALRM, timer(2));
        p.post(signal::SIGALRM, SigInfo { code: signal::SI_USER, ..SigInfo::default() });
        let taken: Vec<u64> =
            std::iter::from_fn(|| p.take(signal::SIGALRM)).map(|i| i.value).collect();
        assert_eq!(taken, [1, 2]);
    }

    /// Real-time signals queue, each with its own `siginfo`, oldest first;
    /// a standard one pending keeps its first.
    #[test]
    fn real_time_signals_queue() {
        let p = Pending::new();
        let rt = signal::SIGRTMIN + 1;
        for v in 1..=3 {
            p.post(rt, valued(v));
        }
        p.post(signal::SIGUSR1, valued(7));
        p.post(signal::SIGUSR1, valued(8));
        let taken: Vec<u64> = std::iter::from_fn(|| p.take(rt)).map(|i| i.value).collect();
        assert_eq!(taken, [1, 2, 3]);
        assert_eq!(p.bits() & (1 << (rt - 1)), 0);
        assert_eq!(p.take(signal::SIGUSR1).map(|i| i.value), Some(7));
        assert!(p.take(signal::SIGUSR1).is_none());
        p.post(rt, valued(9));
        p.post(rt, valued(10));
        p.clear();
        assert!(p.take(rt).is_none());
    }

    /// Threads taking from one set (the process's, which every thread
    /// takes from) while another posts: each signal posted is taken once,
    /// with its own `siginfo`, whatever the posts and takes interleave.
    #[test]
    fn concurrent_takes_take_each_signal_once() {
        let _held = signals_held();
        const POSTS: u64 = 20_000;
        let p = Pending::new();
        let bit = 1 << (signal::SIGUSR1 - 1);
        let done = AtomicBool::new(false);
        let mut taken: Vec<u64> = std::thread::scope(|s| {
            let takers: Vec<_> = (0..3)
                .map(|_| {
                    s.spawn(|| {
                        let mut got = Vec::new();
                        while !done.load(Ordering::SeqCst) || p.bits() & bit != 0 {
                            if let Some(i) = p.take(signal::SIGUSR1) {
                                got.push(i.value);
                            }
                        }
                        got
                    })
                })
                .collect();
            for v in 0..POSTS {
                // The next once the last is taken (or merged into a take):
                // each is then a signal of its own, none pending to merge with.
                while p.bits() & bit != 0 {
                    std::hint::spin_loop();
                }
                p.post(signal::SIGUSR1, valued(v));
            }
            done.store(true, Ordering::SeqCst);
            takers.into_iter().flat_map(|t| t.join().unwrap()).collect()
        });
        taken.sort_unstable();
        let twice = taken.windows(2).filter(|w| w[0] == w[1]).count();
        taken.dedup();
        assert_eq!((twice, taken.len() as u64), (0, POSTS), "taken twice, and how many taken");
    }

    /// Real-time signals posted while threads take them: each is taken
    /// once, and each thread takes them oldest first.
    #[test]
    fn concurrent_takes_of_queued_signals_keep_each_and_their_order() {
        let _held = signals_held();
        const POSTS: u64 = 20_000;
        let rt = signal::SIGRTMIN + 3;
        // Another set's signals over most of the pool, with a free entry
        // after each (a third set's, gone): each look over the queue is
        // long, and the entries this test's signals take lie between
        // them, behind and ahead of a look as it goes.
        let (other, gone) = (Pending::new(), Pending::new());
        for v in 0..QUEUE_MAX as u64 * 3 / 8 {
            other.post(rt, valued(v));
            gone.post(rt, valued(v));
        }
        drop(gone);
        let p = Pending::new();
        let (done, count) = (AtomicBool::new(false), AtomicU64::new(0));
        let mut taken: Vec<u64> = std::thread::scope(|s| {
            let takers: Vec<_> = (0..3)
                .map(|_| {
                    s.spawn(|| {
                        let mut got = Vec::new();
                        while !done.load(Ordering::SeqCst) || p.bits() != 0 {
                            if let Some(i) = p.take(rt) {
                                got.push(i.value);
                                count.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                        got
                    })
                })
                .collect();
            for v in 0..POSTS {
                // A few queued at a time, well within the pool.
                while v - count.load(Ordering::SeqCst) > 64 {
                    std::hint::spin_loop();
                }
                p.post(rt, valued(v));
            }
            done.store(true, Ordering::SeqCst);
            takers
                .into_iter()
                .flat_map(|t| {
                    let got = t.join().unwrap();
                    assert!(got.windows(2).all(|w| w[0] < w[1]), "a thread took one out of order");
                    got
                })
                .collect()
        });
        taken.sort_unstable();
        let twice = taken.windows(2).filter(|w| w[0] == w[1]).count();
        taken.dedup();
        assert_eq!((twice, taken.len() as u64), (0, POSTS), "taken twice, and how many taken");
    }
}
