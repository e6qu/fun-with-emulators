//! `process_vm_readv` and `process_vm_writev`: another process's memory,
//! read or written without stopping it.
//!
//! Its memory is its own, so the caller writes the request (and, to write,
//! the data) to a host shared memory object both map (memory, not a file)
//! and asks the process through its signal mailbox
//! ([`crate::signote::request_mem`]); the process carries it out in its
//! wake handler, with the host's copies of its own task, which report an
//! address with nothing behind it rather than fault, and wakes the caller
//! on a reply socket. A tracee of the caller's stopped in a ptrace stop
//! serves only its tracer's requests: its memory goes through its ptrace
//! mailbox ([`crate::ptrace::tracee_memory`]). The caller's own memory is
//! copied directly.
//!
//! Another process's signal sets, for its `/proc/<pid>/status`, are asked
//! for the same way ([`remote_signals`]): its threads' masks and pending
//! signals are its own memory's.

use crate::{Kernel, Platform, uaccess};
use fwe_abi::{err, errno};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The most ranges either side can name (`UIO_MAXIOV`).
const MAX_RANGES: u64 = 1024;

/// The kinds of request to another process, as [`counts`] names them.
const REQUEST_KINDS: [&str; 2] = ["memory", "signal sets"];
/// [`REQUEST_KINDS`]' index of a request for memory.
#[cfg(target_os = "macos")]
const MEMORY: usize = 0;
/// [`REQUEST_KINDS`]' index of a request for signal sets.
#[cfg(target_os = "macos")]
const SIGNAL_SETS: usize = 1;

/// Requests made to other processes by kind, if `FWE_TIMING` is on: how
/// many, the time to their end in all and the longest one's, the process
/// that one went to, and the waits for an answer that ran a whole slice
/// ([`SLICE_MS`]).
static REQUESTS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static REQUEST_NS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static REQUEST_MAX_NS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static REQUEST_MAX_TO: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static REQUEST_SLICES: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// How long a request's wait for its answer runs before it looks whether
/// the process it went to lives and can answer.
#[cfg(target_os = "macos")]
const SLICE_MS: i32 = 100;

/// A request of kind `kind` to process `to` that took `ns`, its wait
/// running `slices` whole slices, counted if `FWE_TIMING` is on.
#[cfg(target_os = "macos")]
fn counted(kind: usize, to: crate::ids::HostPid, ns: u64, slices: u64) {
    if crate::timing::on() {
        REQUESTS[kind].fetch_add(1, Relaxed);
        REQUEST_NS[kind].fetch_add(ns, Relaxed);
        REQUEST_SLICES[kind].fetch_add(slices, Relaxed);
        if REQUEST_MAX_NS[kind].fetch_max(ns, Relaxed) < ns {
            REQUEST_MAX_TO[kind].store(to.get() as u64, Relaxed);
        }
    }
}

/// The requests to other processes counted by kind, `None` if none was.
pub fn counts() -> Option<String> {
    let made: Vec<String> = REQUEST_KINDS
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let (n, ns, max) = (
                REQUESTS[i].load(Relaxed),
                REQUEST_NS[i].load(Relaxed),
                REQUEST_MAX_NS[i].load(Relaxed),
            );
            let (to, slices) = (REQUEST_MAX_TO[i].load(Relaxed), REQUEST_SLICES[i].load(Relaxed));
            (name, n, ns, max, to, slices)
        })
        .filter(|&(_, n, ..)| n > 0)
        .map(|(name, n, ns, max, to, slices)| {
            format!(
                "{name} {n} ({} ms, the longest {} us, to process {to}; waits of a whole slice \
                 {slices})",
                ns / 1_000_000,
                max / 1000
            )
        })
        .collect();
    (!made.is_empty()).then(|| format!("requests to other processes: {}", made.join(", ")))
}

/// A guest's `struct iovec` array at `at` of `count`: `EINVAL` for a
/// length past `ssize_t` in all.
fn ranges(at: u64, count: u64) -> Result<Vec<(u64, u64)>, i32> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let b = uaccess::read_bytes(at, count as usize * 16)?;
    let v: Vec<(u64, u64)> = b
        .as_chunks::<16>()
        .0
        .iter()
        .map(|c| {
            (
                u64::from_ne_bytes(c[..8].try_into().unwrap()),
                u64::from_ne_bytes(c[8..].try_into().unwrap()),
            )
        })
        .collect();
    let mut total = 0u64;
    for &(_, len) in &v {
        total = total.checked_add(len).ok_or(errno::EINVAL)?;
    }
    if total > i64::MAX as u64 {
        return Err(errno::EINVAL);
    }
    Ok(v)
}

/// Copy between `local` ranges of the caller and the flat `data`: into
/// them (`into`), or out of them: the bytes copied, up to a fault.
fn scatter(local: &[(u64, u64)], data: &mut [u8], into: bool) -> u64 {
    let mut done = 0usize;
    for &(base, len) in local {
        if done == data.len() {
            break;
        }
        let n = (len as usize).min(data.len() - done);
        if n == 0 {
            continue;
        }
        let r = if into {
            uaccess::write_from(base, &data[done..done + n])
        } else {
            uaccess::read_into(base, &mut data[done..done + n])
        };
        if r.is_err() {
            break;
        }
        done += n;
    }
    done as u64
}

impl<P: Platform> Kernel<P> {
    /// `process_vm_readv(pid, local, liovcnt, remote, riovcnt, flags)`
    /// (`write` false) or `process_vm_writev`.
    pub(crate) fn sys_process_vm(&mut self, write: bool, a: [u64; 6]) -> i64 {
        let (pid, flags) = (a[0] as i32, a[5]);
        if flags != 0 || a[2] > MAX_RANGES || a[4] > MAX_RANGES {
            return err(errno::EINVAL);
        }
        let local = match ranges(a[1], a[2]) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let remote = match ranges(a[3], a[4]) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let Some(host) = crate::pidns::to_host(pid).filter(|&h| crate::host::probe(h).exists())
        else {
            return err(errno::ESRCH);
        };
        let me = crate::host::pid();
        // Only an fwe process can copy its own memory for the caller; any
        // other is one the caller cannot attach to, as `ptrace` has it.
        if host != me && (!crate::host::is_fwe(host) || !self.may_trace(host)) {
            return err(errno::EPERM);
        }
        let total = local.iter().map(|r| r.1).sum::<u64>().min(remote.iter().map(|r| r.1).sum());
        if total == 0 {
            return 0;
        }
        // The data that moves, gathered from the side it comes from.
        let mut data = vec![0u8; total as usize];
        if write && scatter(&local, &mut data, false) < total {
            return err(errno::EFAULT);
        }
        let moved = if host == me {
            // This process's own memory, copied range by range.
            let mut done = 0usize;
            for &(base, len) in &remote {
                let n = (len as usize).min(data.len() - done);
                let r = if write {
                    uaccess::write_from(base, &data[done..done + n])
                } else {
                    uaccess::read_into(base, &mut data[done..done + n])
                };
                if r.is_err() {
                    break;
                }
                done += n;
                if done == data.len() {
                    break;
                }
            }
            if done == 0 { -i64::from(errno::EFAULT) } else { done as i64 }
        } else if crate::ptrace::traces_stopped(host.get()) {
            // A tracee of this process, stopped: its memory through its
            // mailbox, as its stop serves no other request.
            let mut done = 0usize;
            for &(base, len) in &remote {
                let n = (len as usize).min(data.len() - done);
                if n == 0 {
                    continue;
                }
                match crate::ptrace::tracee_memory(
                    host.get(),
                    base,
                    &mut data[done..done + n],
                    write,
                ) {
                    Ok(k) if k == n => done += k,
                    Ok(k) => {
                        done += k;
                        break;
                    }
                    Err(_) => break,
                }
                if done == data.len() {
                    break;
                }
            }
            if done == 0 { -i64::from(errno::EFAULT) } else { done as i64 }
        } else {
            match remote_copy(host, write, &remote, &mut data) {
                Ok(n) => n,
                Err(e) => return err(e),
            }
        };
        if moved < 0 {
            return moved;
        }
        if !write {
            // Nothing landed in the caller's memory: its fault.
            return match scatter(&local, &mut data[..moved as usize], true) {
                0 => err(errno::EFAULT),
                n => n as i64,
            };
        }
        moved
    }
}

/// Copy between process `host`'s memory at `addr` and `data` (into it if
/// `write`): the bytes moved.
pub fn remote(
    host: crate::ids::HostPid,
    addr: u64,
    data: &mut [u8],
    write: bool,
) -> Result<usize, i32> {
    let n = remote_copy(host, write, &[(addr, data.len() as u64)], data)?;
    Ok(n.max(0) as usize)
}

/// One request of kind `kind` ([`REQUEST_KINDS`], counted) to process
/// `host`, through a host shared memory object of `size` bytes both map
/// (memory, not a file), named for this process's reply socket: `fill`
/// writes the request into it. Then, until `done`
/// takes the answer from it (up to 1000 times; `None` asks again), `ask`
/// puts the request in the process's mailbox, the process is woken, and
/// the caller waits on its reply socket while the process lives and
/// `can_answer` holds (`EAGAIN` once it does not).
#[cfg(target_os = "macos")]
fn request<R>(
    kind: usize,
    host: crate::ids::HostPid,
    size: usize,
    ask: impl Fn(crate::ids::HostPid, u64) -> Result<(), i32>,
    can_answer: impl Fn() -> bool,
    fill: impl FnOnce(&mut [u8]),
    done: impl FnMut(&mut [u8]) -> Option<R>,
) -> Result<R, i32> {
    let began = std::time::Instant::now();
    let mut slices = 0;
    let r = request_once(host, size, ask, can_answer, fill, done, &mut slices);
    counted(kind, host, began.elapsed().as_nanos() as u64, slices);
    r
}

/// [`request`]'s work.
#[cfg(target_os = "macos")]
fn request_once<R>(
    host: crate::ids::HostPid,
    size: usize,
    ask: impl Fn(crate::ids::HostPid, u64) -> Result<(), i32>,
    can_answer: impl Fn() -> bool,
    fill: impl FnOnce(&mut [u8]),
    mut done: impl FnMut(&mut [u8]) -> Option<R>,
    slices: &mut u64,
) -> Result<R, i32> {
    use crate::signote::ASKED_AT;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let reply = crate::signote::fd_reply_socket().ok_or(errno::EMFILE)?;
    let name = crate::signote::mem_name(crate::host::pid().get(), reply.token);
    // SAFETY: [ffi] a NUL-terminated name; plain host calls.
    let fd = unsafe {
        libc::shm_open(
            name.as_ptr().cast(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(crate::host::errno_to_linux(crate::host::last_errno()));
    }
    // Out of the guest's descriptors (closed if there is no room).
    let fd = match crate::fdtable::reserve(fd) {
        Ok(fd) => fd,
        Err(e) => {
            // SAFETY: [ffi] a NUL-terminated name.
            unsafe { libc::shm_unlink(name.as_ptr().cast()) };
            return Err(e);
        }
    };
    // SAFETY: [ffi] a descriptor just made, owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let result = (|| {
        if crate::host::sys::ftruncate(fd.as_raw_fd(), size as libc::off_t) != 0 {
            return Err(errno::ENOMEM);
        }
        let mut map = crate::hostmap::HostMap::file(
            fd.as_raw_fd(),
            0,
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            true,
        )
        .map_err(|_| errno::ENOMEM)?;
        // SAFETY: [shared] the mapping just made, readable and writable, this
        // thread's alone; the other process writes it only as it answers.
        let m = unsafe { map.bytes_mut() };
        fill(m);
        for _ in 0..1000 {
            if !can_answer() {
                return Err(errno::EAGAIN);
            }
            let now = crate::signote::asked_now();
            m[ASKED_AT..ASKED_AT + 8].copy_from_slice(&now.to_ne_bytes());
            ask(host, reply.token)?;
            // Its answer, while it lives and can give one.
            loop {
                let mut fds = [libc::pollfd { fd: reply.sock, events: libc::POLLIN, revents: 0 }];
                // SAFETY: [ffi] one valid pollfd.
                let r = unsafe { libc::poll(fds.as_mut_ptr(), 1, SLICE_MS) };
                if r > 0 {
                    break;
                }
                if r == 0 {
                    *slices += 1;
                }
                if !crate::host::probe(host).exists() {
                    return Err(errno::ESRCH);
                }
                if !can_answer() {
                    return Err(errno::EAGAIN);
                }
                if crate::thread::wait_ends() {
                    return Err(errno::EINTR);
                }
            }
            crate::signote::receive_fd(reply.sock);
            if let Some(r) = done(m) {
                return Ok(r);
            }
        }
        Err(errno::EAGAIN)
    })();
    // SAFETY: [ffi] a NUL-terminated name.
    unsafe { libc::shm_unlink(name.as_ptr().cast()) };
    result
}

/// Have process `host` copy between its `remote` ranges and `data`: the
/// bytes moved (or `-EFAULT`).
#[cfg(target_os = "macos")]
fn remote_copy(
    host: crate::ids::HostPid,
    write: bool,
    remote: &[(u64, u64)],
    data: &mut [u8],
) -> Result<i64, i32> {
    use crate::signote::{MEM_HEADER, MEM_RETRY};
    // The ranges, cut to the data that moves.
    let mut left = data.len() as u64;
    let mut cut = Vec::new();
    for &(base, len) in remote {
        if left == 0 {
            break;
        }
        let n = len.min(left);
        cut.push((base, n));
        left -= n;
    }
    let data_at = MEM_HEADER + cut.len() * 16;
    let size = data_at + data.len();
    // Written into the request by one closure, and its answer read into
    // it by the other.
    let data = std::cell::RefCell::new(data);
    let fill = |m: &mut [u8]| {
        m[..4].copy_from_slice(&u32::from(write).to_ne_bytes());
        m[4..8].copy_from_slice(&(cut.len() as u32).to_ne_bytes());
        for (i, (base, len)) in cut.iter().enumerate() {
            let at = MEM_HEADER + i * 16;
            m[at..at + 8].copy_from_slice(&base.to_ne_bytes());
            m[at + 8..at + 16].copy_from_slice(&len.to_ne_bytes());
        }
        if write {
            m[data_at..].copy_from_slice(&data.borrow());
        }
    };
    request(
        MEMORY,
        host,
        size,
        crate::signote::request_mem,
        || true,
        fill,
        |m| {
            let r = i64::from_ne_bytes(m[8..16].try_into().unwrap());
            if r == MEM_RETRY {
                m[8..16].copy_from_slice(&0i64.to_ne_bytes());
                crate::procstore::Busy::new().sleep(std::time::Duration::from_millis(1));
                return None;
            }
            if r > 0 && !write {
                let mut data = data.borrow_mut();
                let n = (r as usize).min(data.len());
                data[..n].copy_from_slice(&m[data_at..data_at + n]);
            }
            Some(r)
        },
    )
}

/// Another process's signal sets ([`remote_signals`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteSignals {
    /// Pending against the process, ignored and caught by its dispositions.
    pub shared: u64,
    pub ignored: u64,
    pub caught: u64,
    /// Signals it holds against `RLIMIT_SIGPENDING`, and that limit.
    pub queued: u64,
    pub limit: u64,
    /// Each thread's [`crate::ids::Tid`] number, pending set and mask.
    pub threads: Vec<(i32, u64, u64)>,
}

impl RemoteSignals {
    /// Thread `t`'s sets with the process's, as its `status` shows them:
    /// none pending or blocked for a thread that is gone.
    pub fn of(&self, t: crate::ids::Tid) -> crate::procpid::Signals {
        let (pending, blocked) = self
            .threads
            .iter()
            .find(|&&(tid, _, _)| tid == t.get())
            .map_or((0, 0), |&(_, p, b)| (p, b));
        crate::procpid::Signals {
            pending,
            shared: self.shared,
            blocked,
            ignored: self.ignored,
            caught: self.caught,
            queued: self.queued,
            limit: self.limit,
        }
    }
}

/// The most threads a signal-sets request has room for.
#[cfg(target_os = "macos")]
const SIGNAL_THREADS: usize = 1024;

/// How long a process is given to tell its signal sets
/// ([`remote_signals`]): one that has not by then is not answering (hung,
/// or its handlers held up), and a reader of its `status` does not wait on
/// it, as Linux's never waits.
#[cfg(target_os = "macos")]
const SIGNALS_ANSWER: std::time::Duration = std::time::Duration::from_secs(2);

/// Process `host`'s signal sets, as it tells them from its wake handler
/// ([`crate::signote::request_signals`]). `None` for one that cannot
/// tell them: ended or a zombie, or stopped (by the host, by a job-control
/// stop, or in a ptrace stop), its handlers waiting for it to go on; and
/// for one that has not told them within [`SIGNALS_ANSWER`], noted in the
/// trace.
#[cfg(target_os = "macos")]
pub fn remote_signals(host: crate::ids::HostPid) -> Option<RemoteSignals> {
    use crate::signote::{SIGNALS_HEADER, SIGNALS_PROCESS, SIGNALS_THREAD};
    let asked = std::time::Instant::now();
    let can_answer = || {
        let able = crate::procpid::host_info(host).is_some_and(|h| !matches!(h.state, b'T' | b'Z'))
            && crate::signote::job_stop_of(host).is_none()
            && !crate::ptrace::in_stop(host.get());
        if able && asked.elapsed() >= SIGNALS_ANSWER {
            crate::trace::note(&format!(
                "process {host} has not told its signal sets in {SIGNALS_ANSWER:?}: its status lists none"
            ));
            return false;
        }
        able
    };
    let size = SIGNALS_HEADER + SIGNALS_PROCESS + SIGNAL_THREADS * SIGNALS_THREAD;
    let fill = |m: &mut [u8]| {
        m[..4].copy_from_slice(&(SIGNAL_THREADS as u32).to_ne_bytes());
        m[8..16].copy_from_slice(&0u64.to_ne_bytes());
    };
    let word = |m: &[u8], at: usize| u64::from_ne_bytes(m[at..at + 8].try_into().unwrap());
    request(SIGNAL_SETS, host, size, crate::signote::request_signals, can_answer, fill, |m| {
        if word(m, 8) != 1 {
            // Woken by an earlier request's answer: this one's is to come.
            return None;
        }
        let n = (u32::from_ne_bytes(m[4..8].try_into().unwrap()) as usize).min(SIGNAL_THREADS);
        let at = |i: usize| SIGNALS_HEADER + SIGNALS_PROCESS + i * SIGNALS_THREAD;
        Some(RemoteSignals {
            shared: word(m, SIGNALS_HEADER),
            ignored: word(m, SIGNALS_HEADER + 8),
            caught: word(m, SIGNALS_HEADER + 16),
            queued: word(m, SIGNALS_HEADER + 24),
            limit: word(m, SIGNALS_HEADER + 32),
            threads: (0..n)
                .map(|i| (word(m, at(i)) as u32 as i32, word(m, at(i) + 8), word(m, at(i) + 16)))
                .collect(),
        })
    })
    .ok()
}

#[cfg(not(target_os = "macos"))]
pub fn remote_signals(_: crate::ids::HostPid) -> Option<RemoteSignals> {
    None
}

#[cfg(not(target_os = "macos"))]
fn remote_copy(
    _: crate::ids::HostPid,
    _: bool,
    _: &[(u64, u64)],
    _: &mut [u8],
) -> Result<i64, i32> {
    Err(errno::ENOSYS)
}
