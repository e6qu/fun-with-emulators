//! `epoll` support.
//!
//! On Linux the three calls pass straight through to the host kernel, which
//! already speaks the arm64 Linux ABI. On macOS they are translated to
//! `kqueue`: the epoll descriptor is a kqueue fd, each watched fd becomes one
//! or two `kevent` filters (`EVFILT_READ` for `EPOLLIN`, `EVFILT_WRITE` for
//! `EPOLLOUT`), and the caller's `epoll_event.data` word rides in the kevent
//! `udata`. `EPOLLET` maps to `EV_CLEAR` and `EPOLLONESHOT` to `EV_ONESHOT`.
//! The host's edge-triggered read filter on a pipe fires after a read too,
//! which Linux's does not: the read end is reported only once it holds more
//! than when last seen, less what this process read through that
//! descriptor since ([`read_from`]); an eventfd's (a pipe holding one byte
//! while its count is not 0) on every write, each an edge to Linux. A pipe with a capacity smaller than the host's
//! ([`crate::fdstate::pipe_full`]) is not writable while full, which the
//! host does not know: its `EVFILT_WRITE` events are dropped then.
//!
//! A set's changes and the taking of its events, which disarms the
//! one-shot entries they report, are made one at a time ([`SETS`]), the
//! waits without it.
//!
//! A kqueue is not passed on to a child process, so each epoll descriptor's
//! interest list is also recorded here ([`save`], [`restore`]): a fork
//! child rebuilds its epoll descriptors from it.
//!
//! A duplicate of an epoll descriptor (`dup`, `dup3`, `F_DUPFD`) is the
//! same set, as on Linux (Tokio's registry clones it so): the host's
//! duplicate names the same kqueue, and the tables here know a set by one
//! live number of it, which each duplicate maps to ([`ALIASES`]); when that
//! number is closed and duplicates remain, the set takes one of theirs.
//!
//! `epoll_event` arrays are copied in and out of guest memory. The arm64
//! layout is `{ u32 events; u64 data; }`, not packed as on x86-64: `data`
//! sits at offset 8 and the stride is 16 bytes.

/// Each epoll descriptor's interest list: `fd -> (events, data)`.
#[cfg(not(target_os = "linux"))]
type Interest = std::collections::BTreeMap<i32, (u32, u64)>;

#[cfg(not(target_os = "linux"))]
pub(crate) static INTEREST: crate::kept::Kept<Option<std::collections::HashMap<i32, Interest>>> =
    crate::kept::Kept::new(None);

/// The interest lists, to change: each such look counts as a change
/// ([`INTEREST_CHANGES`]).
#[cfg(not(target_os = "linux"))]
fn interest<R>(f: impl FnOnce(&mut std::collections::HashMap<i32, Interest>) -> R) -> R {
    let mut g = INTEREST.lock();
    let r = f(g.get_or_insert_with(Default::default));
    INTEREST_CHANGES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    r
}

/// The interest lists, only to read.
#[cfg(not(target_os = "linux"))]
fn interest_read<R>(f: impl FnOnce(&std::collections::HashMap<i32, Interest>) -> R) -> R {
    let mut g = INTEREST.lock();
    f(g.get_or_insert_with(Default::default))
}

/// How many times the interest lists were taken to change: what a wait
/// found of a set's entries ([`SPECIAL`]) holds while this is unchanged.
#[cfg(not(target_os = "linux"))]
static INTEREST_CHANGES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A set's entries a wait looks at itself, besides the host's events:
/// FIFO read ends and pty masters watched for reading (their hang-up),
/// mounts files and bpf objects, and those added with `EPOLLEXCLUSIVE`;
/// each as `(fd, data, events)`.
#[cfg(not(target_os = "linux"))]
#[derive(Clone, Default)]
pub(crate) struct Special {
    fifos: Vec<(i32, u64, u32)>,
    mounts: Vec<(i32, u64, u32)>,
    exclusive: Vec<i32>,
}

/// Each set's [`Special`] entries, found by the last wait on it, with
/// [`INTEREST_CHANGES`] as it was then: what a file is (a FIFO, a mounts
/// file, a bpf object) is its descriptor's for as long as an entry names
/// it, so the entries hold until the lists change, and a wait on a set of
/// sockets and pipes alone (wineserver's) costs no look at each of its
/// entries. Taken outside the kernel lock (a wait), so held across a fork
/// ([`crate::forklock`]).
#[cfg(not(target_os = "linux"))]
pub(crate) static SPECIAL: crate::kept::Kept<Vec<(i32, u64, Special)>> =
    crate::kept::Kept::new(Vec::new());

/// Set `ep`'s [`Special`] entries, as the lists are now.
#[cfg(not(target_os = "linux"))]
fn special(ep: i32) -> Special {
    use fwe_abi::epoll::*;
    use std::sync::atomic::Ordering::SeqCst;
    let changes = INTEREST_CHANGES.load(SeqCst);
    if let Some(s) = SPECIAL.if_used()
        && let Some((_, _, found)) = s.iter().find(|k| k.0 == ep && k.1 == changes)
    {
        return found.clone();
    }
    let list: Vec<(i32, (u32, u64))> = interest_read(|m| {
        m.get(&ep).map_or_else(Vec::new, |l| l.iter().map(|(&fd, &v)| (fd, v)).collect())
    });
    let mut found = Special::default();
    for (fd, (ev, data)) in list {
        // (A socket or an anonymous pipe never is a FIFO to look at: the
        // host reports their ends.)
        if ev & READ != 0
            && !matches!(watched_kind(fd), Kind::Socket | Kind::Pipe)
            && crate::fifo::watched(fd)
        {
            found.fifos.push((fd, data, ev));
        }
        if crate::mountwatch::is(fd) || bpf_watched(ep, fd) {
            found.mounts.push((fd, data, ev));
        }
        if ev & EPOLLEXCLUSIVE != 0 && ev & EPOLLIN != 0 {
            found.exclusive.push(fd);
        }
    }
    let mut s = SPECIAL.lock();
    s.retain(|k| k.0 != ep);
    s.push((ep, changes, found.clone()));
    found
}

/// Each duplicate of an epoll descriptor, as (its number, the number the
/// tables know its set by), which is always open.
#[cfg(not(target_os = "linux"))]
pub(crate) static ALIASES: crate::kept::Kept<Vec<(i32, i32)>> = crate::kept::Kept::new(Vec::new());

/// The number the tables know the set descriptor `fd` names by: `fd`
/// itself unless it is a duplicate.
#[cfg(not(target_os = "linux"))]
fn set_of(fd: i32) -> i32 {
    ALIASES.if_used().and_then(|a| a.iter().find(|k| k.0 == fd).map(|k| k.1)).unwrap_or(fd)
}

/// Descriptor `new` is a duplicate of `old`: if `old` names an epoll set,
/// so does `new`.
pub fn duplicated(old: i32, new: i32) {
    #[cfg(target_os = "linux")]
    let _ = (old, new);
    #[cfg(not(target_os = "linux"))]
    {
        let set = set_of(old);
        if set != new && is_epoll(set) {
            let mut a = ALIASES.lock();
            a.retain(|k| k.0 != new);
            a.push((new, set));
        }
    }
}

/// Whether descriptor `tfd` is in the interest list of epoll descriptor
/// `efd` (`None`: `efd` is no epoll descriptor of this process's).
pub fn watches(efd: i32, tfd: i32) -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        let _ = (efd, tfd);
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let efd = set_of(efd);
        interest_read(|m| m.get(&efd).map(|list| list.contains_key(&tfd)))
    }
}

/// Descriptor `fd` is being closed: it leaves every interest list (as the
/// kqueue drops its filters), and if it is an epoll descriptor, its list
/// goes, unless a duplicate of it remains: then the set goes on under that
/// one's number.
pub fn closed(fd: i32) {
    #[cfg(target_os = "linux")]
    let _ = fd;
    #[cfg(not(target_os = "linux"))]
    {
        if let Some(mut a) = ALIASES.if_used() {
            let duplicate = a.iter().any(|k| k.0 == fd);
            a.retain(|k| k.0 != fd);
            if !duplicate && let Some(heir) = a.iter().filter(|k| k.1 == fd).map(|k| k.0).min() {
                a.retain(|k| k.0 != heir);
                for k in a.iter_mut().filter(|k| k.1 == fd) {
                    k.1 = heir;
                }
                drop(a);
                renumber(fd, heir);
            }
        }
        if let Some(mut g) = INTEREST.if_used()
            && let Some(m) = g.as_mut()
        {
            m.remove(&fd);
            for list in m.values_mut() {
                list.remove(&fd);
            }
            INTEREST_CHANGES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(mut e) = EDGES.if_used() {
            e.retain(|k| k.0 != fd && k.1 != fd);
        }
        if let Some(mut h) = HELD.if_used() {
            h.retain(|k| k.set != fd && k.fd != fd);
        }
        if let Some(mut w) = BPF_WATCHED.if_used() {
            w.retain(|k| k.0 != fd && k.1 != fd);
        }
        if let Some(mut w) = WRITES.if_used() {
            w.retain(|k| k.0 != fd && k.1 != fd);
        }
        // An event of fwe's for it goes from each set that has one.
        if let Some(mut a) = ALWAYS.if_used() {
            for &(ep, _) in a.iter().filter(|k| k.1 == fd && k.0 != fd) {
                let gone = libc::kevent {
                    ident: fd as libc::uintptr_t,
                    filter: libc::EVFILT_USER,
                    flags: libc::EV_DELETE,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                };
                // SAFETY: [ffi] one change on a set of the process's.
                unsafe { libc::kevent(ep, &gone, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
            }
            a.retain(|k| k.0 != fd && k.1 != fd);
        }
    }
}

/// The set known by number `from` is known by `to` from now on, in every
/// table (`from` is being closed; `to` is a duplicate of it).
#[cfg(not(target_os = "linux"))]
fn renumber(from: i32, to: i32) {
    interest(|m| {
        if let Some(list) = m.remove(&from) {
            m.insert(to, list);
        }
    });
    for k in EDGES.lock().iter_mut().filter(|k| k.0 == from) {
        k.0 = to;
    }
    for k in HELD.lock().iter_mut().filter(|k| k.set == from) {
        k.set = to;
    }
    for k in WRITES.lock().iter_mut().filter(|k| k.0 == from) {
        k.0 = to;
    }
    for k in BPF_WATCHED.lock().iter_mut().filter(|k| k.0 == from) {
        k.0 = to;
    }
    for k in ALWAYS.lock().iter_mut().filter(|k| k.0 == from) {
        k.0 = to;
    }
}

/// Write the interest lists into a fork snapshot.
pub(crate) fn save(e: &mut crate::snapshot::Enc) {
    #[cfg(target_os = "linux")]
    e.u64(0);
    #[cfg(not(target_os = "linux"))]
    {
        let lists = interest_read(|m| m.clone());
        let aliases = ALIASES.lock().clone();
        write(e, &lists, &aliases);
    }
}

/// Write into an exec state the sets an `execve` that re-executes fwe
/// keeps (the host's closes every kqueue), for [`restore`] in the new
/// program: each set with a number without close-on-exec, under that
/// number, and only the descriptors it watches that survive too, as the
/// ones the exec closes leave Linux's sets.
pub(crate) fn save_exec(e: &mut crate::snapshot::Enc) {
    #[cfg(target_os = "linux")]
    e.u64(0);
    #[cfg(not(target_os = "linux"))]
    {
        let survives = |fd: i32| crate::host::sys::fcntl(fd, libc::F_GETFD, 0) == 0;
        let all = interest_read(|m| m.clone());
        let aliases = ALIASES.lock().clone();
        let (mut lists, mut kept) = (std::collections::HashMap::new(), Vec::new());
        for (&set, list) in &all {
            let mut numbers: Vec<i32> = std::iter::once(set)
                .chain(aliases.iter().filter(|k| k.1 == set).map(|k| k.0))
                .filter(|&fd| survives(fd))
                .collect();
            numbers.sort();
            let Some(&first) = numbers.first() else { continue };
            let named = if numbers.contains(&set) { set } else { first };
            let list: Interest =
                list.iter().filter(|&(&fd, _)| survives(fd)).map(|(&k, &v)| (k, v)).collect();
            lists.insert(named, list);
            kept.extend(numbers.into_iter().filter(|&fd| fd != named).map(|fd| (fd, named)));
        }
        write(e, &lists, &kept);
    }
}

/// Write interest lists `m` and duplicates `aliases`, as [`restore`] reads
/// them.
#[cfg(not(target_os = "linux"))]
fn write(
    e: &mut crate::snapshot::Enc,
    m: &std::collections::HashMap<i32, Interest>,
    aliases: &[(i32, i32)],
) {
    {
        let mut eps: Vec<&i32> = m.keys().collect();
        eps.sort();
        let ce: Vec<bool> = eps.iter().map(|&&fd| crate::snapshot::cloexec(fd)).collect();
        e.u64(ce.len() as u64);
        for c in ce {
            e.bool(c);
        }
        crate::snapshot::fd_map(e, m, |e, list| {
            e.u64(list.len() as u64);
            for (&fd, &(events, data)) in list {
                e.i32(fd);
                e.u32(events);
                e.u64(data);
            }
        });
        e.u64(aliases.len() as u64);
        for &(fd, set) in aliases {
            e.i32(fd);
            e.i32(set);
            e.bool(crate::snapshot::cloexec(fd));
        }
    }
}

/// Rebuild every epoll descriptor in a fork child, or in the program an
/// exec started ([`save_exec`]): a fresh kqueue at its number, with its
/// interest list registered again, and its duplicates.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub(crate) fn restore(d: &mut crate::snapshot::Dec) {
    #[cfg(target_os = "linux")]
    let _ = d.count(1);
    #[cfg(not(target_os = "linux"))]
    {
        let n = d.count(1);
        if n == 0 {
            // No sets, so no interest lists and no duplicates: this
            // process's are as empty (a fork child's are its parent's, a
            // program an exec started has none yet). Nothing is made, so
            // a fork child touches no page of the tables.
            let (lists, aliases) = (d.count(4), d.count(9));
            debug_assert_eq!((lists, aliases), (0, 0), "a set's list or duplicate with no set");
            return;
        }
        let ce: Vec<bool> = (0..n).map(|_| d.bool()).collect();
        let lists = crate::snapshot::read_fd_map(d, read_interest);
        // `lists` iterates in no particular order; `ce` is in fd order. Only
        // a kqueue made here is filled: a descriptor already open at an
        // epoll number (a stale record) is left alone.
        let mut eps: Vec<i32> = lists.keys().copied().collect();
        eps.sort();
        let fresh: Vec<i32> = eps
            .into_iter()
            .zip(ce.into_iter().chain(std::iter::repeat(false)))
            .filter(|&(epfd, c)| crate::snapshot::fresh_kqueue_at(epfd, c))
            .map(|(epfd, _)| epfd)
            .collect();
        // Each duplicate of a set made here, at its number.
        let n = d.count(9);
        let aliases: Vec<(i32, i32, bool)> = (0..n).map(|_| (d.i32(), d.i32(), d.bool())).collect();
        let kept = if aliases.is_empty() { Vec::new() } else { duplicate(&aliases, &fresh) };
        *ALIASES.lock() = kept;
        if !fresh.is_empty() {
            register(&fresh, &lists);
        }
        interest(|m| *m = lists);
    }
}

/// [`restore`]'s interest list of one set.
#[cfg(not(target_os = "linux"))]
#[inline(never)]
fn read_interest(d: &mut crate::snapshot::Dec) -> Interest {
    let n = d.count(16);
    (0..n).map(|_| (d.i32(), (d.u32(), d.u64()))).collect()
}

/// [`restore`]'s duplicates `aliases` (number, set, close-on-exec) of the
/// sets made anew, `fresh`: those made.
#[cfg(not(target_os = "linux"))]
#[inline(never)]
fn duplicate(aliases: &[(i32, i32, bool)], fresh: &[i32]) -> Vec<(i32, i32)> {
    let mut kept = Vec::new();
    for &(fd, set, cloexec) in aliases {
        // A number already open is not ours to replace.
        let made = fresh.contains(&set)
            && crate::host::sys::fcntl(fd, libc::F_GETFD, 0) < 0
            && crate::host::sys::dup2(set, fd) == fd;
        if made {
            crate::host::sys::fcntl(fd, libc::F_SETFD, if cloexec { libc::FD_CLOEXEC } else { 0 });
            kept.push((fd, set));
        }
    }
    kept
}

/// [`restore`]'s sets made anew, `fresh`, each with its interest list of
/// `lists` registered again (nested sets exist by now, whatever the
/// order).
#[cfg(not(target_os = "linux"))]
#[inline(never)]
fn register(fresh: &[i32], lists: &std::collections::HashMap<i32, Interest>) {
    for epfd in fresh {
        for (&fd, &(events, data)) in &lists[epfd] {
            // SAFETY: [ffi] plain host calls on the inherited descriptors.
            let _ = unsafe {
                ctl_kqueue(*epfd as u64, fwe_abi::epoll::EPOLL_CTL_ADD, fd as u64, (events, data))
            };
        }
    }
}

/// Size of an arm64 `struct epoll_event`.
#[cfg(not(target_os = "linux"))]
const EVENT_SIZE: usize = size_of::<fwe_abi::EpollEvent>();

/// Read one guest `epoll_event` at `ptr`.
#[cfg(not(target_os = "linux"))]
fn read_event(ptr: u64) -> crate::uaccess::Result<(u32, u64)> {
    let ev: fwe_abi::EpollEvent = crate::uaccess::read(ptr)?;
    Ok((ev.events, ev.data))
}

/// `epoll_create1(flags)`.
///
/// # Safety
/// No pointer arguments; safe to call in any host state.
pub unsafe fn create1(flags: u64) -> i64 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: [ffi] plain host syscall; `flags` carries only EPOLL_CLOEXEC.
        crate::host::ret(unsafe { libc::syscall(libc::SYS_epoll_create1, flags as libc::c_int) })
    }
    #[cfg(not(target_os = "linux"))]
    {
        if flags & !fwe_abi::epoll::EPOLL_CLOEXEC != 0 {
            return fwe_abi::err(fwe_abi::errno::EINVAL);
        }
        let fd = crate::host::sys::kqueue();
        if fd < 0 {
            return crate::host::last_error();
        }
        // The host makes a kqueue close-on-exec; the guest's flag decides.
        let cloexec = if flags & fwe_abi::epoll::EPOLL_CLOEXEC != 0 { libc::FD_CLOEXEC } else { 0 };
        crate::host::sys::fcntl(fd, libc::F_SETFD, cloexec);
        interest(|m| m.insert(fd, Interest::new()));
        fd as i64
    }
}

/// `epoll_ctl(epfd, op, fd, event)`.
///
/// # Safety
/// `event` MUST point to a valid `epoll_event` unless `op` is `EPOLL_CTL_DEL`.
pub unsafe fn ctl(epfd: u64, op: u64, fd: u64, event: u64) -> i64 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: [guest] the host validates the guest `epoll_event` pointer.
        crate::host::ret(unsafe {
            libc::syscall(
                libc::SYS_epoll_ctl,
                epfd as libc::c_int,
                op as libc::c_int,
                fd as libc::c_int,
                event as *mut libc::c_void,
            )
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        use fwe_abi::epoll::*;
        use fwe_abi::{err, errno};
        let entry = if op == EPOLL_CTL_DEL { None } else { Some(crate::guest!(read_event(event))) };
        let _sets = sets();
        // As Linux checks, in its order: both descriptors, whether the
        // target can be watched (a file or directory is always ready, so
        // it cannot), whether the set is one, nesting, then the entry. A
        // duplicate of a set is the set.
        let (ep, target) = (set_of(epfd as i32), fd as i32);
        let epfd = ep as u64;
        if crate::host::sys::fcntl(ep, libc::F_GETFD, 0) < 0 {
            return err(errno::EBADF);
        }
        let mut st: libc::stat = crate::host::sys::zeroed();
        if crate::host::sys::fstat(target, &mut st) < 0 {
            return err(errno::EBADF);
        }
        let kind = st.st_mode & libc::S_IFMT;
        // A mounts file polls (for its namespace's changes); other files
        // and directories are always ready, so cannot be watched.
        let mounts = crate::mountwatch::is(target);
        // A program or map of bpf's (an object of fwe's in host shared
        // memory) polls, as an error ([`bpf_watched`]).
        let bpf = crate::memobj::may_be(&st) && crate::bpf::is_bpf_fd(target);
        let file = kind == libc::S_IFREG
            || crate::procfile::is(target)
            || crate::filestore::desc::of(target).is_some();
        if (file && !mounts && !bpf)
            || kind == libc::S_IFDIR
            || crate::synthdir::is_synth(target)
            || crate::anonfd::is(target)
        {
            return err(errno::EPERM);
        }
        if ep == set_of(target) || !is_epoll(ep) {
            return err(errno::EINVAL);
        }
        // `EPOLLEXCLUSIVE`: only when adding, not of a set, and with no
        // flags it cannot honour.
        if let Some((ev, _)) = entry
            && ev & EPOLLEXCLUSIVE != 0
        {
            let ok = EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLWAKEUP | EPOLLET;
            if op == EPOLL_CTL_MOD || is_epoll(target) || ev & !(ok | EPOLLEXCLUSIVE) != 0 {
                return err(errno::EINVAL);
            }
        }
        if op == EPOLL_CTL_ADD && is_epoll(target) && nesting_refused(ep, set_of(target)) {
            return err(errno::ELOOP);
        }
        let listed = interest_read(|m| m.get(&ep).and_then(|l| l.get(&target)).map(|&(ev, _)| ev));
        match op {
            EPOLL_CTL_ADD if listed.is_some() => return err(errno::EEXIST),
            EPOLL_CTL_DEL | EPOLL_CTL_MOD if listed.is_none() => return err(errno::ENOENT),
            // An exclusive entry cannot be changed, only removed.
            EPOLL_CTL_MOD if listed.is_some_and(|ev| ev & EPOLLEXCLUSIVE != 0) => {
                return err(errno::EINVAL);
            }
            EPOLL_CTL_ADD | EPOLL_CTL_DEL | EPOLL_CTL_MOD => {}
            _ => return err(errno::EINVAL),
        }
        // A mounts file or a bpf object is fwe's to watch, not the host's.
        if bpf {
            let mut w = BPF_WATCHED.lock();
            w.retain(|&(e, f)| (e, f) != (epfd as i32, fd as i32));
            if entry.is_some() {
                w.push((epfd as i32, fd as i32));
            }
        }
        let r = if mounts || bpf {
            0
        } else {
            // SAFETY: [ffi] plain host calls on the guest's descriptors.
            unsafe { ctl_kqueue(epfd, op, fd, entry.unwrap_or((0, 0))) }
        };
        // A device the host cannot watch (`/dev/zero`) is one Linux cannot
        // poll either.
        if r == err(errno::EINVAL) && kind == libc::S_IFCHR {
            return err(errno::EPERM);
        }
        if r == 0 {
            if let Some((ev, _)) = entry
                && ev & EPOLLEXCLUSIVE != 0
            {
                crate::exclusive::watch(target);
            }
            // A changed entry is looked at afresh, edge-triggered or not.
            edge_clear(epfd as i32, fd as i32);
            interest(|m| {
                if let Some(list) = m.get_mut(&(epfd as i32)) {
                    match entry {
                        Some(ev) => list.insert(fd as i32, ev),
                        None => list.remove(&(fd as i32)),
                    };
                }
            });
        }
        r
    }
}

/// Changes to epoll sets, and the taking of their events with what that
/// does to them (a one-shot entry disarmed by its report): one at a time,
/// as Linux's epoll lock makes them, so an `EPOLL_CTL_MOD` that re-arms an
/// entry is never undone by the disarming of a report taken before it (a
/// waiter that re-armed after `EAGAIN` would never be woken). The waits
/// themselves are made without it. A fork takes it before the locks of
/// the files a set watches, which are taken under it ([`hold`]).
// fork: held across a fork by `epoll::hold`.
#[cfg(not(target_os = "linux"))]
static SETS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Run `f` (a fork) holding [`SETS`] (see [`crate::fork_locked`]): taken
/// before the locks of the kinds of file a set watches (eventfds, ptys,
/// FIFOs), which the taking of a set's events takes under it without the
/// kernel lock.
pub(crate) fn hold<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(not(target_os = "linux"))]
    let _sets = sets();
    f()
}

#[cfg(not(target_os = "linux"))]
fn sets() -> std::sync::MutexGuard<'static, ()> {
    SETS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The bpf objects each set watches (set, descriptor): always in error, as
/// Linux polls a map without events of its own.
#[cfg(not(target_os = "linux"))]
pub(crate) static BPF_WATCHED: crate::kept::Kept<Vec<(i32, i32)>> =
    crate::kept::Kept::new(Vec::new());

/// Whether set `ep` watches bpf object `fd`.
#[cfg(not(target_os = "linux"))]
fn bpf_watched(ep: i32, fd: i32) -> bool {
    BPF_WATCHED.lock().contains(&(ep, fd))
}

/// Whether `fd` is an epoll descriptor (a duplicate of one too).
#[cfg(not(target_os = "linux"))]
pub fn is_epoll(fd: i32) -> bool {
    let set = set_of(fd);
    interest_read(|m| m.contains_key(&set))
}

/// The most epoll descriptors one path of nested sets can pass through
/// beyond the first (Linux's `EPOLL_MAX_NESTS`).
#[cfg(not(target_os = "linux"))]
const MAX_NESTS: usize = 4;

/// Whether adding epoll descriptor `target` to set `ep` would make a set
/// watch itself through others, or nest sets deeper than Linux allows
/// (`ELOOP`).
#[cfg(not(target_os = "linux"))]
fn nesting_refused(ep: i32, target: i32) -> bool {
    // A list names a set by whichever number of it was added.
    let aliases: Vec<(i32, i32)> = ALIASES.if_used().map(|a| a.clone()).unwrap_or_default();
    let set_of = |fd: i32| aliases.iter().find(|k| k.0 == fd).map_or(fd, |k| k.1);
    interest_read(|m| {
        let m: std::collections::HashMap<i32, Interest> = m
            .iter()
            .map(|(&ep, list)| (ep, list.iter().map(|(&fd, &v)| (set_of(fd), v)).collect()))
            .collect();
        let m = &m;
        // The longest path of sets below `from`; `None` if it reaches `ep`.
        fn down(
            m: &std::collections::HashMap<i32, Interest>,
            from: i32,
            ep: i32,
            seen: usize,
        ) -> Option<usize> {
            if from == ep {
                return None;
            }
            if seen > m.len() {
                return Some(seen);
            }
            let mut deepest = 0;
            for &fd in m.get(&from).into_iter().flat_map(|l| l.keys()) {
                if m.contains_key(&fd) {
                    deepest = deepest.max(down(m, fd, ep, seen + 1)? + 1);
                }
            }
            Some(deepest)
        }
        // The longest path of sets above `to`.
        fn up(m: &std::collections::HashMap<i32, Interest>, to: i32, seen: usize) -> usize {
            if seen > m.len() {
                return seen;
            }
            m.iter()
                .filter(|(_, l)| l.contains_key(&to))
                .map(|(&p, _)| up(m, p, seen + 1) + 1)
                .max()
                .unwrap_or(0)
        }
        match down(m, target, ep, 0) {
            None => true,
            Some(below) => below + 1 + up(m, ep, 0) > MAX_NESTS,
        }
    })
}

/// `epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize)`.
///
/// This can block, so the backend runs it outside the kernel lock.
///
/// # Safety
/// `events` MUST point to space for `maxevents` `epoll_event`s; `sigmask`, if
/// non-null, to a Linux `sigset_t` of `sigsetsize` bytes.
pub unsafe fn pwait(
    epfd: u64,
    events: u64,
    maxevents: u64,
    timeout: u64,
    sigmask: u64,
    sigsetsize: u64,
) -> i64 {
    // A negative timeout waits for ever.
    let ns = if (timeout as i32) < 0 { -1 } else { i64::from(timeout as i32) * 1_000_000 };
    let _ = (sigmask, sigsetsize);
    // SAFETY: [guest] as the caller guarantees.
    unsafe { pwait_ns(epfd, events, maxevents, ns) }
}

/// `epoll_pwait2(epfd, events, maxevents, timeout, sigmask, sigsetsize)`:
/// as `epoll_pwait`, the timeout a `timespec` (null: none).
///
/// # Safety
/// As [`pwait`].
pub unsafe fn pwait2(epfd: u64, events: u64, maxevents: u64, timeout: u64) -> i64 {
    let ns = if timeout == 0 {
        -1
    } else {
        let ts: fwe_abi::Timespec = crate::guest!(crate::uaccess::read(timeout));
        if ts.tv_sec < 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
            return fwe_abi::err(fwe_abi::errno::EINVAL);
        }
        ts.tv_sec.saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec)
    };
    // SAFETY: [guest] as the caller guarantees.
    unsafe { pwait_ns(epfd, events, maxevents, ns) }
}

/// The wait of `epoll_pwait` and `epoll_pwait2`, for `ns` nanoseconds (-1:
/// for ever).
///
/// # Safety
/// `events` MUST point to space for `maxevents` `epoll_event`s.
unsafe fn pwait_ns(epfd: u64, events: u64, maxevents: u64, ns: i64) -> i64 {
    if (maxevents as libc::c_int) <= 0 {
        return fwe_abi::err(fwe_abi::errno::EINVAL);
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: [ffi] raw Linux ABI; the host validates every pointer.
        crate::host::ret(unsafe {
            libc::syscall(
                libc::SYS_epoll_pwait,
                epfd as libc::c_int,
                events as *mut libc::c_void,
                maxevents as libc::c_int,
                if ns < 0 { -1 } else { (ns + 999_999) / 1_000_000 } as libc::c_int,
                std::ptr::null::<libc::c_void>(),
                8 as libc::size_t,
            )
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        // A set the tables know is open (`close`, `dup2` and `dup3` take it
        // out of them; one gone another way fails the host's wait with
        // `EBADF`, as Linux fails it). Anything else is closed (`EBADF`) or
        // another file (`EINVAL`).
        if !is_epoll(epfd as i32) {
            let open = crate::host::sys::fcntl(epfd as i32, libc::F_GETFD, 0) >= 0;
            return fwe_abi::err(if open { fwe_abi::errno::EINVAL } else { fwe_abi::errno::EBADF });
        }
        // A duplicate waits on its set, under the set's number.
        let epfd = set_of(epfd as i32) as u64;
        // SAFETY: [guest] the caller guarantees `events` spans `maxevents`
        // entries.
        unsafe { pwait_kqueue(epfd, events, maxevents, ns) }
    }
}

#[cfg(not(target_os = "linux"))]
unsafe fn ctl_kqueue(epfd: u64, op: u64, fd: u64, (events, data): (u32, u64)) -> i64 {
    use fwe_abi::epoll::*;

    // Normal data is all the host reads and writes: `EPOLLRDNORM` is
    // `EPOLLIN`'s filter, `EPOLLWRNORM` and `EPOLLWRBAND` `EPOLLOUT`'s.
    let want_read = events & (EPOLLIN | EPOLLRDNORM) != 0;
    let want_write = events & (EPOLLOUT | EPOLLWRNORM | EPOLLWRBAND) != 0;
    // A socket watched only for its reading side's shutting
    // (`EPOLLRDHUP`), or for nothing the host's filters tell (no reading
    // and no writing: its hang-up and error, which Linux reports
    // whatever was asked): the read filter, at a low-water mark no read
    // reaches, so it fires only at the end of the stream.
    // What it is, recorded as its filters are registered (a deletion
    // registers none).
    let kind = if op == EPOLL_CTL_DEL { Kind::Other } else { note_kind(fd as i32) };
    // A pipe or FIFO watched for neither direction: its hang-up (read
    // end) or error (write end), which Linux reports as well. Its write
    // end's read filter fires only as its readers go, its own direction
    // holding nothing to read.
    let pipe_only = !want_read && !want_write && matches!(kind, Kind::Pipe | Kind::Fifo);
    let writer = pipe_only && write_end(fd as i32);
    let hangup_only = (events & EPOLLRDHUP != 0 || !want_write)
        && !want_read
        && (kind == Kind::Socket || pipe_only && !writer);
    let extra = (if events & EPOLLONESHOT != 0 { libc::EV_ONESHOT } else { 0 })
        | (if events & EPOLLET != 0 { libc::EV_CLEAR } else { 0 });
    if crate::mqueue::is_queue(fd as i32) {
        let on = op != EPOLL_CTL_DEL && (want_read || want_write);
        // SAFETY: [ffi] the caller's guarantee, passed on.
        return unsafe { ctl_always(epfd as i32, fd as i32, on, extra, data) };
    }

    // One change per filter: a wanted one (re)added and enabled, an
    // unwanted one deleted, so a MOD that drops a direction takes effect;
    // DEL deletes both. EV_RECEIPT makes `kevent` report each change's
    // status, not readiness.
    let mut changes: Vec<libc::kevent> = Vec::with_capacity(4);
    // A change drops the filters first: the host keeps a filter's edge
    // (`EV_CLEAR`) through a later add of it, so a level-triggered entry
    // that was edge-triggered (or watched only for its hang-up) would stay
    // edge-triggered; and Linux looks at a changed entry's readiness
    // afresh, as a filter added anew does.
    if op == EPOLL_CTL_MOD {
        let urgent = tcp_socket(fd as i32).then_some(libc::EVFILT_EXCEPT);
        for filter in
            [Some(libc::EVFILT_READ), Some(libc::EVFILT_WRITE), urgent].into_iter().flatten()
        {
            changes.push(libc::kevent {
                ident: fd as libc::uintptr_t,
                filter,
                flags: libc::EV_DELETE | libc::EV_RECEIPT,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            });
        }
    }
    let mut push = |filter: i16, want: bool, lowat: Option<isize>| {
        let flags = if op != EPOLL_CTL_DEL && want {
            // The hang-up-only filter fires again only on a change (the
            // host caps the low-water mark at the receive buffer's size,
            // so a full buffer would fire it while it stays full).
            let edge = if lowat.is_some() { libc::EV_CLEAR } else { 0 };
            libc::EV_ADD | libc::EV_ENABLE | libc::EV_RECEIPT | extra | edge
        } else {
            libc::EV_DELETE | libc::EV_RECEIPT
        };
        changes.push(libc::kevent {
            ident: fd as libc::uintptr_t,
            filter,
            flags,
            fflags: if lowat.is_some() { libc::NOTE_LOWAT } else { 0 },
            data: lowat.unwrap_or(0),
            udata: data as *mut libc::c_void,
        });
    };
    push(
        libc::EVFILT_READ,
        want_read || hangup_only || writer,
        hangup_only.then_some(i32::MAX as isize),
    );
    push(libc::EVFILT_WRITE, want_write, None);
    // A TCP socket's urgent data (`EPOLLPRI`): the host's exception filter
    // for out-of-band data.
    if tcp_socket(fd as i32) {
        let flags = if op != EPOLL_CTL_DEL && events & EPOLLPRI != 0 {
            libc::EV_ADD | libc::EV_ENABLE | libc::EV_RECEIPT | extra
        } else {
            libc::EV_DELETE | libc::EV_RECEIPT
        };
        changes.push(libc::kevent {
            ident: fd as libc::uintptr_t,
            filter: libc::EVFILT_EXCEPT,
            flags,
            fflags: libc::NOTE_OOB,
            data: 0,
            udata: data as *mut libc::c_void,
        });
    }

    let mut out = changes.clone();
    // SAFETY: [ffi] both lists are valid for `changes.len()` entries; no
    // timeout.
    let n = unsafe {
        libc::kevent(
            epfd as libc::c_int,
            changes.as_ptr(),
            changes.len() as libc::c_int,
            out.as_mut_ptr(),
            out.len() as libc::c_int,
            std::ptr::null(),
        )
    };
    if n < 0 {
        return crate::host::last_error();
    }
    // A registration error (`EBADF`) is the call's; a delete's `ENOENT`
    // (a filter never registered) is not.
    for r in &out[..n as usize] {
        if r.flags & libc::EV_ERROR != 0 {
            let e = r.data as i32;
            let is_delete = r.flags & libc::EV_DELETE != 0;
            if e != 0 && !(is_delete && e == libc::ENOENT) {
                return -(crate::host::HostErrno::new(e).linux() as i64);
            }
        }
    }
    0
}

/// The sets that watch a descriptor fwe reports always ready, by an event
/// of fwe's ([`ctl_always`]): `(set, descriptor)`.
#[cfg(not(target_os = "linux"))]
pub(crate) static ALWAYS: crate::kept::Kept<Vec<(i32, i32)>> = crate::kept::Kept::new(Vec::new());

/// Watch (`on`) or stop watching descriptor `fd`, whose readiness the host
/// does not know and fwe reports as always ready to read and write (a
/// message queue's, [`crate::mqueue`]), in set `epfd`: an event of fwe's
/// (`EVFILT_USER`, the descriptor its ident), always triggered, in place of
/// the host's filters; `extra` its edge (`EV_CLEAR`: reported once) or
/// one-shot flag. The kqueue drops it only when told, as the descriptor
/// closes ([`closed`]).
///
/// # Safety
/// `epfd` is an epoll descriptor (a kqueue) of the process's.
#[cfg(not(target_os = "linux"))]
unsafe fn ctl_always(epfd: i32, fd: i32, on: bool, extra: u16, data: u64) -> i64 {
    let change = libc::kevent {
        ident: fd as libc::uintptr_t,
        filter: libc::EVFILT_USER,
        flags: if on {
            libc::EV_ADD | libc::EV_ENABLE | libc::EV_RECEIPT | extra
        } else {
            libc::EV_DELETE | libc::EV_RECEIPT
        },
        fflags: if on { libc::NOTE_TRIGGER } else { 0 },
        data: 0,
        udata: data as *mut libc::c_void,
    };
    let mut out = change;
    // SAFETY: [ffi] one change and room for its receipt; no timeout.
    let n = unsafe { libc::kevent(epfd, &change, 1, &mut out, 1, std::ptr::null()) };
    if n < 0 {
        return crate::host::last_error();
    }
    if n == 1 && out.flags & libc::EV_ERROR != 0 {
        let e = out.data as i32;
        if e != 0 && !(!on && e == libc::ENOENT) {
            return -(crate::host::HostErrno::new(e).linux() as i64);
        }
    }
    let mut a = ALWAYS.lock();
    a.retain(|&k| k != (epfd, fd));
    if on {
        a.push((epfd, fd));
    }
    0
}

/// `epoll_pwait` on a kqueue. A set that watches the read end of a named
/// FIFO, or a mounts file, waits in slices, looking between them for the
/// end of the FIFO's writers, which the host does not report
/// ([`crate::fifo`]), or a change of the mounts ([`crate::mountwatch`]),
/// and for a signal to deliver.
#[cfg(not(target_os = "linux"))]
unsafe fn pwait_kqueue(epfd: u64, events: u64, maxevents: u64, ns: i64) -> i64 {
    use fwe_abi::epoll::*;
    let ep = epfd as i32;
    let max = maxevents as usize;
    let Special { fifos, mounts, exclusive } = special(ep);
    if fifos.is_empty() && mounts.is_empty() && !exclusive.is_empty() {
        return wait_exclusive(ep, events, max, ns, &exclusive);
    }
    if fifos.is_empty() && mounts.is_empty() {
        let ready = match kevent_wait(ep, max, ns) {
            Ok(r) => r,
            Err(e) => return e,
        };
        return write_events(events, &ready);
    }
    let deadline =
        (ns >= 0).then(|| std::time::Instant::now() + std::time::Duration::from_nanos(ns as u64));
    let slice = i64::from(crate::fifo::SLICE_MS) * 1_000_000;
    loop {
        // What fwe looks at itself is taken as the host's events are
        // ([`SETS`]).
        let sets = sets();
        // FIFOs whose writers have gone, pty masters whose slave hung up.
        let mut ready: Vec<(i32, u32, u64)> = Vec::new();
        for &(fd, data, ev) in &fifos {
            // A one-shot entry already reported waits for EPOLL_CTL_MOD.
            if !armed(ep, fd) {
                continue;
            }
            // Writers gone, nothing left to read: hung up, as Linux
            // reports a pipe. A look that cannot tell ([`crate::fifo`]: a
            // read overlapped it) changes nothing, and the next slice
            // looks again.
            let Some(hung) = crate::fifo::hang_up(fd) else { continue };
            let bits = if hung { EPOLLHUP } else { 0 };
            // Edge-triggered: once per change, as Linux reports it.
            if bits != 0 && (ev & EPOLLET == 0 || edge(ep, fd, bits)) {
                ready.push((fd, bits, data));
            } else if bits == 0 {
                edge_clear(ep, fd);
            }
        }
        // Mounts files whose namespace's mounts changed; one watched for
        // reading is always readable, as a file is.
        for &(fd, data, ev) in &mounts {
            if !armed(ep, fd) {
                continue;
            }
            let mut bits = ev & READ;
            if bpf_watched(ep, fd) {
                bits = EPOLLERR;
            } else if crate::mountwatch::changed(fd) == Some(true) {
                bits |= EPOLLERR | (ev & EPOLLPRI);
            }
            if bits != 0 && !ready.iter().any(|r| r.0 == fd) {
                ready.push((fd, bits, data));
            }
        }
        ready.truncate(max);
        for &(fd, ..) in &ready {
            if fifos.iter().chain(&mounts).any(|f| f.0 == fd && f.2 & EPOLLONESHOT != 0) {
                disarm(ep, fd);
            }
        }
        drop(sets);
        let wait = if ready.is_empty() {
            match deadline {
                None => slice,
                Some(d) => {
                    let left = d.saturating_duration_since(std::time::Instant::now()).as_nanos();
                    (left.min(i64::MAX as u128) as i64).min(slice)
                }
            }
        } else {
            0
        };
        // Whatever else is ready, one entry per descriptor.
        let more = match kevent_wait(ep, max - ready.len(), wait) {
            Ok(r) => r,
            Err(e) if ready.is_empty() => return e,
            Err(_) => Vec::new(),
        };
        for (fd, bits, data) in more {
            match ready.iter_mut().find(|r| r.0 == fd) {
                Some(r) => r.1 |= bits,
                None => ready.push((fd, bits, data)),
            }
        }
        if !ready.is_empty() || deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            return write_events(events, &ready);
        }
        if crate::thread::wait_ends() {
            return fwe_abi::err(fwe_abi::errno::EINTR);
        }
    }
}

/// `epoll_pwait` on a set with entries added with `EPOLLEXCLUSIVE`
/// (`exclusive`, those for reading): of the sets a write woke, only the
/// one that takes it ([`crate::exclusive::take`]) reports it; the others
/// wait on. What is ready when the call starts is reported, as Linux
/// reports readiness to whoever asks.
#[cfg(not(target_os = "linux"))]
fn wait_exclusive(ep: i32, events: u64, max: usize, ns: i64, exclusive: &[i32]) -> i64 {
    use fwe_abi::epoll::*;
    let ready = match kevent_wait(ep, max, 0) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if !ready.is_empty() || ns == 0 {
        for &(fd, bits, _) in &ready {
            if bits & EPOLLIN != 0 && exclusive.contains(&fd) {
                crate::exclusive::take_all(fd);
            }
        }
        return write_events(events, &ready);
    }
    let deadline =
        (ns > 0).then(|| std::time::Instant::now() + std::time::Duration::from_nanos(ns as u64));
    let left = || {
        deadline.map_or(-1, |d| {
            let left = d.saturating_duration_since(std::time::Instant::now());
            left.as_nanos().min(i64::MAX as u128) as i64
        })
    };
    let mut ready = match kevent_wait(ep, max, left()) {
        Ok(r) => r,
        Err(e) => return e,
    };
    // Woken by a write to a pipe watched exclusively: only if this set
    // takes it. A hang-up or error is everyone's.
    let mut lost: Ready = Vec::new();
    ready.retain(|&(fd, bits, data)| {
        let only_input = bits & (EPOLLHUP | EPOLLERR) == 0 && bits & EPOLLIN != 0;
        if only_input && exclusive.contains(&fd) && !crate::exclusive::take(fd) {
            lost.push((fd, bits, data));
            return false;
        }
        true
    });
    if lost.is_empty() || !ready.is_empty() {
        return write_events(events, &ready);
    }
    // Another set took the write, or it is not counted yet: the host
    // wakes every set as the write is made, and the writer counts it
    // once its call returns. The host's edge is spent, so this set
    // tries again for each write counted from here on, in slices, for
    // a signal. The count is read before each try: one counted
    // between the try and the wait ends the wait at once.
    loop {
        let seen: Vec<u64> =
            lost.iter().map(|&(fd, ..)| crate::exclusive::writes(fd).unwrap_or(0)).collect();
        let taken: Ready =
            lost.iter().copied().filter(|&(fd, ..)| crate::exclusive::take(fd)).collect();
        if !taken.is_empty() {
            return write_events(events, &taken);
        }
        let ns = left();
        if ns == 0 {
            return write_events(events, &[]);
        }
        if crate::thread::wait_ends() {
            return fwe_abi::err(fwe_abi::errno::EINTR);
        }
        let slice = std::time::Duration::from_millis(10);
        let slice =
            if ns > 0 { slice.min(std::time::Duration::from_nanos(ns as u64)) } else { slice };
        crate::exclusive::wait_for_write(lost[0].0, seen[0], slice);
        // Meanwhile, what else of the set is ready.
        let others: Ready = match kevent_wait(ep, max, 0) {
            Ok(r) => r,
            Err(e) => return e,
        }
        .into_iter()
        .filter(|&(fd, bits, _)| !(exclusive.contains(&fd) && bits & (EPOLLHUP | EPOLLERR) == 0))
        .collect();
        if !others.is_empty() {
            return write_events(events, &others);
        }
    }
}

/// Write `ready` events to the guest's `events` array.
#[cfg(not(target_os = "linux"))]
fn write_events(events: u64, ready: &[(i32, u32, u64)]) -> i64 {
    for (i, &(_, bits, data)) in ready.iter().enumerate() {
        let dst = events + (i * EVENT_SIZE) as u64;
        crate::guest!(crate::uaccess::write(dst, fwe_abi::EpollEvent { events: bits, data }));
    }
    ready.len() as i64
}

/// What an edge-triggered set last reported of a FIFO the host does not
/// report on (its writers' end, bytes a probe kept), by epoll descriptor and
/// descriptor.
#[cfg(not(target_os = "linux"))]
pub(crate) static EDGES: crate::kept::Kept<Vec<(i32, i32, u32)>> =
    crate::kept::Kept::new(Vec::new());

/// A read through `fd` found nothing to read and did not end (`EAGAIN`):
/// were `fd` a FIFO's read end, its writers are there, so a hang-up an
/// edge-triggered set last reported of it was none (a probe takes a read
/// through another descriptor of the FIFO between its looks for one,
/// [`crate::fifo`]), and the next it finds is news, as Linux reports the
/// writers' going (verify/tla/FifoHangUp.tla).
#[inline(never)]
pub fn read_found_nothing(fd: i32) {
    #[cfg(target_os = "linux")]
    let _ = fd;
    #[cfg(not(target_os = "linux"))]
    if let Some(mut e) = EDGES.if_used() {
        e.retain(|k| k.1 != fd || k.2 & fwe_abi::epoll::EPOLLHUP == 0);
    }
}

/// Whether `bits` of `fd` are news to epoll set `epfd` (and note them).
#[cfg(not(target_os = "linux"))]
fn edge(epfd: i32, fd: i32, bits: u32) -> bool {
    let mut e = EDGES.lock();
    match e.iter_mut().find(|k| (k.0, k.1) == (epfd, fd)) {
        Some(k) if k.2 == bits => false,
        Some(k) => {
            k.2 = bits;
            true
        }
        None => {
            e.push((epfd, fd, bits));
            true
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn edge_clear(epfd: i32, fd: i32) {
    EDGES.lock().retain(|k| (k.0, k.1) != (epfd, fd));
    HELD.lock().retain(|k| (k.set, k.fd) != (epfd, fd));
    WRITES.lock().retain(|k| (k.0, k.1) != (epfd, fd));
}

/// What edge-triggered pipe read ends in epoll sets held when last
/// reported, and what was read of them since.
#[cfg(not(target_os = "linux"))]
pub(crate) static HELD: crate::kept::Kept<Vec<Seen>> = crate::kept::Kept::new(Vec::new());

/// A pipe's read end as an edge-triggered set last reported it
/// ([`pipe_grew`]).
#[cfg(not(target_os = "linux"))]
pub(crate) struct Seen {
    set: i32,
    fd: i32,
    /// What it held then.
    bytes: i64,
    /// The bytes this process has read through `fd` since the set first
    /// saw it, a running count ([`read_from`]).
    read: u64,
    /// `read` just before the host was asked for the events of that
    /// report: reads after it can have come after the host counted
    /// `bytes`.
    read_then: u64,
}

/// `n` bytes were read through descriptor `fd`: a pipe's read end an
/// edge-triggered set watches holds that much less than it last saw, and
/// a write that refills it is an edge, though the pipe holds no more than
/// then.
#[inline(never)]
pub fn read_from(fd: i32, n: u64) {
    #[cfg(target_os = "linux")]
    let _ = (fd, n);
    #[cfg(not(target_os = "linux"))]
    if let Some(mut h) = HELD.if_used() {
        for k in h.iter_mut().filter(|k| k.fd == fd) {
            k.read += n;
        }
    }
}

/// The reads counted so far of each pipe set `epfd` watches by edge,
/// taken just before the host is asked for its events ([`pipe_grew`]).
#[cfg(not(target_os = "linux"))]
fn reads_before(epfd: i32) -> Vec<(i32, u64)> {
    HELD.if_used()
        .map(|h| h.iter().filter(|k| k.set == epfd).map(|k| (k.fd, k.read)).collect())
        .unwrap_or_default()
}

/// The writes each set saw counted of each pipe watched exclusively it
/// watches: `(epfd, fd, writes)`.
#[cfg(not(target_os = "linux"))]
pub(crate) static WRITES: crate::kept::Kept<Vec<(i32, i32, u64)>> =
    crate::kept::Kept::new(Vec::new());

/// Whether a pipe read end `fd` holding `bytes` has had data written since
/// set `epfd` last saw it, which is an edge to Linux (the host's
/// edge-triggered read filter fires on reads too). `before` holds the
/// reads counted just before the host counted `bytes` ([`reads_before`]).
#[cfg(not(target_os = "linux"))]
fn pipe_grew(epfd: i32, fd: i32, bytes: i64, before: &[(i32, u64)]) -> bool {
    // A pipe whose writes are counted (an eventfd's, each of whose writes
    // is an edge to Linux even when the count was not 0, or one watched
    // exclusively): written to since, whatever it holds now.
    if let Some(w) = crate::specialfd::eventfd_writes(fd).or_else(|| crate::exclusive::writes(fd)) {
        let mut seen = WRITES.lock();
        return match seen.iter_mut().find(|k| (k.0, k.1) == (epfd, fd)) {
            Some(k) => {
                let grew = w > k.2;
                k.2 = w;
                grew
            }
            None => {
                seen.push((epfd, fd, w));
                true
            }
        };
    }
    // A read since that the snapshot missed (the set's first look at the
    // pipe, made after it) counts whole.
    let then = before.iter().find(|b| b.0 == fd).map_or(0, |b| b.1);
    let mut h = HELD.lock();
    match h.iter_mut().find(|k| (k.set, k.fd) == (epfd, fd)) {
        Some(k) => {
            // What it would hold had nothing been written since: what it
            // held, less every read that can have come after the host
            // counted that (a read the count did show makes no more than
            // an edge Linux would not report).
            let left = k.bytes - (k.read - k.read_then) as i64;
            k.bytes = bytes;
            k.read_then = then;
            bytes > left
        }
        None => {
            h.push(Seen { set: epfd, fd, bytes, read: 0, read_then: 0 });
            true
        }
    }
}

/// What a watched descriptor is, as far as what a set reports of it
/// depends on it.
#[cfg(not(target_os = "linux"))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    Socket,
    /// An anonymous pipe (the host gives it no device).
    Pipe,
    /// A named FIFO.
    Fifo,
    Other,
}

/// The kind of each descriptor a set of this process watches, as it was
/// when its filters were registered ([`ctl_kqueue`], which every
/// registration goes through): a set reports a descriptor only through
/// filters registered on it, and the host's `close` drops those, so the
/// kind recorded then is the kind of the descriptor a report names. It
/// spares an `fstat` per report, which were most of a browser's host calls
/// on a page load.
/// Taken outside the kernel lock (a wait's reports), so held across a fork
/// ([`crate::forklock`]).
#[cfg(not(target_os = "linux"))]
pub(crate) static KINDS: std::sync::Mutex<Option<std::collections::HashMap<i32, Kind>>> =
    std::sync::Mutex::new(None);

/// What `fd` is, looked at now.
#[cfg(not(target_os = "linux"))]
fn kind_now(fd: i32) -> Kind {
    let mut st: libc::stat = crate::host::sys::zeroed();
    if crate::host::sys::fstat(fd, &mut st) != 0 {
        return Kind::Other;
    }
    match st.st_mode & libc::S_IFMT {
        libc::S_IFSOCK => Kind::Socket,
        libc::S_IFIFO if st.st_dev == 0 => Kind::Pipe,
        libc::S_IFIFO => Kind::Fifo,
        _ => Kind::Other,
    }
}

/// Record what `fd` is, as its filters are registered.
#[cfg(not(target_os = "linux"))]
fn note_kind(fd: i32) -> Kind {
    let k = kind_now(fd);
    KINDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(Default::default)
        .insert(fd, k);
    k
}

/// What the watched `fd` a report names is ([`KINDS`]; looked at once if
/// this process has not registered it: a set registered before an exec).
#[cfg(not(target_os = "linux"))]
fn watched_kind(fd: i32) -> Kind {
    let known =
        KINDS.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(&fd).copied());
    known.unwrap_or_else(|| note_kind(fd))
}

/// Whether the watched `fd` a report names is a pipe or FIFO.
#[cfg(not(target_os = "linux"))]
fn is_pipe(fd: i32) -> bool {
    matches!(watched_kind(fd), Kind::Pipe | Kind::Fifo)
}

/// Whether `fd` is open for writing only: a pipe's write end, or a FIFO
/// opened so.
#[cfg(not(target_os = "linux"))]
fn write_end(fd: i32) -> bool {
    crate::host::sys::fcntl(fd, libc::F_GETFL, 0) & libc::O_ACCMODE == libc::O_WRONLY
}

/// Whether `fd`'s entry in set `epfd` still reports (a one-shot entry stops
/// after its first report, until `EPOLL_CTL_MOD` re-arms it).
#[cfg(not(target_os = "linux"))]
fn armed(epfd: i32, fd: i32) -> bool {
    use fwe_abi::epoll::*;
    interest_read(|m| {
        m.get(&epfd)
            .and_then(|l| l.get(&fd))
            .is_some_and(|&(ev, _)| ev & (READ | WRITE | EPOLLWRBAND | EPOLLRDHUP | EPOLLPRI) != 0)
    })
}

/// A one-shot entry has reported: like Linux, it reports nothing more (in
/// either direction) until re-armed, and a fork child rebuilds it disarmed.
#[cfg(not(target_os = "linux"))]
fn disarm(epfd: i32, fd: i32) {
    use fwe_abi::epoll::*;
    let data = interest(|m| {
        let e = m.get_mut(&epfd)?.get_mut(&fd)?;
        e.0 &= !(READ | WRITE | EPOLLWRBAND | EPOLLRDHUP | EPOLLPRI);
        Some(e.1)
    });
    let Some(data) = data else { return };
    // Both filters go (kqueue removes only the one that fired).
    // SAFETY: [ffi] plain host calls on the guest's descriptors.
    unsafe { ctl_kqueue(epfd as u64, EPOLL_CTL_DEL, fd as u64, (0, data)) };
}

/// Whether the watched `fd` a report names is a socket (what `EPOLLRDHUP`
/// and a stream's end mean differently for).
#[cfg(not(target_os = "linux"))]
fn is_socket(fd: i32) -> bool {
    watched_kind(fd) == Kind::Socket
}

/// Whether `fd` is a TCP socket (an IP stream one), whose urgent data the
/// host reports.
#[cfg(not(target_os = "linux"))]
fn tcp_socket(fd: i32) -> bool {
    let mut ty: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: [ffi] valid out-parameters.
    let stream = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut ty as *mut i32).cast(),
            &mut len,
        )
    } == 0
        && ty == libc::SOCK_STREAM;
    stream && !is_unix(fd)
}

/// Whether socket `fd` is a Unix-domain one.
#[cfg(not(target_os = "linux"))]
fn is_unix(fd: i32) -> bool {
    let mut sa: libc::sockaddr_storage = crate::host::sys::zeroed();
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: [ffi] an all-zero `sockaddr_storage` is a valid out-parameter of
    // the size given.
    let named =
        unsafe { libc::getsockname(fd, (&mut sa as *mut libc::sockaddr_storage).cast(), &mut len) };
    named == 0 && i32::from(sa.ss_family) == libc::AF_UNIX
}

/// What a wait found that the guest is not told of, and the naps of
/// [`kevent_wait`] it led to, counted with `FWE_TIMING` ([`counts`]).
#[cfg(not(target_os = "linux"))]
#[derive(Clone, Copy)]
enum Untold {
    /// A pipe fwe holds full ([`crate::fdstate::pipe_full`]) has room on
    /// the host.
    PipeFull,
    /// An edge-triggered pipe read from that holds no more than before.
    NotGrown,
    /// Readiness the guest did not ask for.
    NotAsked,
    /// A socket whose filter lets in nothing of what arrived.
    Filtered,
    /// A wait that found only such events, napped.
    Napped,
}

#[cfg(not(target_os = "linux"))]
const UNTOLD: [&str; 5] =
    ["full pipes' room", "pipes not grown", "readiness not asked for", "filtered out", "naps"];

#[cfg(not(target_os = "linux"))]
static UNTOLD_COUNTS: [std::sync::atomic::AtomicU64; UNTOLD.len()] =
    [const { std::sync::atomic::AtomicU64::new(0) }; UNTOLD.len()];

/// One more of `what`, if `FWE_TIMING` is on.
#[cfg(not(target_os = "linux"))]
#[inline]
fn untold(what: Untold) {
    if crate::timing::on() {
        UNTOLD_COUNTS[what as usize].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The events waits found that the guest is not told of, by kind, and
/// the naps they led to; `None` if there were none.
pub fn counts() -> Option<String> {
    #[cfg(target_os = "linux")]
    return None;
    #[cfg(not(target_os = "linux"))]
    {
        let found: Vec<String> = UNTOLD
            .iter()
            .zip(&UNTOLD_COUNTS)
            .map(|(name, n)| (name, n.load(std::sync::atomic::Ordering::Relaxed)))
            .filter(|&(_, n)| n > 0)
            .map(|(name, n)| format!("{name} {n}"))
            .collect();
        (!found.is_empty()).then(|| format!("epoll events not told: {}", found.join(", ")))
    }
}

/// Wait up to `ms` milliseconds (forever if negative) on kqueue `epfd` for
/// at most `room` events: `(fd, epoll bits, data)`, one per descriptor
/// (kqueue reports reading and writing separately; epoll as one event).
/// A one-shot entry that reports is disarmed.
#[cfg(not(target_os = "linux"))]
fn kevent_wait(epfd: i32, room: usize, ns: i64) -> Result<Vec<(i32, u32, u64)>, i64> {
    let deadline =
        (ns > 0).then(|| std::time::Instant::now() + std::time::Duration::from_nanos(ns as u64));
    let mut wait = ns;
    loop {
        let (ready, reported) = kevent_once(epfd, room, wait)?;
        if !ready.is_empty() || ns == 0 {
            return Ok(ready);
        }
        // What the host reports that the guest is not told of (a full
        // pipe's room, by level) is reported again at once: looked at
        // again each millisecond.
        if reported > 0 {
            untold(Untold::Napped);
            crate::thread::nap_ns(1_000_000);
        }
        // Nothing the guest asked for (or the events went to another
        // thread's wait): wait on, for what is left of the time (Linux never
        // returns no events before it is up).
        if let Some(d) = deadline {
            let left = d.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Ok(ready);
            }
            wait = left.as_nanos().clamp(1, i64::MAX as u128) as i64;
        }
    }
}

/// Ready descriptors: `(fd, epoll bits, data)`.
#[cfg(not(target_os = "linux"))]
type Ready = Vec<(i32, u32, u64)>;

/// One `kevent` wait for [`kevent_wait`]: the events as the guest asked
/// for them, and how many the host reported. Events the guest is not told
/// of (a full pipe's room) take no place of `room`: the events after them
/// are taken too, without waiting.
#[cfg(not(target_os = "linux"))]
fn kevent_once(epfd: i32, room: usize, ns: i64) -> Result<(Ready, usize), i64> {
    let (mut ready, mut reported) = kevent_take(epfd, room, ns)?;
    let mut last = reported;
    for _ in 0..4 {
        if ready.len() >= room || last <= ready.len() {
            break;
        }
        // Taken events are the guest's now (an edge-triggered one is not
        // reported again): a failure here (a signal ending the call) ends
        // the taking, not the call.
        let Ok((more, n)) = kevent_take(epfd, room - ready.len(), 0) else { break };
        if n == 0 {
            break;
        }
        reported += n;
        last = n;
        for (fd, bits, data) in more {
            match ready.iter_mut().find(|r| r.0 == fd) {
                Some(r) => r.1 |= bits,
                None => ready.push((fd, bits, data)),
            }
        }
    }
    // A socket whose filter lets in nothing of what arrived is not
    // readable ([`crate::net::filtered_readable`]); reported by the host
    // still, it is looked at again as [`kevent_wait`] looks.
    if crate::sockfilter::any() {
        for r in ready.iter_mut().filter(|r| r.1 & READ != 0) {
            if matches!(crate::net::filtered_readable(r.0), Some((false, _))) {
                untold(Untold::Filtered);
                r.1 &= !READ;
            }
        }
        ready.retain(|r| r.1 != 0);
    }
    Ok((ready, reported))
}

/// What a readable descriptor reports (of what it was asked), and a
/// writable one: normal data is all there is.
#[cfg(not(target_os = "linux"))]
const READ: u32 = fwe_abi::epoll::EPOLLIN | fwe_abi::epoll::EPOLLRDNORM;
#[cfg(not(target_os = "linux"))]
const WRITE: u32 = fwe_abi::epoll::EPOLLOUT | fwe_abi::epoll::EPOLLWRNORM;

/// One `kevent` wait of [`kevent_once`].
#[cfg(not(target_os = "linux"))]
fn kevent_take(epfd: i32, room: usize, ns: i64) -> Result<(Ready, usize), i64> {
    use fwe_abi::epoll::*;
    if room == 0 {
        return Ok((Vec::new(), 0));
    }
    let mut out: Vec<libc::kevent> = vec![
        libc::kevent {
            ident: 0,
            filter: 0,
            flags: 0,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        room
    ];
    // The wait is for the kqueue to have events, or a signal for the
    // guest, however soon it lands ([`crate::thread::wait_ready`]); the
    // events are then taken without waiting. The wait is in whole
    // milliseconds, rounded up.
    if ns != 0 {
        let ms =
            if ns < 0 { -1 } else { (ns as u64).div_ceil(1_000_000).min(i32::MAX as u64) as i32 };
        let mut kq = [libc::pollfd { fd: epfd, events: libc::POLLIN, revents: 0 }];
        match crate::thread::wait_ready(&mut kq, ms) {
            Ok(0) => return Ok((Vec::new(), 0)),
            Ok(_) => {}
            Err(e) => return Err(fwe_abi::err(e)),
        }
    }
    // From the taking of the events to the disarming of the one-shot
    // entries they report.
    let _sets = sets();
    let before = reads_before(epfd);
    let ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: [ffi] `out` holds `room` entries; `ts` is a valid timespec.
    let n = unsafe {
        libc::kevent(epfd, std::ptr::null(), 0, out.as_mut_ptr(), room as libc::c_int, &ts)
    };
    if n < 0 {
        return Err(crate::host::last_error());
    }
    let mut ready: Vec<(i32, u32, u64)> = Vec::with_capacity(n as usize);
    // Ends of the stream seen, per descriptor: (reading, writing).
    let mut ends: Vec<(i32, bool, bool)> = Vec::new();
    for ev in &out[..n as usize] {
        let fd = ev.ident as i32;
        let eof = ev.flags & libc::EV_EOF != 0;
        let mut bits: u32 = 0;
        match ev.filter {
            // At its end, as Linux reports it: a socket whose reading side
            // is shut is readable (reads return 0) and says so; a pipe or
            // terminal whose writers have gone has hung up, readable only
            // while data is left.
            // Hung up too once shut both ways, as a Unix socket whose peer
            // has gone is ([`crate::net::hung_up`]).
            libc::EVFILT_READ if eof && is_socket(fd) => {
                bits |= READ | EPOLLRDHUP | if crate::net::hung_up(fd) { EPOLLHUP } else { 0 }
            }
            // A pipe's write end whose readers have gone is in error.
            libc::EVFILT_READ if eof && is_pipe(fd) && write_end(fd) => bits |= EPOLLERR,
            libc::EVFILT_READ if eof => bits |= EPOLLHUP | if ev.data > 0 { READ } else { 0 },
            // Edge-triggered, a pipe is readable anew only once written to.
            libc::EVFILT_READ
                if ev.flags & libc::EV_CLEAR != 0
                    && is_pipe(fd)
                    && !pipe_grew(epfd, fd, ev.data as i64, &before) =>
            {
                untold(Untold::NotGrown)
            }
            libc::EVFILT_READ => bits |= READ,
            // A pipe whose readers have gone is an error to write to; a
            // socket whose writing side is shut stays writable (a write
            // fails at once).
            libc::EVFILT_WRITE if eof && !is_socket(fd) => bits |= WRITE | EPOLLERR,
            // A pipe given less than the host's capacity is not writable
            // while full, which the host does not know.
            libc::EVFILT_WRITE if crate::fdstate::pipe_full(fd) => untold(Untold::PipeFull),
            // A socket's priority band is writable as its normal data is.
            libc::EVFILT_WRITE => bits |= WRITE | if is_socket(fd) { EPOLLWRBAND } else { 0 },
            // Urgent data waits.
            libc::EVFILT_EXCEPT if ev.fflags & libc::NOTE_OOB != 0 => bits |= EPOLLPRI,
            // The end of the socket's stream, which the filter reports as
            // well, for as long as it lasts: no urgent data follows it, so
            // the filter is off until the next `epoll_ctl` of the socket.
            libc::EVFILT_EXCEPT => stop_urgent_watch(epfd, fd),
            // A descriptor fwe reports always ready ([`ctl_always`]).
            libc::EVFILT_USER => bits |= READ | WRITE,
            _ => {}
        }
        if ev.flags & libc::EV_ERROR != 0 {
            bits |= EPOLLERR;
        }
        if eof {
            match ends.iter_mut().find(|e| e.0 == fd) {
                Some(e) => {
                    e.1 |= ev.filter == libc::EVFILT_READ;
                    e.2 |= ev.filter == libc::EVFILT_WRITE;
                }
                None => {
                    ends.push((fd, ev.filter == libc::EVFILT_READ, ev.filter == libc::EVFILT_WRITE))
                }
            }
        }
        match ready.iter_mut().find(|r| r.0 == fd) {
            Some(r) => r.1 |= bits,
            None => ready.push((fd, bits, ev.udata as u64)),
        }
    }
    // A socket shut both ways has hung up. Only what was asked for is
    // reported, and the error and hang-up always (as Linux reports them).
    for r in &mut ready {
        if ends.iter().any(|&(fd, read, write)| fd == r.0 && read && write) && is_socket(r.0) {
            r.1 |= EPOLLHUP;
        }
        let asked = interest_read(|m| m.get(&epfd).and_then(|l| l.get(&r.0)).map(|&(ev, _)| ev));
        let found = r.1;
        r.1 &= asked.unwrap_or(!0) | EPOLLERR | EPOLLHUP;
        if found != 0 && r.1 == 0 {
            untold(Untold::NotAsked);
        }
    }
    ready.retain(|r| r.1 != 0);
    for &(fd, ..) in &ready {
        let oneshot = interest_read(|m| {
            m.get(&epfd).and_then(|l| l.get(&fd)).is_some_and(|&(ev, _)| ev & EPOLLONESHOT != 0)
        });
        if oneshot {
            disarm(epfd, fd);
        }
    }
    Ok((ready, n as usize))
}

/// Turn off the urgent data filter of socket `fd` in kqueue `epfd`.
#[cfg(not(target_os = "linux"))]
fn stop_urgent_watch(epfd: i32, fd: i32) {
    let off = libc::kevent {
        ident: fd as libc::uintptr_t,
        filter: libc::EVFILT_EXCEPT,
        flags: libc::EV_DISABLE | libc::EV_RECEIPT,
        fflags: libc::NOTE_OOB,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    let mut out = off;
    // SAFETY: [ffi] one valid change and room for its receipt; no timeout.
    unsafe { libc::kevent(epfd, &off, 1, &mut out, 1, std::ptr::null()) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use fwe_abi::epoll::*;

    /// The interest lists are the process's (a rebuild replaces them all,
    /// as a fork child does): the tests take turns.
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn turn() -> std::sync::MutexGuard<'static, ()> {
        TURN.lock().unwrap_or_else(|e| e.into_inner())
    }

    // A Linux host takes its own `epoll_event` (packed on x86-64); a macOS
    // host goes through the translation, which takes the arm64 guest's.
    #[cfg(target_os = "linux")]
    type Event = libc::epoll_event;
    #[cfg(not(target_os = "linux"))]
    type Event = fwe_abi::EpollEvent;

    #[cfg(target_os = "linux")]
    fn event(events: u32, data: u64) -> Event {
        libc::epoll_event { events, u64: data }
    }
    #[cfg(not(target_os = "linux"))]
    fn event(events: u32, data: u64) -> Event {
        fwe_abi::EpollEvent { events, data }
    }
    #[cfg(target_os = "linux")]
    fn data(e: &Event) -> u64 {
        e.u64
    }
    #[cfg(not(target_os = "linux"))]
    fn data(e: &Event) -> u64 {
        e.data
    }

    /// A TCP socket's urgent data is `EPOLLPRI`.
    #[test]
    fn urgent_data_is_epollpri() {
        let _turn = turn();
        // SAFETY: [ffi] plain host calls on sockets made here, with valid
        // addresses and lengths.
        let (srv, cli, conn) = unsafe {
            let srv = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            let mut a: libc::sockaddr_in = std::mem::zeroed();
            #[cfg(not(target_os = "linux"))]
            {
                a.sin_len = 16;
            }
            a.sin_family = libc::AF_INET as libc::sa_family_t;
            a.sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();
            let mut len = 16 as libc::socklen_t;
            libc::bind(srv, (&a as *const libc::sockaddr_in).cast(), len);
            libc::getsockname(srv, (&mut a as *mut libc::sockaddr_in).cast(), &mut len);
            libc::listen(srv, 1);
            let cli = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            libc::connect(cli, (&a as *const libc::sockaddr_in).cast(), len);
            (srv, cli, libc::accept(srv, std::ptr::null_mut(), std::ptr::null_mut()))
        };
        // SAFETY: [guest] create1 takes no pointers.
        let ep = unsafe { create1(0) };
        let reg = event(EPOLLPRI, 5);
        // SAFETY: [guest] a valid epoll_event.
        let r = unsafe { ctl(ep as u64, EPOLL_CTL_ADD, conn as u64, &reg as *const _ as u64) };
        assert_eq!(r, 0);
        let mut got = [event(0, 0); 2];
        // SAFETY: [guest] room for 2 events.
        assert_eq!(unsafe { pwait(ep as u64, got.as_mut_ptr() as u64, 2, 0, 0, 0) }, 0);
        // SAFETY: [ffi] a one-byte local buffer.
        assert_eq!(unsafe { libc::send(cli, b"!".as_ptr().cast(), 1, libc::MSG_OOB) }, 1);
        // SAFETY: [guest] room for 2 events.
        assert_eq!(unsafe { pwait(ep as u64, got.as_mut_ptr() as u64, 2, 1000, 0, 0) }, 1);
        assert_eq!({ got[0].events } & EPOLLPRI, EPOLLPRI);
        closed(ep as i32);
        for fd in [srv, cli, conn, ep as i32] {
            crate::host::sys::close(fd);
        }
    }

    /// A one-shot entry re-armed while another thread takes the set's
    /// events stays armed: the arming the last `EPOLL_CTL_MOD` made is
    /// reported, by that thread's wait or a later one (async-io re-arms a
    /// source from the thread that got `EAGAIN`, while its reactor waits).
    #[test]
    fn a_re_arming_is_never_undone_by_a_report_taken_before_it() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let _turn = turn();
        let mut fds = [0i32; 2];
        assert_eq!(crate::host::sys::pipe(&mut fds), 0);
        let (rd, wr) = (fds[0], fds[1]);
        // Readable throughout: never read.
        assert_eq!(crate::host::sys::write(wr, b"x"), 1);
        // SAFETY: [guest] create1 takes no pointers.
        let ep = unsafe { create1(0) } as u64;
        let arm = |op, data| {
            let reg = event(EPOLLIN | EPOLLONESHOT, data);
            // SAFETY: [guest] a valid epoll_event.
            assert_eq!(unsafe { ctl(ep, op, rd as u64, &reg as *const _ as u64) }, 0);
        };
        let take = |ms| {
            let mut got = [event(0, 0); 4];
            // SAFETY: [guest] room for 4 events.
            let n = unsafe { pwait(ep, got.as_mut_ptr() as u64, 4, ms, 0, 0) };
            got[..n.max(0) as usize].iter().map(data).collect::<Vec<u64>>()
        };
        arm(EPOLL_CTL_ADD, 0);
        for round in 0..300u64 {
            let stop = AtomicBool::new(false);
            let last = round * 100 + 99;
            let seen = std::thread::scope(|s| {
                let waiter = s.spawn(|| {
                    let mut seen = Vec::new();
                    while !stop.load(Ordering::Acquire) {
                        seen.extend(take(5));
                    }
                    seen
                });
                for i in 0..100 {
                    arm(EPOLL_CTL_MOD, round * 100 + i);
                }
                stop.store(true, Ordering::Release);
                waiter.join().unwrap()
            });
            let after = take(0);
            assert!(
                seen.contains(&last) || after.contains(&last),
                "round {round}: the last arming ({last}) went unreported (the waiter saw {:?}, a \
                 wait after it {after:?})",
                seen.iter().rev().take(4).collect::<Vec<_>>()
            );
        }
        closed(ep as i32);
        for fd in [rd, wr, ep as i32] {
            crate::host::sys::close(fd);
        }
    }

    /// A pipe watched edge-triggered is readable anew when written to after
    /// a read drained it, though it holds less than when last reported
    /// (Go's runtime reads a child's output so); the read itself is no
    /// edge.
    #[test]
    fn a_drained_pipe_written_again_is_an_edge() {
        let _turn = turn();
        let mut fds = [0i32; 2];
        assert_eq!(crate::host::sys::pipe(&mut fds), 0);
        let (rd, wr) = (fds[0], fds[1]);
        // SAFETY: [guest] create1 takes no pointers.
        let ep = unsafe { create1(0) };
        let reg = event(EPOLLIN | EPOLLET, 9);
        // SAFETY: [guest] a valid epoll_event.
        assert_eq!(unsafe { ctl(ep as u64, EPOLL_CTL_ADD, rd as u64, &reg as *const _ as u64) }, 0);
        let mut got = [event(0, 0); 2];
        // SAFETY: [guest] room for 2 events.
        let mut wait = |ms| unsafe { pwait(ep as u64, got.as_mut_ptr() as u64, 2, ms, 0, 0) };
        let write = |n: usize| {
            // SAFETY: [ffi] a local buffer of `n` bytes.
            unsafe { libc::write(wr, [7u8; 8].as_ptr().cast(), n) }
        };
        let mut buf = [0u8; 8];
        for round in 0..3 {
            assert_eq!(write(4), 4);
            assert_eq!(wait(1000), 1, "write {round}");
            // Drained, as the guest's read counts it.
            let n = crate::host::sys::read(rd, &mut buf);
            assert_eq!(n, 4);
            crate::linux_result(fwe_abi::nr::READ, &[rd as u64, 0, 8, 0, 0, 0], n as i64);
            assert_eq!(wait(0), 0, "after the read {round}");
            // Less than the pipe held when last reported.
            assert_eq!(write(2), 2);
            assert_eq!(wait(1000), 1, "a smaller write {round}");
            let n = crate::host::sys::read(rd, &mut buf);
            assert_eq!(n, 2);
            crate::linux_result(fwe_abi::nr::READ, &[rd as u64, 0, 8, 0, 0, 0], n as i64);
        }
        closed(ep as i32);
        for fd in [rd, wr, ep as i32] {
            crate::host::sys::close(fd);
        }
    }

    /// An eventfd watched edge-triggered raises a new edge on every write,
    /// whether or not its count was 0, as Linux's wakes its waiters on
    /// each; with nothing written, none.
    #[test]
    fn eventfd_edge_on_every_write() {
        let _turn = turn();
        // SAFETY: [guest] no pointers.
        let efd = unsafe { crate::specialfd::eventfd2(0, fwe_abi::eventfd::EFD_NONBLOCK) } as i32;
        assert!(efd >= 0);
        let write = |v: u64| {
            // SAFETY: [ffi] 8 readable bytes; a Linux host's eventfd is its
            // own.
            unsafe {
                crate::specialfd::try_write(efd, (&raw const v) as u64, 8)
                    .unwrap_or_else(|| libc::write(efd, (&raw const v).cast(), 8) as i64)
            }
        };
        // SAFETY: [guest] create1 takes no pointers.
        let ep = unsafe { create1(0) };
        let reg = event(EPOLLIN | EPOLLET, 9);
        // SAFETY: [guest] a valid epoll_event.
        let r = unsafe { ctl(ep as u64, EPOLL_CTL_ADD, efd as u64, &reg as *const _ as u64) };
        assert_eq!(r, 0);
        let mut got = [event(0, 0); 2];
        let mut wait = |ms: u64| {
            // SAFETY: [guest] room for 2 events.
            unsafe { pwait(ep as u64, got.as_mut_ptr() as u64, 2, ms, 0, 0) }
        };
        assert_eq!(wait(0), 0);
        // What the edge depends on, said when one is missed.
        let state = || {
            let mut bytes = 0i32;
            // SAFETY: [ffi] FIONREAD writes one int.
            unsafe { libc::ioctl(efd, libc::FIONREAD, &mut bytes) };
            #[cfg(not(target_os = "linux"))]
            let seen = WRITES.lock().iter().filter(|k| (k.0, k.1) == (ep as i32, efd)).count();
            #[cfg(target_os = "linux")]
            let seen = 0;
            format!(
                "set {ep}, eventfd {efd}: writes {:?}, edge records {seen}, watched {:?}, \
                 pipe bytes {bytes}",
                crate::specialfd::eventfd_writes(efd),
                watches(ep as i32, efd),
            )
        };
        for round in 0..3 {
            assert_eq!(write(1), 8);
            let n = wait(1000);
            assert_eq!(n, 1, "write {round}: {}", state());
            let n = wait(0);
            assert_eq!(n, 0, "after write {round}: {}", state());
        }
        closed(ep as i32);
        assert_eq!(crate::specialfd::try_close(efd).unwrap_or(0), 0);
        crate::host::sys::close(ep as i32);
    }

    /// A pipe whose read end becomes readable once data is written, observed
    /// through the epoll translation on either host.
    #[test]
    fn pipe_readiness_round_trip() {
        let _turn = turn();
        let mut fds = [0i32; 2];
        assert_eq!(crate::host::sys::pipe(&mut fds), 0);
        let (rd, wr) = (fds[0], fds[1]);

        // SAFETY: [guest] create1 takes no pointers.
        let ep = unsafe { create1(0) };
        assert!(ep >= 0, "epoll_create1 failed: {ep}");

        let reg = event(EPOLLIN, 0x0123_4567_89ab_cdef);
        let reg_ptr = &reg as *const _ as u64;
        // SAFETY: [guest] `reg_ptr` points to a valid epoll_event for the add.
        let r = unsafe { ctl(ep as u64, EPOLL_CTL_ADD, rd as u64, reg_ptr) };
        assert_eq!(r, 0, "epoll_ctl ADD failed: {r}");

        // Nothing written yet: a zero timeout returns no events.
        let mut got = [event(0, 0); 4];
        let got_ptr = got.as_mut_ptr() as u64;
        // SAFETY: [guest] `got` has room for 4 events.
        let n = unsafe { pwait(ep as u64, got_ptr, 4, 0, 0, 0) };
        assert_eq!(n, 0, "expected no readiness before write, got {n}");

        // Write a byte; the read end becomes readable.
        assert_eq!(crate::host::sys::write(wr, b"x"), 1);
        // SAFETY: [guest] `got` has room for 4 events.
        let n = unsafe { pwait(ep as u64, got_ptr, 4, 1000, 0, 0) };
        assert_eq!(n, 1, "expected one ready fd, got {n}");
        let ev = got[0];
        assert_eq!({ ev.events } & EPOLLIN, EPOLLIN);
        assert_eq!(data(&ev), 0x0123_4567_89ab_cdef);

        closed(ep as i32);
        crate::host::sys::close(rd);
        crate::host::sys::close(wr);
        crate::host::sys::close(ep as i32);
    }

    /// A pipe's ends watched for nothing report what Linux reports always:
    /// the read end's hang-up once its writers go, the write end's error
    /// once its readers go, and nothing before, a partly filled pipe
    /// included.
    #[test]
    fn a_pipe_watched_for_nothing_reports_its_end() {
        let _turn = turn();
        let (mut p, mut q) = ([0i32; 2], [0i32; 2]);
        assert_eq!(crate::host::sys::pipe(&mut p), 0);
        assert_eq!(crate::host::sys::pipe(&mut q), 0);
        // SAFETY: [guest] create1 takes no pointers.
        let ep = unsafe { create1(0) };
        assert!(ep >= 0);
        for (fd, data) in [(p[0], 1), (q[1], 2)] {
            let reg = event(0, data);
            // SAFETY: [guest] a valid event pointer.
            let r = unsafe { ctl(ep as u64, EPOLL_CTL_ADD, fd as u64, &reg as *const _ as u64) };
            assert_eq!(r, 0);
        }
        let mut got = [event(0, 0); 4];
        let gp = got.as_mut_ptr() as u64;
        assert_eq!(crate::host::sys::write(p[1], b"x"), 1);
        assert_eq!(crate::host::sys::write(q[1], b"x"), 1);
        // SAFETY: [guest] room for 4 events.
        assert_eq!(unsafe { pwait(ep as u64, gp, 4, 0, 0, 0) }, 0);

        crate::host::sys::close(p[1]);
        crate::host::sys::close(q[0]);
        // SAFETY: [guest] room for 4 events.
        let n = unsafe { pwait(ep as u64, gp, 4, 1000, 0, 0) };
        let mut seen: Vec<(u64, u32)> =
            got[..n.max(0) as usize].iter().map(|e| (data(e), { e.events })).collect();
        seen.sort();
        assert_eq!(seen, [(1, EPOLLHUP), (2, EPOLLERR)]);

        closed(ep as i32);
        crate::host::sys::close(p[0]);
        crate::host::sys::close(q[1]);
        crate::host::sys::close(ep as i32);
    }

    #[test]
    fn mod_and_del() {
        let _turn = turn();
        let mut fds = [0i32; 2];
        assert_eq!(crate::host::sys::pipe(&mut fds), 0);
        let (rd, wr) = (fds[0], fds[1]);
        // SAFETY: [guest] create1 takes no pointers.
        let ep = unsafe { create1(EPOLL_CLOEXEC) };
        assert!(ep >= 0);

        // Register for EPOLLOUT only (read end is never writable): no readiness.
        let reg = event(EPOLLOUT, 1);
        let p = &reg as *const _ as u64;
        // SAFETY: [guest] valid event pointer.
        assert_eq!(unsafe { ctl(ep as u64, EPOLL_CTL_ADD, rd as u64, p) }, 0);

        assert_eq!(crate::host::sys::write(wr, b"x"), 1);
        let mut got = [event(0, 0); 2];
        let gp = got.as_mut_ptr() as u64;
        // SAFETY: [guest] room for 2 events.
        assert_eq!(unsafe { pwait(ep as u64, gp, 2, 0, 0, 0) }, 0);

        // Modify to watch EPOLLIN: now the readable read end shows up.
        let reg = event(EPOLLIN, 7);
        let p = &reg as *const _ as u64;
        // SAFETY: [guest] valid event pointer.
        assert_eq!(unsafe { ctl(ep as u64, EPOLL_CTL_MOD, rd as u64, p) }, 0);
        // SAFETY: [guest] room for 2 events.
        let n = unsafe { pwait(ep as u64, gp, 2, 1000, 0, 0) };
        assert_eq!(n, 1);
        assert_eq!(data(&got[0]), 7);

        // Delete the registration: no more readiness.
        // SAFETY: [guest] DEL ignores the event pointer.
        assert_eq!(unsafe { ctl(ep as u64, EPOLL_CTL_DEL, rd as u64, 0) }, 0);
        // SAFETY: [guest] room for 2 events.
        assert_eq!(unsafe { pwait(ep as u64, gp, 2, 0, 0, 0) }, 0);

        closed(ep as i32);
        crate::host::sys::close(rd);
        crate::host::sys::close(wr);
        crate::host::sys::close(ep as i32);
    }

    /// A fork child rebuilds an epoll descriptor it did not inherit (a
    /// kqueue) from the recorded interest list, at the same number, and a
    /// duplicate of it at its number, the same set. The test uses high
    /// numbers of its own, so tests running alongside never open a
    /// descriptor there, and restores only its own records.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn interest_list_survives_a_rebuild() {
        let _turn = turn();
        const EP: i32 = 900;
        const COPY: i32 = 901;
        let mut fds = [0i32; 2];
        assert_eq!(crate::host::sys::pipe(&mut fds), 0);
        // SAFETY: [ffi] create1 takes no pointers; the kqueue moves to EP.
        unsafe {
            let ep = create1(0) as i32;
            closed(ep);
            assert_eq!(libc::dup2(ep, EP), EP);
            libc::close(ep);
            libc::fcntl(EP, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        interest(|m| m.insert(EP, Interest::new()));
        assert_eq!(crate::host::sys::dup2(EP, COPY), COPY);
        duplicated(EP, COPY);
        let reg = event(EPOLLIN, 77);
        // SAFETY: [guest] a valid event pointer.
        let r = unsafe { ctl(EP as u64, EPOLL_CTL_ADD, fds[0] as u64, &reg as *const _ as u64) };
        assert_eq!(r, 0);
        // What save writes, for this descriptor alone.
        let mut e = crate::snapshot::Enc::new();
        e.u64(1);
        e.bool(crate::snapshot::cloexec(EP));
        let only = std::collections::HashMap::from([(EP, interest(|m| m[&EP].clone()))]);
        crate::snapshot::fd_map(&mut e, &only, |e, list| {
            e.u64(list.len() as u64);
            for (&fd, &(events, data)) in list {
                e.i32(fd);
                e.u32(events);
                e.u64(data);
            }
        });
        e.u64(1);
        e.i32(COPY);
        e.i32(EP);
        e.bool(false);
        // As in a child: the kqueue is gone, under both numbers.
        crate::host::sys::close(EP);
        crate::host::sys::close(COPY);
        let bytes = e.into_bytes();
        let mut d = crate::snapshot::Dec::new(&bytes);
        restore(&mut d);
        assert!(d.finish().is_ok());
        assert_eq!(crate::host::sys::fcntl(EP, libc::F_GETFD, 0), libc::FD_CLOEXEC);
        assert_eq!(crate::host::sys::write(fds[1], b"x"), 1);
        let mut got = [event(0, 0); 1];
        // SAFETY: [guest] room for one event.
        assert_eq!(unsafe { pwait(EP as u64, got.as_mut_ptr() as u64, 1, 1000, 0, 0) }, 1);
        assert_eq!(data(&got[0]), 77);
        // The duplicate is the same set, which outlives the first number.
        closed(EP);
        crate::host::sys::close(EP);
        let mut got = [event(0, 0); 1];
        // SAFETY: [guest] room for one event.
        assert_eq!(unsafe { pwait(COPY as u64, got.as_mut_ptr() as u64, 1, 1000, 0, 0) }, 1);
        assert_eq!(data(&got[0]), 77);
        closed(COPY);
        crate::host::sys::close(COPY);
        crate::host::sys::close(fds[0]);
        crate::host::sys::close(fds[1]);
    }

    #[test]
    fn bad_maxevents_is_einval() {
        let _turn = turn();
        // SAFETY: [guest] create1 takes no pointers.
        let ep = unsafe { create1(0) };
        assert!(ep >= 0);
        // SAFETY: [guest] maxevents 0 is rejected before any pointer use.
        let r = unsafe { pwait(ep as u64, 0, 0, 0, 0, 0) };
        assert_eq!(r, fwe_abi::err(fwe_abi::errno::EINVAL));
        closed(ep as i32);
        crate::host::sys::close(ep as i32);
    }
}
