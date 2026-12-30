//! Linux's NT synchronization objects: the `/dev/ntsync` device, through
//! which Wine's ntdll and wineserver keep Windows' semaphores, mutexes and
//! events and wait on them in the waiting process, not in wineserver.
//!
//! An open of the device is an *instance*: the descriptor is the device
//! node's own, and the instance's state is a host shared memory object
//! with no name (fwe's descriptor, out of the guest's range), which every
//! process holding a descriptor of the instance maps. The device makes
//! objects (`NTSYNC_IOC_CREATE_SEM`, `_MUTEX`, `_EVENT`), each a
//! descriptor of its own (an anonymous one, [`crate::anonfd`]) and a host
//! shared memory object of its own holding its state, as one word; a
//! process given the descriptor (`fork`, `SCM_RIGHTS`, `execve`) is given
//! the memory with it ([`crate::scm`]'s bundle), and the host frees it
//! with the last descriptor, as Linux frees an object with its last file.
//!
//! The instance's memory holds a lock ([`crate::procstore::hold_word`]:
//! taken over from a holder that has died) and a slot for each wait that
//! sleeps. Every change of an object is one store under the lock. A wait
//! takes what it waits for under the lock if it can (any one of its
//! objects, in order, then the alert; or all of them at once); otherwise
//! it fills in a slot (the objects it waits for, by their instance-wide
//! ids, and its owner), marked waiting before it lets go of the lock, and
//! sleeps on the slot's word (a shared host address wait). A post (a
//! semaphore released, an event set or pulsed, a mutex let go or its
//! owner killed) serves the waiting slots that list the object, oldest
//! first, still under the lock, as Linux's driver hands objects to its
//! waiters: a wait whose owner still runs and that can have what it waits
//! for now has it taken for it and is marked done, with the index and
//! status it returns. A wait for all of objects this process does not all
//! map is marked woken instead, to try again itself (and for a pulse, with
//! the pulsed event counted as set for that try). A sleeper looks at its
//! objects again at each slice's end ([`crate::futex::SIGNAL_CHECK`]),
//! without the lock, and tries again if what it waits for is there: a
//! poster killed between its store and its serving (the host's `SIGKILL`,
//! from outside fwe) leaves it a slice late, never asleep for good. A
//! waiter that tries again, or whose wait ends (its timeout, a signal),
//! looks at its slot under the lock first: one marked done was served.
//! `verify/tla/NtSync.tla` checks this.
//!
//! A slot is its owner's, a process known by its host pid and start time:
//! one whose owner has gone is freed by the next process that looks for a
//! free slot, and a process frees its own as it runs another program.

#[cfg(target_os = "macos")]
use fwe_abi::ntsync as nt;
#[cfg(target_os = "macos")]
use fwe_abi::{err, errno};

/// The device's numbers: a misc device (major 10), as Linux's is.
pub fn node() -> crate::devnodes::Node {
    crate::devnodes::Node { kind: crate::devnodes::S_IFCHR, major: 10, minor: 242 }
}

/// Whether `n` is the device's node (fwe's on macOS; on Linux the host's
/// own device is the guest's).
pub fn is_node(n: crate::devnodes::Node) -> bool {
    present() && n == node()
}

/// The backend runs guest code in fwe's VM, whose processes have no
/// device: their synchronization stays wineserver's, as before the
/// device was fwe's (a change of what VM processes do is verified on the
/// real hypervisor first, which has not run it).
static ABSENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether `/dev/ntsync` is fwe's to show: natively, on macOS.
pub fn present() -> bool {
    cfg!(target_os = "macos") && !ABSENT.load(std::sync::atomic::Ordering::Relaxed)
}

/// The backend runs guest code in fwe's VM: there is no device.
pub fn absent() {
    ABSENT.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Device node descriptor `fd` was just opened: it is a new instance.
pub fn opened(fd: i32) -> Result<(), i32> {
    #[cfg(target_os = "macos")]
    return imp::opened(fd);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = fd;
        Ok(())
    }
}

/// System call `nr` with arguments `a` (as the host is given them), if it
/// is one on a descriptor of the device or of an object: the requests,
/// and Linux's refusals of reads and writes (`EINVAL`: neither file
/// has them). `None` for any other call.
pub fn io(nr: u64, a: &[u64; 6]) -> Option<i64> {
    #[cfg(target_os = "macos")]
    return imp::io(nr, a);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (nr, a);
        None
    }
}

/// Whether `fd` is a descriptor of the device or of an object: files with
/// no wait of their own, which `epoll` refuses ([`crate::anonfd::is`]).
pub fn is(fd: i32) -> bool {
    #[cfg(target_os = "macos")]
    return imp::is(fd);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = fd;
        false
    }
}

/// What `/proc/self/fd` shows for an object's descriptor: Linux's
/// anonymous inode, `ntsync`.
pub fn is_object(fd: i32) -> bool {
    #[cfg(target_os = "macos")]
    return imp::is_object(fd);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = fd;
        false
    }
}

/// `fd` is closed: what it held of an instance or an object is let go.
pub fn closed(fd: i32) {
    #[cfg(target_os = "macos")]
    imp::closed(fd);
    #[cfg(not(target_os = "macos"))]
    let _ = fd;
}

/// `new` is a duplicate of `old` (the host's): the same instance or
/// object, if `old` is one.
pub fn duplicated(old: i32, new: i32) {
    #[cfg(target_os = "macos")]
    imp::duplicated(old, new);
    #[cfg(not(target_os = "macos"))]
    let _ = (old, new);
}

/// What a descriptor of the device or of an object takes to another
/// process it is passed to: the instance's memory, and the object's.
#[cfg(target_os = "macos")]
pub(crate) fn export(fd: i32) -> Option<crate::scm::Export> {
    imp::export(fd)
}

/// Make received descriptor `fd` the device's or the object's an
/// [`export`] described: whether it was.
#[cfg(target_os = "macos")]
pub(crate) fn import(fd: i32, d: &mut crate::snapshot::Dec, companions: Vec<i32>) -> bool {
    imp::import(fd, d, companions)
}

/// Write the registry into a fork snapshot.
pub(crate) fn save(e: &mut crate::snapshot::Enc) {
    #[cfg(target_os = "macos")]
    imp::save(e, false);
    #[cfg(not(target_os = "macos"))]
    e.u64(0);
}

/// Write into an exec state the descriptors an `execve` keeps (those
/// without close-on-exec) with their memory, and let go of every slot
/// this process's waits hold: the threads that waited end with the exec.
pub(crate) fn save_exec(e: &mut crate::snapshot::Enc) {
    #[cfg(target_os = "macos")]
    imp::save(e, true);
    #[cfg(not(target_os = "macos"))]
    e.u64(0);
}

/// Rebuild the registry from [`save`]'s or [`save_exec`]'s record: a
/// host fork's child has the memory mapped where its parent had it; a new
/// process maps it again.
pub(crate) fn restore(d: &mut crate::snapshot::Dec, restoring: crate::snapshot::Restoring) {
    #[cfg(target_os = "macos")]
    imp::restore(d, restoring);
    #[cfg(not(target_os = "macos"))]
    let _ = (d.count(1), restoring);
}

/// In a host fork's child: the parent's waits, which counted holds of the
/// memory they waited on, are not the child's.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn forked_child() {
    #[cfg(target_os = "macos")]
    imp::forked_child();
}

/// The registry, which a host fork MUST NOT copy held
/// ([`crate::forklock`]).
#[cfg(target_os = "macos")]
pub(crate) use imp::REG;

#[cfg(target_os = "macos")]
mod imp {
    use super::{err, errno, nt};
    use crate::inthash::IntMap;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
    use std::time::{Duration, Instant};

    /// An instance's memory, and an object's, begin so.
    const INST_MAGIC: u64 = 0x3273_746e_2d65_7766;
    const OBJ_MAGIC: u64 = 0x316f_746e_2d65_7766;

    /// Waits that sleep at once, in each instance.
    const SLOTS: usize = 256;
    /// The ids a slot lists: the objects, and the alert.
    const IDS: usize = nt::NTSYNC_MAX_WAIT_COUNT as usize + 1;

    /// An instance's memory: its header, then its slots.
    #[repr(C)]
    struct Head {
        magic: AtomicU64,
        /// The instance's id, which its objects carry: a wait's objects
        /// are all its device's, as Linux has them (`EINVAL` otherwise).
        id: AtomicU64,
        /// The lock ([`crate::procstore::hold_word`]).
        lock: AtomicU32,
        /// Each slot taken gets the next: the oldest is served first.
        tickets: AtomicU32,
        /// Each object made gets the next id.
        next: AtomicU64,
        /// One past the highest slot ever taken: the slots a post looks
        /// at ([`taken_slots`]). A slot is taken lowest first.
        used: AtomicU32,
        _pad: AtomicU32,
    }

    /// One wait that sleeps.
    #[repr(C)]
    struct Slot {
        /// Generation (above the low byte), which each taking of the slot
        /// bumps, and state: [`FREE`], [`WAITING`], [`WOKEN`], [`DONE`].
        state: AtomicU32,
        /// Its owner's host pid.
        owner: AtomicU32,
        /// When its owner started ([`crate::procreg::start_time`]).
        owner_start: AtomicU64,
        ticket: AtomicU32,
        /// How many objects it lists (the alert after them), and whether
        /// it waits for all ([`ALL`]) and has an alert ([`ALERT`]).
        shape: AtomicU32,
        /// The wait's owner, as a mutex has one.
        tid: AtomicU32,
        /// What it was served: the index it returns, and its status (0, or
        /// `EOWNERDEAD`).
        index: AtomicU32,
        status: AtomicU32,
        _pad: AtomicU32,
        /// An event a pulse marked it woken for: counted as set for the
        /// try it makes then.
        pulsed: AtomicU64,
        ids: [AtomicU64; IDS],
    }

    const FREE: u32 = 0;
    const WAITING: u32 = 1;
    const WOKEN: u32 = 2;
    const DONE: u32 = 3;
    const ALL: u32 = 1 << 31;
    const ALERT: u32 = 1 << 30;
    const COUNT: u32 = 0xffff;

    fn st(word: u32) -> u32 {
        word & 0xff
    }

    /// The next generation's word in state `state`.
    fn next(word: u32, state: u32) -> u32 {
        (word & !0xff).wrapping_add(0x100) | state
    }

    /// The same generation's word in state `state`.
    fn same(word: u32, state: u32) -> u32 {
        (word & !0xff) | state
    }

    const INST_BYTES: usize = std::mem::size_of::<Head>() + SLOTS * std::mem::size_of::<Slot>();

    /// An object's memory.
    #[repr(C)]
    struct Obj {
        magic: AtomicU64,
        /// Its instance's id, and its own.
        inst: AtomicU64,
        id: AtomicU64,
        kind: AtomicU32,
        /// A mutex whose owner was killed (`NTSYNC_IOC_MUTEX_KILL`) and
        /// not taken since.
        abandoned: AtomicU32,
        /// Its state, one word: a semaphore's count (low half) and maximum
        /// (high); a mutex's owner (low, 0 for none) and count (high); an
        /// event's state (low) and whether it resets by hand (high).
        state: AtomicU64,
    }

    const OBJ_BYTES: usize = std::mem::size_of::<Obj>();

    const SEM: u32 = 1;
    const MUTEX: u32 = 2;
    const EVENT: u32 = 3;

    fn lo(v: u64) -> u32 {
        v as u32
    }

    fn hi(v: u64) -> u32 {
        (v >> 32) as u32
    }

    fn pack(lo: u32, hi: u32) -> u64 {
        u64::from(lo) | (u64::from(hi) << 32)
    }

    /// A mapping of an instance's or an object's memory in this process,
    /// and what holds it: its descriptors here, and the waits and requests
    /// under way on it.
    struct Mapped {
        mfd: i32,
        at: usize,
        len: usize,
        holds: usize,
    }

    /// What a descriptor is: the device (an instance), or an object of
    /// one.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct Desc {
        inst: u64,
        obj: Option<u64>,
    }

    #[derive(Default)]
    pub(crate) struct Reg {
        descs: IntMap<i32, Desc>,
        insts: IntMap<u64, Mapped>,
        objs: IntMap<(u64, u64), Mapped>,
    }

    impl crate::kept::Table for Reg {
        fn is_empty(&self) -> bool {
            self.descs.is_empty()
        }
    }

    pub(crate) static REG: crate::kept::Kept<Option<Reg>> = crate::kept::Kept::new(None);

    fn with_reg<R>(f: impl FnOnce(&mut Reg) -> R) -> R {
        let mut g = REG.lock();
        f(g.get_or_insert_with(Reg::default))
    }

    fn if_reg<R>(f: impl FnOnce(&mut Reg) -> Option<R>) -> Option<R> {
        f(REG.if_used()?.as_mut()?)
    }

    /// Map memory `mfd` of `len` bytes: where.
    fn map(mfd: i32, len: usize) -> Result<usize, i32> {
        let map =
            crate::hostmap::HostMap::file(mfd, 0, len, libc::PROT_READ | libc::PROT_WRITE, true)
                .map_err(crate::host::errno_to_linux)?;
        Ok(map.keep())
    }

    /// Let go of mapping `m`.
    fn unmap(m: Mapped) {
        crate::host::sys::close(m.mfd);
        // SAFETY: [shared] a mapping `map` kept, its last hold let go: no
        // reference into it is left.
        drop(unsafe { crate::hostmap::HostMap::reclaim(m.at, m.len) });
    }

    /// Instance memory mapped at `at`.
    fn head(at: usize) -> &'static Head {
        // SAFETY: [shared] an instance's memory, mapped while a hold on it
        // lasts, which every caller keeps past its use; atomics only.
        unsafe { &*(at as *const Head) }
    }

    fn slots(at: usize) -> &'static [Slot] {
        // SAFETY: [shared] the slots after the header, inside the mapping
        // (`INST_BYTES`), as [`head`].
        unsafe {
            std::slice::from_raw_parts((at + std::mem::size_of::<Head>()) as *const Slot, SLOTS)
        }
    }

    /// The slots of instance memory `at` that were ever taken: the rest
    /// are free.
    fn taken_slots(at: usize) -> &'static [Slot] {
        let used = (head(at).used.load(SeqCst) as usize).min(SLOTS);
        &slots(at)[..used]
    }

    fn obj(at: usize) -> &'static Obj {
        // SAFETY: [shared] an object's memory, as [`head`].
        unsafe { &*(at as *const Obj) }
    }

    /// This process, as slots name their owner.
    fn me() -> (u32, u64) {
        (crate::host::pid().get() as u32, crate::procreg::own_start().unwrap_or(0))
    }

    /// Whether slot `s`'s owner still runs.
    fn owner_alive(s: &Slot) -> bool {
        let (pid, start) = (s.owner.load(SeqCst), s.owner_start.load(SeqCst));
        (pid, start) == me() || crate::procreg::alive_kept((pid as i32, start))
    }

    const UL_COMPARE_AND_WAIT_SHARED: u32 = 3;
    const ULF_NO_ERRNO: u32 = 0x0100_0000;
    const ULF_WAKE_ALL: u32 = 0x0000_0100;

    unsafe extern "C" {
        fn __ulock_wait2(
            op: u32,
            addr: *mut libc::c_void,
            value: u64,
            timeout_ns: u64,
            value2: u64,
        ) -> libc::c_int;
        fn __ulock_wake(op: u32, addr: *mut libc::c_void, wake_value: u64) -> libc::c_int;
    }

    /// Sleep while `word` reads `value`, `ns` at most.
    fn sleep_on(word: &AtomicU32, value: u32, ns: u64) {
        // SAFETY: [shared] a slot's word, in an instance's memory this wait
        // holds mapped; the host sleeps while it still reads `value`.
        unsafe {
            __ulock_wait2(
                UL_COMPARE_AND_WAIT_SHARED | ULF_NO_ERRNO,
                word.as_ptr().cast(),
                u64::from(value),
                ns.max(1),
                0,
            )
        };
    }

    /// Wake the sleepers on `word`.
    fn wake(word: &AtomicU32) {
        // SAFETY: [shared] as [`sleep_on`]; a wake of a word no one sleeps
        // on is nothing.
        unsafe {
            __ulock_wake(
                UL_COMPARE_AND_WAIT_SHARED | ULF_NO_ERRNO | ULF_WAKE_ALL,
                word.as_ptr().cast(),
                0,
            )
        };
    }

    /// The instance's lock, held while the result lives.
    fn lock(at: usize) -> crate::procstore::Held {
        crate::procstore::hold_word(&head(at).lock).0
    }

    pub(super) fn opened(fd: i32) -> Result<(), i32> {
        let mfd = std::os::fd::IntoRawFd::into_raw_fd(crate::memobj::nameless(INST_BYTES as u64)?);
        let at = match map(mfd, INST_BYTES) {
            Ok(at) => at,
            Err(e) => {
                crate::host::sys::close(mfd);
                return Err(e);
            }
        };
        let h = head(at);
        let id = crate::shared::unique() | 1;
        h.id.store(id, SeqCst);
        h.next.store(1, SeqCst);
        h.magic.store(INST_MAGIC, SeqCst);
        with_reg(|r| {
            r.insts.insert(id, Mapped { mfd, at, len: INST_BYTES, holds: 1 });
            r.descs.insert(fd, Desc { inst: id, obj: None });
        });
        Ok(())
    }

    pub(super) fn is(fd: i32) -> bool {
        if_reg(|r| r.descs.get(&fd).map(|_| ())).is_some()
    }

    pub(super) fn is_object(fd: i32) -> bool {
        if_reg(|r| r.descs.get(&fd).and_then(|d| d.obj)).is_some()
    }

    /// Let go of one hold of `d`'s memory.
    fn let_go(r: &mut Reg, d: Desc) {
        if let Some(o) = d.obj {
            let key = (d.inst, o);
            if let Some(m) = r.objs.get_mut(&key) {
                m.holds -= 1;
                if m.holds == 0 {
                    unmap(r.objs.remove(&key).expect("an object mapped"));
                }
            }
        }
        if let Some(m) = r.insts.get_mut(&d.inst) {
            m.holds -= 1;
            if m.holds == 0 {
                unmap(r.insts.remove(&d.inst).expect("an instance mapped"));
            }
        }
    }

    /// One more hold of `d`'s memory.
    fn hold(r: &mut Reg, d: Desc) {
        if let Some(o) = d.obj
            && let Some(m) = r.objs.get_mut(&(d.inst, o))
        {
            m.holds += 1;
        }
        if let Some(m) = r.insts.get_mut(&d.inst) {
            m.holds += 1;
        }
    }

    pub(super) fn closed(fd: i32) {
        let Some(mut g) = REG.if_used() else { return };
        let Some(r) = g.as_mut() else { return };
        if let Some(d) = r.descs.remove(&fd) {
            let_go(r, d);
        }
    }

    pub(super) fn duplicated(old: i32, new: i32) {
        let Some(mut g) = REG.if_used() else { return };
        let Some(r) = g.as_mut() else { return };
        if let Some(d) = r.descs.get(&old).copied() {
            if let Some(was) = r.descs.insert(new, d) {
                let_go(r, was);
            }
            hold(r, d);
        }
    }

    /// The memory a request on descriptor `fd` works on, held until
    /// dropped: the instance's, and the object's for an object.
    struct Pin {
        inst: usize,
        inst_id: u64,
        obj: Option<(usize, u64)>,
        descs: Vec<Desc>,
    }

    impl Drop for Pin {
        fn drop(&mut self) {
            with_reg(|r| {
                for d in self.descs.drain(..) {
                    let_go(r, d);
                }
            });
        }
    }

    /// `fd`'s memory, pinned.
    fn pin(fd: i32) -> Option<Pin> {
        if_reg(|r| {
            let d = *r.descs.get(&fd)?;
            let inst = r.insts.get(&d.inst)?.at;
            let obj = match d.obj {
                Some(o) => Some((r.objs.get(&(d.inst, o))?.at, o)),
                None => None,
            };
            hold(r, d);
            Some(Pin { inst, inst_id: d.inst, obj, descs: vec![d] })
        })
    }

    /// The objects of descriptors `fds` (and of `alert`, if not 0), all of
    /// instance `inst`, pinned with `p`: their memory, in order, the
    /// alert's last; `EINVAL` for a descriptor that is no object of it.
    fn pin_objects(p: &mut Pin, fds: &[i32], alert: i32) -> Result<Vec<(usize, u64)>, i32> {
        with_reg(|r| {
            let mut out = Vec::with_capacity(fds.len() + 1);
            let listed = fds.iter().copied().chain((alert != 0).then_some(alert));
            for (i, fd) in listed.enumerate() {
                let d = r.descs.get(&fd).copied().ok_or(errno::EINVAL)?;
                let o = d.obj.ok_or(errno::EINVAL)?;
                if d.inst != p.inst_id {
                    return Err(errno::EINVAL);
                }
                let at = r.objs.get(&(d.inst, o)).ok_or(errno::EINVAL)?.at;
                // The alert is an event.
                if i == fds.len() && obj(at).kind.load(SeqCst) != EVENT {
                    return Err(errno::EINVAL);
                }
                out.push((at, o));
            }
            for &(_, o) in &out {
                let d = Desc { inst: p.inst_id, obj: Some(o) };
                hold(r, d);
                p.descs.push(d);
            }
            Ok(out)
        })
    }

    pub(super) fn io(nr: u64, a: &[u64; 6]) -> Option<i64> {
        use fwe_abi::nr as n;
        let fd = a[0] as i32;
        match nr {
            n::IOCTL => {}
            n::READ
            | n::WRITE
            | n::READV
            | n::WRITEV
            | n::PREAD64
            | n::PWRITE64
            | n::PREADV
            | n::PWRITEV
            | n::PREADV2
            | n::PWRITEV2 => {
                return is(fd).then(|| err(errno::EINVAL));
            }
            _ => return None,
        }
        let req = a[1] as u32;
        // (None: not a descriptor of the device's.)
        let p = pin(fd)?;
        // Another type's request: what Linux takes before the driver
        // (`FIOCLEX`, `FIONCLEX`, `FIONBIO`, `FIOASYNC`), the host's to
        // make; any other, what neither file has (`ENOTTY`).
        if (req >> 8) & 0xff != nt::NTSYNC_IOC_TYPE {
            return match req {
                0x5450 | 0x5451 | 0x5421 | 0x5452 => None,
                _ => Some(err(errno::ENOTTY)),
            };
        }
        let arg = a[2];
        Some(match p.obj {
            None => match req {
                nt::NTSYNC_IOC_CREATE_SEM => create(&p, SEM, arg),
                nt::NTSYNC_IOC_CREATE_MUTEX => create(&p, MUTEX, arg),
                nt::NTSYNC_IOC_CREATE_EVENT => create(&p, EVENT, arg),
                nt::NTSYNC_IOC_WAIT_ANY => wait(p, false, arg),
                nt::NTSYNC_IOC_WAIT_ALL => wait(p, true, arg),
                _ => err(errno::ENOTTY),
            },
            Some((at, id)) => object_request(&p, at, id, req, arg),
        })
    }

    /// `NTSYNC_IOC_CREATE_*` of kind `kind`, its arguments at `arg` (two
    /// words: a semaphore's count and maximum, a mutex's owner and count,
    /// an event's manual reset and state): the new object's descriptor.
    fn create(p: &Pin, kind: u32, arg: u64) -> i64 {
        let Ok(w) = crate::uaccess::read::<[u32; 2]>(arg) else {
            return err(errno::EFAULT);
        };
        let state = match kind {
            // count <= max.
            SEM if w[0] > w[1] => return err(errno::EINVAL),
            SEM => pack(w[0], w[1]),
            // An owner and a count, or neither.
            MUTEX if (w[0] == 0) != (w[1] == 0) => return err(errno::EINVAL),
            MUTEX => pack(w[0], w[1]),
            // `manual`, then `signaled`.
            _ => pack(u32::from(w[1] != 0), u32::from(w[0] != 0)),
        };
        let mfd = match crate::memobj::nameless(OBJ_BYTES as u64) {
            Ok(m) => std::os::fd::IntoRawFd::into_raw_fd(m),
            Err(e) => return err(e),
        };
        let at = match map(mfd, OBJ_BYTES) {
            Ok(at) => at,
            Err(e) => {
                crate::host::sys::close(mfd);
                return err(e);
            }
        };
        let fd = match crate::anonfd::new(true) {
            Ok(fd) => fd,
            Err(e) => {
                unmap(Mapped { mfd, at, len: OBJ_BYTES, holds: 0 });
                return err(e);
            }
        };
        let id = head(p.inst).next.fetch_add(1, SeqCst);
        let o = obj(at);
        o.inst.store(p.inst_id, SeqCst);
        o.id.store(id, SeqCst);
        o.kind.store(kind, SeqCst);
        o.state.store(state, SeqCst);
        o.magic.store(OBJ_MAGIC, SeqCst);
        with_reg(|r| {
            r.objs.insert((p.inst_id, id), Mapped { mfd, at, len: OBJ_BYTES, holds: 1 });
            if let Some(m) = r.insts.get_mut(&p.inst_id) {
                m.holds += 1;
            }
            r.descs.insert(fd, Desc { inst: p.inst_id, obj: Some(id) });
        });
        i64::from(fd)
    }

    /// Whether object `o` is there for a wait of owner `owner`.
    fn signaled(o: &Obj, owner: u32) -> bool {
        let s = o.state.load(SeqCst);
        match o.kind.load(SeqCst) {
            SEM => lo(s) > 0,
            // Free, or this owner's (and not past its count's room).
            MUTEX => lo(s) == 0 || (lo(s) == owner && hi(s) < u32::MAX),
            _ => lo(s) != 0,
        }
    }

    /// Take object `o` for owner `owner`: whether it was abandoned
    /// (`EOWNERDEAD`).
    fn take(o: &Obj, owner: u32) -> bool {
        let s = o.state.load(SeqCst);
        match o.kind.load(SeqCst) {
            SEM => o.state.store(pack(lo(s) - 1, hi(s)), SeqCst),
            MUTEX => {
                o.state.store(pack(owner, hi(s) + 1), SeqCst);
                return o.abandoned.swap(0, SeqCst) != 0;
            }
            // An event that resets itself, reset.
            _ if hi(s) == 0 => o.state.store(pack(0, 0), SeqCst),
            _ => {}
        }
        false
    }

    /// What a try of a wait takes, if it can: the index it returns and
    /// whether a mutex it took was abandoned.
    type Taken = Option<(u32, bool)>;

    /// One try of a wait for objects `objs` (the alert last, if `alert`)
    /// of owner `owner`, for all of them (`all`) or any, under the lock:
    /// what it takes, taken. `pulsed` is an event counted as set.
    fn try_wait(objs: &[(usize, u64)], alert: bool, all: bool, owner: u32, pulsed: u64) -> Taken {
        let n = objs.len() - usize::from(alert);
        let there = |(at, id): (usize, u64)| id == pulsed || signaled(obj(at), owner);
        if all {
            if objs[..n].iter().all(|&o| there(o)) {
                let mut dead = false;
                for &(at, id) in &objs[..n] {
                    if id != pulsed || signaled(obj(at), owner) {
                        dead |= take(obj(at), owner);
                    }
                }
                return Some((0, dead));
            }
        } else if let Some(i) = objs[..n].iter().position(|&o| there(o)) {
            let (at, id) = objs[i];
            let dead = (id != pulsed || signaled(obj(at), owner)) && take(obj(at), owner);
            return Some((i as u32, dead));
        }
        if alert && there(objs[n]) {
            let (at, id) = objs[n];
            if id != pulsed || signaled(obj(at), owner) {
                take(obj(at), owner);
            }
            return Some((n as u32, false));
        }
        None
    }

    /// Serve the waiting slots that list object `id` (just posted), oldest
    /// first, under the lock (`_held`), in instance memory `inst`: each
    /// whose owner runs and that can have what it waits for now has it
    /// taken for it, marked done; a wait for all of objects this process
    /// does not all map is marked woken. For a pulse (`pulse`), the event
    /// counts as set for each, the one of an event that resets itself
    /// lets go one wait only. The slots to wake, after the lock.
    fn serve(
        _held: &crate::procstore::Held,
        inst: usize,
        inst_id: u64,
        id: u64,
        pulse: bool,
    ) -> Vec<usize> {
        let t = taken_slots(inst);
        let mut waiting: Vec<(u32, usize)> = t
            .iter()
            .enumerate()
            .filter(|(_, s)| st(s.state.load(SeqCst)) == WAITING)
            .filter(|(_, s)| {
                let n = (s.shape.load(SeqCst) & COUNT) as usize
                    + usize::from(s.shape.load(SeqCst) & ALERT != 0);
                s.ids[..n.min(IDS)].iter().any(|i| i.load(SeqCst) == id)
            })
            .map(|(i, s)| (s.ticket.load(SeqCst), i))
            .collect();
        waiting.sort_by_key(|&(ticket, _)| ticket);
        let mut woken = Vec::new();
        let posted = with_reg(|r| r.objs.get(&(inst_id, id)).map(|m| m.at));
        let Some(posted) = posted else { return woken };
        let resets =
            obj(posted).kind.load(SeqCst) == EVENT && hi(obj(posted).state.load(SeqCst)) == 0;
        for (_, i) in waiting {
            let s = &t[i];
            let word = s.state.load(SeqCst);
            if st(word) != WAITING || !owner_alive(s) {
                continue;
            }
            let shape = s.shape.load(SeqCst);
            let (n, alert, all) = ((shape & COUNT) as usize, shape & ALERT != 0, shape & ALL != 0);
            let ids: Vec<u64> =
                s.ids[..n + usize::from(alert)].iter().map(|x| x.load(SeqCst)).collect();
            // The memory of each, if this process maps it.
            let objs: Option<Vec<(usize, u64)>> = with_reg(|r| {
                ids.iter().map(|&o| r.objs.get(&(inst_id, o)).map(|m| (m.at, o))).collect()
            });
            let pulsed = if pulse { id } else { 0 };
            match objs {
                Some(objs) => {
                    if let Some((index, dead)) =
                        try_wait(&objs, alert, all, s.tid.load(SeqCst), pulsed)
                    {
                        s.index.store(index, SeqCst);
                        s.status.store(if dead { errno::EOWNERDEAD as u32 } else { 0 }, SeqCst);
                        s.state.store(same(word, DONE), SeqCst);
                        woken.push(i);
                        if pulse && resets {
                            break;
                        }
                    }
                }
                None => {
                    s.pulsed.store(pulsed, SeqCst);
                    s.state.store(same(word, WOKEN), SeqCst);
                    woken.push(i);
                    if pulse && resets {
                        break;
                    }
                }
            }
            // Nothing left to give.
            if !pulse && !signaled(obj(posted), 0) {
                break;
            }
        }
        woken
    }

    /// Wake the slots `woken` of instance memory `inst`, the lock let go.
    fn wake_slots(inst: usize, woken: Vec<usize>) {
        let t = slots(inst);
        for i in woken {
            wake(&t[i].state);
        }
    }

    /// A request on an object (memory `at`, id `id`), its argument at
    /// `arg`.
    fn object_request(p: &Pin, at: usize, id: u64, req: u32, arg: u64) -> i64 {
        let o = obj(at);
        let kind = o.kind.load(SeqCst);
        let read_u32 = || crate::uaccess::read::<u32>(arg).map_err(|_| errno::EFAULT);
        let write = |v: &[u32]| {
            let bytes: Vec<u8> = v.iter().flat_map(|w| w.to_ne_bytes()).collect();
            crate::uaccess::write_from(arg, &bytes).map_err(|_| errno::EFAULT)
        };
        // Each request on a kind it is not for: `EINVAL`, as Linux's.
        let r: Result<(), i32> = (|| match (req, kind) {
            (nt::NTSYNC_IOC_SEM_RELEASE, SEM) => {
                let add = read_u32()?;
                let held = lock(p.inst);
                let s = o.state.load(SeqCst);
                let Some(now) = lo(s).checked_add(add).filter(|&c| c <= hi(s)) else {
                    return Err(errno::EOVERFLOW);
                };
                o.state.store(pack(now, hi(s)), SeqCst);
                let woken = serve(&held, p.inst, p.inst_id, id, false);
                drop(held);
                wake_slots(p.inst, woken);
                write(&[lo(s)])
            }
            (nt::NTSYNC_IOC_SEM_READ, SEM) => {
                let s = o.state.load(SeqCst);
                write(&[lo(s), hi(s)])
            }
            (nt::NTSYNC_IOC_MUTEX_UNLOCK, MUTEX) => {
                let w = crate::uaccess::read::<[u32; 2]>(arg).map_err(|_| errno::EFAULT)?;
                if w[0] == 0 {
                    return Err(errno::EINVAL);
                }
                let held = lock(p.inst);
                let s = o.state.load(SeqCst);
                if lo(s) != w[0] {
                    return Err(errno::EPERM);
                }
                let left = hi(s) - 1;
                o.state.store(pack(if left == 0 { 0 } else { lo(s) }, left), SeqCst);
                let woken =
                    if left == 0 { serve(&held, p.inst, p.inst_id, id, false) } else { Vec::new() };
                drop(held);
                wake_slots(p.inst, woken);
                write(&[w[0], hi(s)])
            }
            (nt::NTSYNC_IOC_MUTEX_KILL, MUTEX) => {
                let owner = read_u32()?;
                if owner == 0 {
                    return Err(errno::EINVAL);
                }
                let held = lock(p.inst);
                if lo(o.state.load(SeqCst)) != owner {
                    return Err(errno::EPERM);
                }
                o.abandoned.store(1, SeqCst);
                o.state.store(0, SeqCst);
                let woken = serve(&held, p.inst, p.inst_id, id, false);
                drop(held);
                wake_slots(p.inst, woken);
                Ok(())
            }
            (nt::NTSYNC_IOC_MUTEX_READ, MUTEX) => {
                let s = o.state.load(SeqCst);
                if o.abandoned.load(SeqCst) != 0 {
                    write(&[0, 0])?;
                    return Err(errno::EOWNERDEAD);
                }
                write(&[lo(s), hi(s)])
            }
            (nt::NTSYNC_IOC_EVENT_SET | nt::NTSYNC_IOC_EVENT_PULSE, EVENT) => {
                let pulse = req == nt::NTSYNC_IOC_EVENT_PULSE;
                let held = lock(p.inst);
                let s = o.state.load(SeqCst);
                o.state.store(pack(1, hi(s)), SeqCst);
                let woken = serve(&held, p.inst, p.inst_id, id, pulse);
                if pulse {
                    o.state.store(pack(0, hi(s)), SeqCst);
                }
                drop(held);
                wake_slots(p.inst, woken);
                write(&[lo(s)])
            }
            (nt::NTSYNC_IOC_EVENT_RESET, EVENT) => {
                let held = lock(p.inst);
                let s = o.state.load(SeqCst);
                o.state.store(pack(0, hi(s)), SeqCst);
                drop(held);
                write(&[lo(s)])
            }
            (nt::NTSYNC_IOC_EVENT_READ, EVENT) => {
                let s = o.state.load(SeqCst);
                // `manual`, then `signaled`.
                write(&[u32::from(hi(s) != 0), u32::from(lo(s) != 0)])
            }
            (
                nt::NTSYNC_IOC_SEM_RELEASE
                | nt::NTSYNC_IOC_SEM_READ
                | nt::NTSYNC_IOC_MUTEX_UNLOCK
                | nt::NTSYNC_IOC_MUTEX_KILL
                | nt::NTSYNC_IOC_MUTEX_READ
                | nt::NTSYNC_IOC_EVENT_SET
                | nt::NTSYNC_IOC_EVENT_PULSE
                | nt::NTSYNC_IOC_EVENT_RESET
                | nt::NTSYNC_IOC_EVENT_READ,
                _,
            ) => Err(errno::EINVAL),
            _ => Err(errno::ENOTTY),
        })();
        match r {
            Ok(()) => 0,
            Err(e) => err(e),
        }
    }

    /// The deadline of a wait's `timeout`: absolute nanoseconds on the
    /// guest's `CLOCK_MONOTONIC` (`CLOCK_REALTIME` when `realtime`), read
    /// against the host clock the guest's `clock_gettime` reports; none
    /// for `u64::MAX`.
    fn deadline(timeout: u64, realtime: bool) -> Option<Instant> {
        if timeout == u64::MAX {
            return None;
        }
        let clock = if realtime { libc::CLOCK_REALTIME } else { libc::CLOCK_MONOTONIC };
        let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        crate::host::sys::clock_gettime(clock, &mut now);
        let now = now.tv_sec.max(0) as u64 * 1_000_000_000 + now.tv_nsec.max(0) as u64;
        Some(Instant::now() + Duration::from_nanos(timeout.saturating_sub(now)))
    }

    /// `NTSYNC_IOC_WAIT_ANY` (`all` false) or `NTSYNC_IOC_WAIT_ALL` on the
    /// device `p`, its `struct ntsync_wait_args` at `arg`.
    fn wait(mut p: Pin, all: bool, arg: u64) -> i64 {
        let Ok(b) = crate::uaccess::read::<[u8; nt::WAIT_ARGS]>(arg) else {
            return err(errno::EFAULT);
        };
        let u64_at = |i: usize| u64::from_ne_bytes(b[i..i + 8].try_into().unwrap());
        let u32_at = |i: usize| u32::from_ne_bytes(b[i..i + 4].try_into().unwrap());
        let (timeout, list, count) = (u64_at(0), u64_at(8), u32_at(16));
        let (flags, owner, alert, pad) = (u32_at(24), u32_at(28), u32_at(32), u32_at(36));
        if count > nt::NTSYNC_MAX_WAIT_COUNT
            || flags & !nt::NTSYNC_WAIT_REALTIME != 0
            || pad != 0
            || owner == 0
        {
            return err(errno::EINVAL);
        }
        let Ok(raw) = crate::uaccess::read_bytes(list, count as usize * 4) else {
            return err(errno::EFAULT);
        };
        let fds: Vec<i32> = raw.as_chunks::<4>().0.iter().map(|c| i32::from_ne_bytes(*c)).collect();
        let objs = match pin_objects(&mut p, &fds, alert as i32) {
            Ok(o) => o,
            Err(e) => return err(e),
        };
        let has_alert = alert != 0;
        // A wait for all names each object once, the alert none of them.
        if all {
            let mut ids: Vec<u64> = objs.iter().map(|&(_, id)| id).collect();
            ids.sort_unstable();
            if ids.windows(2).any(|w| w[0] == w[1]) {
                return err(errno::EINVAL);
            }
        }
        let until = deadline(timeout, flags & nt::NTSYNC_WAIT_REALTIME != 0);
        let index_at = arg + 20;
        let done = |(index, dead): (u32, bool)| -> i64 {
            if crate::uaccess::write(index_at, index).is_err() {
                return err(errno::EFAULT);
            }
            if dead { err(errno::EOWNERDEAD) } else { 0 }
        };
        let t = slots(p.inst);
        let mut mine: Option<(usize, u32)> = None;
        loop {
            let held = lock(p.inst);
            // Served meanwhile.
            if let Some((i, _)) = mine {
                let word = t[i].state.load(SeqCst);
                if st(word) == DONE {
                    let got = (t[i].index.load(SeqCst), t[i].status.load(SeqCst) != 0);
                    t[i].state.store(next(word, FREE), SeqCst);
                    drop(held);
                    return done(got);
                }
            }
            let pulsed = mine.map_or(0, |(i, _)| t[i].pulsed.swap(0, SeqCst));
            if let Some(got) = try_wait(&objs, has_alert, all, owner, pulsed) {
                if let Some((i, _)) = mine {
                    let word = t[i].state.load(SeqCst);
                    t[i].state.store(next(word, FREE), SeqCst);
                }
                drop(held);
                return done(got);
            }
            // Not there, and its time gone (a poll, as a wait of no time
            // is): ended.
            if until.is_some_and(|d| Instant::now() >= d) {
                if let Some((i, _)) = mine {
                    let word = t[i].state.load(SeqCst);
                    t[i].state.store(next(word, FREE), SeqCst);
                }
                return err(errno::ETIMEDOUT);
            }
            // Not there: a slot, marked waiting under the lock.
            let (i, word) = match mine {
                Some((i, _)) => {
                    let word = same(t[i].state.load(SeqCst), WAITING);
                    t[i].state.store(word, SeqCst);
                    (i, word)
                }
                None => match take_slot(p.inst, &objs, has_alert, all, owner) {
                    Some(s) => s,
                    None => return err(errno::ENOMEM),
                },
            };
            mine = Some((i, word));
            drop(held);
            // Asleep until served or woken, a slice at a time.
            loop {
                let cur = t[i].state.load(SeqCst);
                if st(cur) != WAITING {
                    break;
                }
                if crate::thread::wait_ends() {
                    return leave(&p, i, done, errno::EINTR);
                }
                if crate::thread::pending() & crate::signalfd::watched() != 0 {
                    crate::signal::drain_to_signalfd();
                }
                let now = Instant::now();
                let slice = match until {
                    Some(d) if now >= d => return leave(&p, i, done, errno::ETIMEDOUT),
                    Some(d) => (d - now).min(crate::futex::SIGNAL_CHECK),
                    None => crate::futex::SIGNAL_CHECK,
                };
                sleep_on(&t[i].state, cur, slice.as_nanos() as u64);
                // Still waiting (a slice's end): what it waits for there
                // now, tried again.
                if st(t[i].state.load(SeqCst)) == WAITING && there_now(&objs, has_alert, all, owner)
                {
                    break;
                }
            }
        }
    }

    /// Whether what a wait waits for is there, looked at without the lock.
    fn there_now(objs: &[(usize, u64)], alert: bool, all: bool, owner: u32) -> bool {
        let n = objs.len() - usize::from(alert);
        let set = |&(at, _): &(usize, u64)| signaled(obj(at), owner);
        (if all { objs[..n].iter().all(set) } else { objs[..n].iter().any(set) })
            || (alert && set(&objs[n]))
    }

    /// A wait in slot `i` ends without what it waits for (`why`): unless
    /// it was served meanwhile, which `done` returns.
    fn leave(p: &Pin, i: usize, done: impl Fn((u32, bool)) -> i64, why: i32) -> i64 {
        let t = slots(p.inst);
        let _held = lock(p.inst);
        let word = t[i].state.load(SeqCst);
        t[i].state.store(next(word, FREE), SeqCst);
        if st(word) == DONE {
            return done((t[i].index.load(SeqCst), t[i].status.load(SeqCst) != 0));
        }
        err(why)
    }

    /// A free slot of instance memory `inst`, taken under the lock for a
    /// wait for `objs` (the alert last, if `alert`), for all of them or
    /// any, of owner `owner`, marked waiting: its index and word. With
    /// none free, those of owners that have gone are freed.
    fn take_slot(
        inst: usize,
        objs: &[(usize, u64)],
        alert: bool,
        all: bool,
        owner: u32,
    ) -> Option<(usize, u32)> {
        let t = slots(inst);
        let (pid, start) = me();
        for round in 0..2 {
            for (i, s) in t.iter().enumerate() {
                let word = s.state.load(SeqCst);
                if st(word) != FREE {
                    if round == 1 && !owner_alive(s) {
                        s.state.store(next(word, FREE), SeqCst);
                    } else {
                        continue;
                    }
                }
                let word = s.state.load(SeqCst);
                s.owner.store(pid, SeqCst);
                s.owner_start.store(start, SeqCst);
                s.ticket.store(head(inst).tickets.fetch_add(1, SeqCst), SeqCst);
                let n = objs.len() - usize::from(alert);
                let shape = n as u32 | if alert { ALERT } else { 0 } | if all { ALL } else { 0 };
                s.shape.store(shape, SeqCst);
                s.tid.store(owner, SeqCst);
                s.pulsed.store(0, SeqCst);
                for (k, &(_, id)) in objs.iter().enumerate() {
                    s.ids[k].store(id, SeqCst);
                }
                let waiting = next(word, WAITING);
                s.state.store(waiting, SeqCst);
                head(inst).used.fetch_max(i as u32 + 1, SeqCst);
                return Some((i, waiting));
            }
        }
        None
    }

    /// Free every slot this process holds in instance memory `inst`.
    fn free_own(inst: usize) {
        let me = me();
        let _held = lock(inst);
        for s in taken_slots(inst) {
            let word = s.state.load(SeqCst);
            if st(word) != FREE && (s.owner.load(SeqCst), s.owner_start.load(SeqCst)) == me {
                s.state.store(next(word, FREE), SeqCst);
            }
        }
    }

    pub(super) fn export(fd: i32) -> Option<crate::scm::Export> {
        if_reg(|r| {
            let d = *r.descs.get(&fd)?;
            let mut e = crate::snapshot::Enc::new();
            e.u64(d.inst);
            e.bool(d.obj.is_some());
            e.u64(d.obj.unwrap_or(0));
            let mut companions = vec![r.insts.get(&d.inst)?.mfd];
            if let Some(o) = d.obj {
                companions.push(r.objs.get(&(d.inst, o))?.mfd);
            }
            Some(crate::scm::Export {
                kind: crate::scm::kind::NTSYNC,
                state: e.into_bytes(),
                companions,
                placeholder: false,
            })
        })
    }

    /// Hold memory `mfd` (received, or kept across an exec) of `len`
    /// bytes in `map` under `key`: mapped once, a mapping already there
    /// held once more (and `mfd` closed).
    fn take_memory<K: std::hash::Hash + Eq>(
        map: &mut IntMap<K, Mapped>,
        key: K,
        mfd: i32,
        len: usize,
    ) -> Result<(), i32> {
        if let Some(m) = map.get_mut(&key) {
            m.holds += 1;
            crate::host::sys::close(mfd);
            return Ok(());
        }
        let mfd = crate::fdtable::reserve(mfd).inspect_err(|_| {
            crate::host::sys::close(mfd);
        })?;
        crate::host::sys::fcntl(mfd, libc::F_SETFD, libc::FD_CLOEXEC);
        let at = map_memory(mfd, len)?;
        map.insert(key, Mapped { mfd, at, len, holds: 1 });
        Ok(())
    }

    fn map_memory(mfd: i32, len: usize) -> Result<usize, i32> {
        map(mfd, len).inspect_err(|_| {
            crate::host::sys::close(mfd);
        })
    }

    pub(super) fn import(fd: i32, d: &mut crate::snapshot::Dec, companions: Vec<i32>) -> bool {
        let (inst, is_obj, o) = (d.u64(), d.bool(), d.u64());
        let want = if is_obj { 2 } else { 1 };
        if companions.len() != want {
            for c in companions {
                crate::host::sys::close(c);
            }
            return false;
        }
        with_reg(|r| {
            if take_memory(&mut r.insts, inst, companions[0], INST_BYTES).is_err() {
                if is_obj {
                    crate::host::sys::close(companions[1]);
                }
                return false;
            }
            if is_obj && take_memory(&mut r.objs, (inst, o), companions[1], OBJ_BYTES).is_err() {
                let_go(r, Desc { inst, obj: None });
                return false;
            }
            let desc = Desc { inst, obj: is_obj.then_some(o) };
            if let Some(was) = r.descs.insert(fd, desc) {
                let_go(r, was);
            }
            true
        })
    }

    pub(super) fn save(e: &mut crate::snapshot::Enc, exec: bool) {
        if exec {
            // The threads that waited end with the exec: their slots let go,
            // each instance's under its lock, which no one takes holding the
            // registry's.
            let held: Vec<Desc> = with_reg(|r| {
                let ds: Vec<Desc> = r.insts.keys().map(|&inst| Desc { inst, obj: None }).collect();
                for &d in &ds {
                    hold(r, d);
                }
                ds
            });
            for d in &held {
                if let Some(at) = if_reg(|r| r.insts.get(&d.inst).map(|m| m.at)) {
                    free_own(at);
                }
            }
            with_reg(|r| {
                for d in held {
                    let_go(r, d);
                }
            });
        }
        let mut g = REG.lock();
        let r = g.get_or_insert_with(Reg::default);
        let mut fds: Vec<i32> =
            r.descs.keys().copied().filter(|&fd| !exec || !crate::snapshot::cloexec(fd)).collect();
        fds.sort_unstable();
        e.u64(fds.len() as u64);
        for fd in fds {
            let d = r.descs[&fd];
            let m = &r.insts[&d.inst];
            e.i32(fd);
            e.u64(d.inst);
            e.i32(m.mfd);
            e.u64(m.at as u64);
            e.bool(d.obj.is_some());
            if let Some(o) = d.obj {
                let m = &r.objs[&(d.inst, o)];
                e.u64(o);
                e.i32(m.mfd);
                e.u64(m.at as u64);
            }
            if exec {
                // Kept across the host's `execve`, set again as restored.
                crate::host::sys::fcntl(m.mfd, libc::F_SETFD, 0);
                if let Some(o) = d.obj {
                    crate::host::sys::fcntl(r.objs[&(d.inst, o)].mfd, libc::F_SETFD, 0);
                }
            }
        }
    }

    /// Hold memory `mfd`, mapped at `at` in the process the record was
    /// made in, under `key` of `map`: once mapped here (where it was, in a
    /// host fork's child), held once more after.
    fn place<K: std::hash::Hash + Eq>(
        table: &mut IntMap<K, Mapped>,
        key: K,
        (mfd, at, len): (i32, usize, usize),
        restoring: crate::snapshot::Restoring,
    ) {
        if let Some(m) = table.get_mut(&key) {
            m.holds += 1;
            return;
        }
        crate::host::sys::fcntl(mfd, libc::F_SETFD, libc::FD_CLOEXEC);
        let at = match restoring {
            crate::snapshot::Restoring::SameMemory => at,
            crate::snapshot::Restoring::NewProcess => map(mfd, len)
                .unwrap_or_else(|e| panic!("ntsync memory {mfd}: not mapped (errno {e})")),
        };
        table.insert(key, Mapped { mfd, at, len, holds: 1 });
    }

    pub(super) fn restore(d: &mut crate::snapshot::Dec, restoring: crate::snapshot::Restoring) {
        // fd, instance id, its memory and place, whether an object.
        let n = d.count(25);
        if n == 0 {
            return;
        }
        let mut r = Reg::default();
        for _ in 0..n {
            let fd = d.i32();
            let (inst, mfd, at) = (d.u64(), d.i32(), d.u64() as usize);
            place(&mut r.insts, inst, (mfd, at, INST_BYTES), restoring);
            let o = if d.bool() {
                let (o, mfd, at) = (d.u64(), d.i32(), d.u64() as usize);
                place(&mut r.objs, (inst, o), (mfd, at, OBJ_BYTES), restoring);
                Some(o)
            } else {
                None
            };
            r.descs.insert(fd, Desc { inst, obj: o });
        }
        *REG.lock() = Some(r);
    }

    pub(super) fn forked_child() {
        let Some(mut g) = REG.if_used() else { return };
        let Some(r) = g.as_mut() else { return };
        // Holds again counted from the descriptors alone; what only the
        // parent's waits held, let go.
        for m in r.insts.values_mut().chain(r.objs.values_mut()) {
            m.holds = 0;
        }
        let descs: Vec<Desc> = r.descs.values().copied().collect();
        for d in descs {
            hold(r, d);
        }
        let idle: Vec<u64> =
            r.insts.iter().filter(|(_, m)| m.holds == 0).map(|(&k, _)| k).collect();
        for k in idle {
            unmap(r.insts.remove(&k).expect("an instance mapped"));
        }
        let idle: Vec<(u64, u64)> =
            r.objs.iter().filter(|(_, m)| m.holds == 0).map(|(&k, _)| k).collect();
        for k in idle {
            unmap(r.objs.remove(&k).expect("an object mapped"));
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
#[allow(clippy::disallowed_methods)] // tests sleep as they like
mod tests {
    use super::*;
    use fwe_abi::nr;

    /// A new instance: a descriptor of a file of its own standing for the
    /// device's node.
    fn device() -> (i32, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "fwe-ntsync-{}-{:x}",
            std::process::id(),
            crate::shared::unique()
        ));
        let f = std::fs::File::create(&path).unwrap();
        let fd = std::os::fd::IntoRawFd::into_raw_fd(f);
        opened(fd).unwrap();
        (fd, path)
    }

    fn close(fd: i32) {
        closed(fd);
        crate::host::sys::close(fd);
    }

    fn ioctl(fd: i32, req: u32, arg: *mut u8) -> i64 {
        io(nr::IOCTL, &[fd as u64, u64::from(req), arg as u64, 0, 0, 0]).expect("one of ntsync's")
    }

    fn make(dev: i32, req: u32, a: u32, b: u32) -> i32 {
        let mut w = [a, b];
        let fd = ioctl(dev, req, w.as_mut_ptr().cast());
        assert!(fd >= 0, "create {req:#x}: {fd}");
        fd as i32
    }

    fn read2(fd: i32, req: u32) -> (i64, [u32; 2]) {
        let mut w = [9u32; 2];
        let r = ioctl(fd, req, w.as_mut_ptr().cast());
        (r, w)
    }

    /// A wait's arguments: `fds`, `owner`, `alert`, a timeout (absolute
    /// monotonic nanoseconds, `u64::MAX` for none).
    struct Wait {
        fds: Vec<i32>,
        b: [u8; nt::WAIT_ARGS],
    }

    impl Wait {
        fn new(fds: &[i32], owner: u32, alert: i32, timeout: u64) -> Wait {
            let mut w = Wait { fds: fds.to_vec(), b: [0; nt::WAIT_ARGS] };
            w.b[0..8].copy_from_slice(&timeout.to_ne_bytes());
            w.b[16..20].copy_from_slice(&(fds.len() as u32).to_ne_bytes());
            w.b[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());
            w.b[28..32].copy_from_slice(&owner.to_ne_bytes());
            w.b[32..36].copy_from_slice(&alert.to_ne_bytes());
            w
        }

        fn run(&mut self, dev: i32, all: bool) -> (i64, u32) {
            let list = self.fds.as_ptr() as u64;
            self.b[8..16].copy_from_slice(&list.to_ne_bytes());
            let req = if all { nt::NTSYNC_IOC_WAIT_ALL } else { nt::NTSYNC_IOC_WAIT_ANY };
            let r = ioctl(dev, req, self.b.as_mut_ptr());
            (r, u32::from_ne_bytes(self.b[20..24].try_into().unwrap()))
        }
    }

    /// Monotonic nanoseconds `ms` from now.
    fn after_ms(ms: u64) -> u64 {
        let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        crate::host::sys::clock_gettime(libc::CLOCK_MONOTONIC, &mut now);
        now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64 + ms * 1_000_000
    }

    /// A semaphore counts within its maximum: released past it is
    /// `EOVERFLOW` and unchanged, read back, taken by a wait.
    #[test]
    fn a_semaphore_counts_within_its_maximum() {
        let (dev, path) = device();
        let mut bad = [3u32, 2];
        assert_eq!(
            ioctl(dev, nt::NTSYNC_IOC_CREATE_SEM, bad.as_mut_ptr().cast()),
            err(errno::EINVAL)
        );
        let sem = make(dev, nt::NTSYNC_IOC_CREATE_SEM, 1, 2);
        let mut add = 1u32;
        assert_eq!(ioctl(sem, nt::NTSYNC_IOC_SEM_RELEASE, (&raw mut add).cast()), 0);
        assert_eq!(add, 1, "the count before");
        add = 1;
        assert_eq!(
            ioctl(sem, nt::NTSYNC_IOC_SEM_RELEASE, (&raw mut add).cast()),
            err(errno::EOVERFLOW)
        );
        assert_eq!(read2(sem, nt::NTSYNC_IOC_SEM_READ), (0, [2, 2]));
        let mut w = Wait::new(&[sem], 1, 0, u64::MAX);
        assert_eq!(w.run(dev, false), (0, 0));
        assert_eq!(read2(sem, nt::NTSYNC_IOC_SEM_READ), (0, [1, 2]));
        // A request of another kind's: `EINVAL`.
        assert_eq!(read2(sem, nt::NTSYNC_IOC_EVENT_READ).0, err(errno::EINVAL));
        close(sem);
        close(dev);
        let _ = std::fs::remove_file(path);
    }

    /// A mutex is taken again by its owner, let go only by it (`EPERM`),
    /// and once its owner is killed is taken as abandoned (`EOWNERDEAD`).
    #[test]
    fn a_mutex_is_its_owners() {
        let (dev, path) = device();
        let mut bad = [5u32, 0];
        assert_eq!(
            ioctl(dev, nt::NTSYNC_IOC_CREATE_MUTEX, bad.as_mut_ptr().cast()),
            err(errno::EINVAL)
        );
        let m = make(dev, nt::NTSYNC_IOC_CREATE_MUTEX, 0, 0);
        assert_eq!(Wait::new(&[m], 5, 0, u64::MAX).run(dev, false), (0, 0));
        assert_eq!(Wait::new(&[m], 5, 0, u64::MAX).run(dev, false), (0, 0));
        assert_eq!(read2(m, nt::NTSYNC_IOC_MUTEX_READ), (0, [5, 2]));
        // Another owner times out on it.
        assert_eq!(Wait::new(&[m], 6, 0, 0).run(dev, false).0, err(errno::ETIMEDOUT));
        let mut un = [6u32, 0];
        assert_eq!(
            ioctl(m, nt::NTSYNC_IOC_MUTEX_UNLOCK, un.as_mut_ptr().cast()),
            err(errno::EPERM)
        );
        un = [5, 0];
        assert_eq!(ioctl(m, nt::NTSYNC_IOC_MUTEX_UNLOCK, un.as_mut_ptr().cast()), 0);
        assert_eq!(un, [5, 2], "the count before");
        let mut owner = 5u32;
        assert_eq!(ioctl(m, nt::NTSYNC_IOC_MUTEX_KILL, (&raw mut owner).cast()), 0);
        assert_eq!(read2(m, nt::NTSYNC_IOC_MUTEX_READ), (err(errno::EOWNERDEAD), [0, 0]));
        assert_eq!(Wait::new(&[m], 7, 0, u64::MAX).run(dev, false), (err(errno::EOWNERDEAD), 0));
        assert_eq!(read2(m, nt::NTSYNC_IOC_MUTEX_READ), (0, [7, 1]));
        close(m);
        close(dev);
        let _ = std::fs::remove_file(path);
    }

    /// An event that resets itself is reset by the wait it lets go; one
    /// reset by hand stays set; a wait whose time has passed is
    /// `ETIMEDOUT`.
    #[test]
    fn events_reset_themselves_or_by_hand() {
        let (dev, path) = device();
        // `manual`, `signaled`.
        let auto = make(dev, nt::NTSYNC_IOC_CREATE_EVENT, 0, 0);
        let manual = make(dev, nt::NTSYNC_IOC_CREATE_EVENT, 1, 1);
        assert_eq!(read2(manual, nt::NTSYNC_IOC_EVENT_READ), (0, [1, 1]));
        assert_eq!(Wait::new(&[auto], 1, 0, 0).run(dev, false).0, err(errno::ETIMEDOUT));
        let mut prev = 9u32;
        assert_eq!(ioctl(auto, nt::NTSYNC_IOC_EVENT_SET, (&raw mut prev).cast()), 0);
        assert_eq!(prev, 0);
        assert_eq!(Wait::new(&[auto, manual], 1, 0, 0).run(dev, false), (0, 0));
        assert_eq!(read2(auto, nt::NTSYNC_IOC_EVENT_READ), (0, [0, 0]));
        assert_eq!(Wait::new(&[auto, manual], 1, 0, 0).run(dev, false), (0, 1));
        assert_eq!(read2(manual, nt::NTSYNC_IOC_EVENT_READ), (0, [1, 1]));
        close(auto);
        close(manual);
        close(dev);
        let _ = std::fs::remove_file(path);
    }

    /// A wait that sleeps is served by a post from another thread: an
    /// event set, a semaphore released, all of a wait's objects at once,
    /// an event pulsed (and reset after), the alert (its index the count).
    #[test]
    fn a_sleeping_wait_is_served() {
        let (dev, path) = device();
        let ev = make(dev, nt::NTSYNC_IOC_CREATE_EVENT, 0, 0);
        let sem = make(dev, nt::NTSYNC_IOC_CREATE_SEM, 0, 5);
        let manual = make(dev, nt::NTSYNC_IOC_CREATE_EVENT, 1, 0);
        let alert = make(dev, nt::NTSYNC_IOC_CREATE_EVENT, 0, 0);
        let post = |fd: i32, req: u32| {
            std::thread::sleep(std::time::Duration::from_millis(30));
            let mut v = 1u32;
            assert!(ioctl(fd, req, (&raw mut v).cast()) >= 0);
        };
        let waiter = |fds: Vec<i32>, all: bool, alert: i32| {
            std::thread::spawn(move || Wait::new(&fds, 2, alert, after_ms(5000)).run(dev, all))
        };
        let t = waiter(vec![sem, ev], false, 0);
        post(ev, nt::NTSYNC_IOC_EVENT_SET);
        assert_eq!(t.join().unwrap(), (0, 1));
        let t = waiter(vec![sem, ev], true, 0);
        post(sem, nt::NTSYNC_IOC_SEM_RELEASE);
        post(ev, nt::NTSYNC_IOC_EVENT_SET);
        assert_eq!(t.join().unwrap(), (0, 0));
        assert_eq!(read2(sem, nt::NTSYNC_IOC_SEM_READ), (0, [0, 5]), "both taken");
        let t = waiter(vec![manual], false, 0);
        post(manual, nt::NTSYNC_IOC_EVENT_PULSE);
        assert_eq!(t.join().unwrap(), (0, 0));
        assert_eq!(read2(manual, nt::NTSYNC_IOC_EVENT_READ), (0, [1, 0]), "reset after");
        let t = waiter(vec![sem], false, alert);
        post(alert, nt::NTSYNC_IOC_EVENT_SET);
        assert_eq!(t.join().unwrap(), (0, 1));
        for fd in [ev, sem, manual, alert, dev] {
            close(fd);
        }
        let _ = std::fs::remove_file(path);
    }

    /// A wait's arguments as Linux checks them: no owner, an object named
    /// twice in a wait for all, another instance's object, a descriptor
    /// that is none: `EINVAL`; a wait on an object, a request on the
    /// device: `ENOTTY`.
    #[test]
    fn waits_are_checked_as_linux_checks_them() {
        let (dev, path) = device();
        let (other, other_path) = device();
        let ev = make(dev, nt::NTSYNC_IOC_CREATE_EVENT, 1, 1);
        let theirs = make(other, nt::NTSYNC_IOC_CREATE_EVENT, 1, 1);
        assert_eq!(Wait::new(&[ev], 0, 0, 0).run(dev, false).0, err(errno::EINVAL));
        assert_eq!(Wait::new(&[ev, ev], 1, 0, 0).run(dev, true).0, err(errno::EINVAL));
        assert_eq!(Wait::new(&[ev, ev], 1, 0, 0).run(dev, false), (0, 0));
        assert_eq!(Wait::new(&[theirs], 1, 0, 0).run(dev, false).0, err(errno::EINVAL));
        assert_eq!(Wait::new(&[dev], 1, 0, 0).run(dev, false).0, err(errno::EINVAL));
        assert_eq!(Wait::new(&[ev], 1, 0, 0).run(ev, false).0, err(errno::ENOTTY));
        assert_eq!(read2(dev, nt::NTSYNC_IOC_EVENT_READ).0, err(errno::ENOTTY));
        // Neither file reads or writes.
        let mut b = [0u8; 8];
        assert_eq!(
            io(nr::READ, &[ev as u64, b.as_mut_ptr() as u64, 8, 0, 0, 0]),
            Some(err(errno::EINVAL))
        );
        for fd in [ev, theirs, dev, other] {
            close(fd);
        }
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(other_path);
    }

    /// An object's memory is let go with its last descriptor, a duplicate
    /// keeping it.
    #[test]
    fn an_object_lives_while_a_descriptor_holds_it() {
        let (dev, path) = device();
        let ev = make(dev, nt::NTSYNC_IOC_CREATE_EVENT, 1, 0);
        let dup = crate::host::sys::dup(ev);
        duplicated(ev, dup);
        close(ev);
        let mut prev = 0u32;
        assert_eq!(ioctl(dup, nt::NTSYNC_IOC_EVENT_SET, (&raw mut prev).cast()), 0);
        assert_eq!(read2(dup, nt::NTSYNC_IOC_EVENT_READ), (0, [1, 1]));
        close(dup);
        assert!(!is(dup));
        close(dev);
        let _ = std::fs::remove_file(path);
    }
}
