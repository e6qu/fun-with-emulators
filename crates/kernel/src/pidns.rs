//! Pid namespaces: the pids a process and the ones it sees have inside one.
//!
//! In the initial namespace a guest's pid is its host process's. A
//! namespace fwe makes numbers its processes (and their threads) from 1, in
//! a shared record mapping each number to the host pid behind it, so any
//! process in the namespace can translate either way. A namespace inside
//! another is in that one's record too, as on Linux a process has a pid in
//! every namespace above its own.

use crate::ids::Tid;
use crate::shared::Data;
use crate::snapshot::{Dec, Enc};
use std::collections::BTreeMap;

/// The largest pid a namespace numbers: below `kernel.pid_max`.
fn pid_max() -> i32 {
    crate::sysctl::number(b"kernel/pid_max").map_or(4_194_304, |n| n as i32)
}

/// One pid namespace.
#[derive(Clone, Default, Debug)]
pub struct PidNs {
    /// The namespace this one is inside (its record's directory and
    /// identity), `None` for one inside the initial namespace.
    pub parent: Option<(Vec<u8>, u64)>,
    /// The next number to try.
    pub next: i32,
    /// Each number in use, and the host pid (of the process, or the
    /// thread's process) it stands for; a thread's has its [`Tid`].
    pub pids: BTreeMap<i32, Entry>,
}

/// What a number in a pid namespace stands for.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The host process.
    pub host: i32,
    /// The thread, when this is a number of one of that process's threads
    /// other than its main one (whose number is the process's).
    pub thread: Option<Tid>,
}

impl Data for PidNs {
    fn encode(&self, e: &mut Enc) {
        match &self.parent {
            Some((dir, id)) => {
                e.bool(true);
                e.bytes(dir);
                e.u64(*id);
            }
            None => e.bool(false),
        }
        e.i32(self.next);
        e.u64(self.pids.len() as u64);
        for (n, entry) in &self.pids {
            e.i32(*n);
            e.i32(entry.host);
            e.i32(entry.thread.map_or(0, Tid::get));
        }
    }

    fn decode(d: &mut Dec) -> Self {
        let parent = if d.bool() { Some((d.bytes(), d.u64())) } else { None };
        let next = d.i32();
        let n = d.count(12);
        let pids =
            (0..n).map(|_| (d.i32(), Entry { host: d.i32(), thread: Tid::new(d.i32()) })).collect();
        PidNs { parent, next, pids }
    }
}

impl PidNs {
    /// A new namespace inside `parent`.
    pub fn new(parent: Option<(Vec<u8>, u64)>) -> PidNs {
        PidNs { parent, next: 1, pids: BTreeMap::new() }
    }

    /// A free number, recorded for `entry`.
    pub fn alloc(&mut self, entry: Entry) -> Option<i32> {
        let max = pid_max();
        let start = if self.next >= max { 1 } else { self.next.max(1) };
        let mut n = start;
        loop {
            if let std::collections::btree_map::Entry::Vacant(v) = self.pids.entry(n) {
                v.insert(entry);
                self.next = if n + 1 >= max { 1 } else { n + 1 };
                return Some(n);
            }
            n = if n + 1 >= max { 1 } else { n + 1 };
            if n == start {
                return None;
            }
        }
    }

    /// The number the process with host pid `host` has here.
    pub fn number_of(&self, host: i32) -> Option<i32> {
        self.pids.iter().find(|(_, e)| e.host == host && e.thread.is_none()).map(|(n, _)| *n)
    }

    /// The host pid number `n` stands for.
    pub fn host_of(&self, n: i32) -> Option<i32> {
        self.pids.get(&n).map(|e| e.host)
    }

    /// Forget every number of the host process `host` (it was reaped).
    pub fn release(&mut self, host: i32) {
        self.pids.retain(|_, e| e.host != host);
    }

    /// Forget the numbers of host processes that no longer exist. A
    /// number held for a child that has not yet taken it up (host 0,
    /// [`adopt`]) stays.
    pub fn sweep(&mut self) {
        self.pids.retain(|_, e| {
            crate::ids::HostPid::new(e.host).is_none_or(|h| crate::host::probe(h).exists())
        });
    }
}

/// The process's place in pid namespaces: its own namespace, then each one
/// above it, up to (not including) the initial one; empty in the initial
/// namespace.
pub type Chain = Vec<std::sync::Arc<crate::shared::Record<PidNs>>>;

pub(crate) static CURRENT: std::sync::Mutex<Option<std::sync::Arc<Chain>>> =
    std::sync::Mutex::new(None);

/// The chain the process is in now.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn current() -> Current {
    // (In the initial namespace, which most processes are in, without the
    // lock or a chain of its own.)
    if !nested() {
        return Current(None);
    }
    Current(CURRENT.lock().unwrap_or_else(|e| e.into_inner()).clone())
}

/// The chain the process is in ([`current`]), its namespaces in turn: none
/// in the initial namespace.
pub struct Current(Option<std::sync::Arc<Chain>>);

impl std::ops::Deref for Current {
    type Target = [std::sync::Arc<crate::shared::Record<PidNs>>];

    fn deref(&self) -> &Self::Target {
        self.0.as_deref().map_or(&[], Vec::as_slice)
    }
}

/// Whether [`CURRENT`] is a chain of any namespace: what [`nested`] asks
/// on every call that takes or returns a pid, without the lock.
static NESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Make `chain` the process's ([`crate::ns::Namespaces::pid`]).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn set_current(chain: Chain) {
    // The initial namespace again (a fork child's of a process in it):
    // nothing changes, nothing is written.
    if chain.is_empty() && !nested() {
        // An empty chain with no room holds nothing to free: its drop
        // would only run code laid out apart, a page of its own to a fork
        // child.
        if chain.capacity() == 0 {
            std::mem::forget(chain);
        }
        return;
    }
    let mut current = CURRENT.lock().unwrap_or_else(|e| e.into_inner());
    NESTED.store(!chain.is_empty(), std::sync::atomic::Ordering::Release);
    *current = Some(std::sync::Arc::new(chain));
}

/// The chain of namespaces from `ns` up: its record's parents, joined.
pub fn chain_from(ns: Option<std::sync::Arc<crate::shared::Record<PidNs>>>) -> Chain {
    let mut out = Vec::new();
    let mut at = ns;
    while let Some(r) = at {
        let parent = r.get().parent.clone();
        out.push(r);
        at = parent.and_then(|(dir, id)| {
            crate::shared::Record::join(&dir, id).ok().map(std::sync::Arc::new)
        });
    }
    out
}

/// Number a new process or thread in every namespace of `chain`, for the
/// host pid `host` (0 until known, see [`set_host`]). Returns the numbers,
/// the chain's first namespace's first.
pub fn alloc(
    chain: &[std::sync::Arc<crate::shared::Record<PidNs>>],
    host: i32,
    thread: Option<Tid>,
) -> Result<Vec<i32>, i32> {
    alloc_chosen(chain, host, thread, &[])
}

/// [`alloc`], with the numbers `chosen` (`clone3`'s `set_tid`) in the
/// first namespaces of the chain: `EINVAL` for one out of range (or other
/// than 1 in a namespace with no init yet), `EEXIST` for one taken.
pub fn alloc_chosen(
    chain: &[std::sync::Arc<crate::shared::Record<PidNs>>],
    host: i32,
    thread: Option<Tid>,
    chosen: &[i32],
) -> Result<Vec<i32>, i32> {
    use fwe_abi::errno;
    let mut nums = Vec::with_capacity(chain.len());
    for (i, r) in chain.iter().enumerate() {
        let take = |ns: &mut PidNs| match chosen.get(i) {
            None => ns.alloc(Entry { host, thread }).ok_or(errno::EAGAIN),
            Some(&n) => {
                if n < 1 || n >= pid_max() || (n != 1 && !ns.pids.contains_key(&1)) {
                    return Err(errno::EINVAL);
                }
                if ns.pids.contains_key(&n) {
                    return Err(errno::EEXIST);
                }
                ns.pids.insert(n, Entry { host, thread });
                Ok(n)
            }
        };
        match r.update(take) {
            Ok(n) => nums.push(n),
            Err(e) => {
                // Undo the ones made.
                for (r, n) in chain.iter().zip(&nums) {
                    let _ = r.update(|ns| {
                        ns.pids.remove(n);
                        Ok(())
                    });
                }
                return Err(e);
            }
        }
    }
    Ok(nums)
}

/// Record the host pid behind the numbers [`alloc`] gave a process before
/// it existed.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn set_host(chain: &[std::sync::Arc<crate::shared::Record<PidNs>>], nums: &[i32], host: i32) {
    if !chain.is_empty() {
        set_host_in(chain, nums, host);
    }
}

/// [`set_host`], in the namespaces of a `chain` that has some.
#[inline(never)]
fn set_host_in(chain: &[std::sync::Arc<crate::shared::Record<PidNs>>], nums: &[i32], host: i32) {
    for (r, n) in chain.iter().zip(nums) {
        let _ = r.update(|ns| {
            if let Some(e) = ns.pids.get_mut(n) {
                e.host = host;
            }
            Ok(())
        });
    }
}

/// The pid the process with host pid `host` has in the current
/// namespace, or 0 when it is outside it (as Linux reports a process the
/// observer cannot see).
pub fn to_guest(host: i32) -> i32 {
    match current().first() {
        None => host,
        Some(r) => r.get().number_of(host).or_else(|| recently(host, r.dir())).unwrap_or(0),
    }
}

/// Numbers just released by a reap, by host pid and namespace record: a
/// `SIGCHLD` delivered after its `wait` still names the child by its pid.
pub(crate) static RECENT: std::sync::Mutex<std::collections::VecDeque<(i32, Vec<u8>, i32)>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());

fn remember_released(host: i32, dir: &[u8], n: i32) {
    let mut r = RECENT.lock().unwrap_or_else(|e| e.into_inner());
    r.retain(|(h, d, _)| !(*h == host && d == dir));
    if r.len() >= 64 {
        r.pop_front();
    }
    r.push_back((host, dir.to_vec(), n));
}

fn recently(host: i32, dir: &[u8]) -> Option<i32> {
    let r = RECENT.lock().unwrap_or_else(|e| e.into_inner());
    r.iter().rev().find(|(h, d, _)| *h == host && d == dir).map(|e| e.2)
}

/// Forget the numbers an adopted process `host` had (`numbers`: by
/// namespace record), as it is reaped: those, not whatever its host pid
/// might stand for by now.
pub fn released(numbers: &[(Vec<u8>, i32)], host: i32) {
    for r in current().iter() {
        let Some(&(_, n)) = numbers.iter().find(|(d, _)| d == r.dir()) else { continue };
        remember_released(host, r.dir(), n);
        let _ = r.update(|ns| {
            if ns.pids.get(&n).is_some_and(|e| e.host == host && e.thread.is_none()) {
                ns.pids.remove(&n);
            }
            Ok(())
        });
    }
}

/// The host process behind `pid` in the current namespace.
pub fn to_host(pid: i32) -> Option<crate::ids::HostPid> {
    match current().first() {
        None => crate::ids::HostPid::new(pid),
        Some(r) => r.get().host_of(pid).and_then(crate::ids::HostPid::new),
    }
}

/// The thread number `n` of the current namespace names (one of a
/// process's threads other than its main one).
pub fn thread_of(n: i32) -> Option<Tid> {
    current().first()?.get().pids.get(&n)?.thread
}

/// Thread `t`'s number in the current namespace (a main thread's is its
/// process's), or 0 when it is outside it.
pub fn thread_number(t: Tid) -> i32 {
    match current().first() {
        None => t.get(),
        Some(r) => {
            let ns = r.get();
            let n = ns.pids.iter().find(|(_, e)| e.thread == Some(t)).map(|(n, _)| *n);
            n.or_else(|| ns.number_of(t.get())).unwrap_or(0)
        }
    }
}

/// The pid namespaces a process whose namespace records are `dirs` has a
/// number in, as the reader sees them (what `/proc/<pid>/status` lists in
/// `NSpid` and its kin): the reader's own first (`None` for the initial
/// namespace, whose numbers are host pids), then each below it, down to
/// the process's own. A process the reader cannot see (outside the
/// reader's namespace) has the reader's alone, where its number is 0.
pub fn levels_of(dirs: &[Vec<u8>]) -> Vec<Option<std::sync::Arc<crate::shared::Record<PidNs>>>> {
    let own = dirs
        .iter()
        .find(|d| is_pid_dir(d))
        .and_then(|d| crate::shared::Record::join(d, crate::shared::id_of(d)?).ok())
        .map(std::sync::Arc::new);
    // Its own first, then each one up.
    let chain = chain_from(own);
    let reader = current().first().cloned();
    let mut levels = Vec::new();
    match &reader {
        None => {
            levels.extend(chain.into_iter().map(Some));
            levels.push(None);
        }
        Some(top) => {
            let Some(at) = chain.iter().position(|r| r.dir() == top.dir()) else {
                return vec![reader];
            };
            levels.extend(chain.into_iter().take(at + 1).map(Some));
        }
    }
    levels.reverse();
    levels
}

/// The number host process `host` (or its thread `thread`, other than
/// its main one) has in the pid namespace `level` (as [`levels_of`] gives
/// them), or 0 where it has none.
pub fn number_in(
    level: &Option<std::sync::Arc<crate::shared::Record<PidNs>>>,
    host: i32,
    thread: Option<Tid>,
) -> i32 {
    match level {
        None => thread.map_or(host, Tid::get),
        Some(r) => {
            let ns = r.get();
            let n = thread
                .and_then(|t| ns.pids.iter().find(|(_, e)| e.thread == Some(t)).map(|(n, _)| *n));
            n.or_else(|| ns.number_of(host)).unwrap_or(0)
        }
    }
}

/// Whether the process is in a pid namespace of fwe's.
pub fn nested() -> bool {
    NESTED.load(std::sync::atomic::Ordering::Acquire)
}

/// The init of the namespace whose record is `ns` has ended: end every
/// other process in it (those of namespaces inside it too, which are
/// numbered here), as Linux does.
pub fn zap(ns: &crate::shared::Record<PidNs>, init: i32) {
    let hosts: std::collections::BTreeSet<i32> = ns
        .get()
        .pids
        .values()
        .filter(|e| e.thread.is_none() && e.host > 0)
        .map(|e| e.host)
        .collect();
    // Only processes that are still members: a number left behind can name
    // a host pid that has since been given to another process.
    let members = hosts.into_iter().filter(|&h| h != init).filter_map(crate::ids::HostPid::new);
    for h in members.filter(|&h| member(h, ns.dir())) {
        // Relayed, so a VM process takes its VM down first.
        crate::host::kill_process(h, libc::SIGKILL);
    }
}

/// Whether a process of the namespace whose record is `ns`, other than
/// its init `init`, still runs (a zombie has ended).
pub fn members_alive(ns: &crate::shared::Record<PidNs>, init: i32) -> bool {
    let hosts: std::collections::BTreeSet<i32> = ns
        .get()
        .pids
        .values()
        .filter(|e| e.thread.is_none() && e.host > 0)
        .map(|e| e.host)
        .collect();
    hosts.into_iter().filter(|&h| h != init).filter_map(crate::ids::HostPid::new).any(|h| {
        crate::procreg::host_info(h).is_some_and(|(_, _, zombie)| !zombie) && member(h, ns.dir())
    })
}

/// Whether live host process `host` is in the pid namespace whose record
/// is `dir` (or one inside it), by fwe's record of it.
fn member(host: crate::ids::HostPid, dir: &[u8]) -> bool {
    let Some(r) = crate::procreg::read(host) else { return false };
    pid_dirs(&r.ns).into_iter().any(|d| {
        crate::shared::Record::<PidNs>::join(&d, 0).ok().is_some_and(|ns| {
            chain_from(Some(std::sync::Arc::new(ns))).iter().any(|n| n.dir() == dir)
        })
    })
}

/// The pid namespaces' records among a process's namespaces' records.
fn pid_dirs(dirs: &[Vec<u8>]) -> Vec<Vec<u8>> {
    dirs.iter().filter(|d| is_pid_dir(d)).cloned().collect()
}

/// Whether the namespace record `dir` is a pid namespace's (its name
/// `v<FORMAT>-pid-...`), told without the heap.
pub fn is_pid_dir(dir: &[u8]) -> bool {
    let name = dir.rsplit(|&b| b == b'/').next().unwrap_or_default();
    let Some(rest) = name.strip_prefix(b"v") else { return false };
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    let format = rest[..digits]
        .iter()
        .try_fold(0u32, |n, &b| n.checked_mul(10)?.checked_add(u32::from(b - b'0')));
    digits > 0 && format == Some(crate::shared::FORMAT) && rest[digits..].starts_with(b"-pid-")
}

/// Host process `host`, in the namespaces whose records are `dirs`, has
/// gone: if it was the init of one, that namespace ends.
pub fn init_gone(dirs: &[Vec<u8>], host: i32) {
    for d in pid_dirs(dirs) {
        if let Ok(ns) = crate::shared::Record::<PidNs>::join(&d, 0)
            && ns.get().host_of(1) == Some(host)
        {
            zap(&ns, host);
        }
    }
}

/// This process is ending: if it is its pid namespace's init, the
/// namespace ends with it.
pub fn exiting() {
    let me = crate::host::pid().get();
    if let Some(ns) = current().first()
        && ns.get().number_of(me) == Some(1)
    {
        zap(ns, me);
    }
}

/// The pid namespace of fwe's whose init is host process `host`, if any:
/// the one to end with it when it is sent `SIGKILL`, which it cannot see
/// coming ([`zap`]).
pub fn led_by(host: crate::ids::HostPid) -> Option<crate::shared::Record<PidNs>> {
    let r = crate::procreg::read(host)?;
    pid_dirs(&r.ns)
        .iter()
        .filter_map(|d| crate::shared::Record::<PidNs>::join(d, 0).ok())
        .find(|ns| ns.get().host_of(1) == Some(host.get()))
}

/// Forget a reaped child's numbers, in every namespace of the chain.
pub fn reaped(host: i32) {
    for r in current().iter() {
        if let Some(n) = r.get().number_of(host) {
            remember_released(host, r.dir(), n);
        }
        let _ = r.update(|ns| {
            ns.release(host);
            Ok(())
        });
    }
}

/// A pid argument (`0` for the caller) as the host pid it names, or
/// `ESRCH`.
pub fn host_arg(pid: i32) -> Result<i32, i32> {
    if pid <= 0 || !nested() {
        return Ok(pid);
    }
    to_host(pid).map(crate::ids::HostPid::get).ok_or(fwe_abi::errno::ESRCH)
}

/// A host pid a call returns (an error passes through) as the guest's.
pub fn guest_ret(r: i64) -> i64 {
    if r > 0 && nested() { to_guest(r as i32) as i64 } else { r }
}

/// Take up the pid namespaces `ns` names, in a process that starts on
/// state another wrote (a re-executed fwe, a VM fork child): returns the
/// process's pid in its own namespace, `known` if the parent gave it, else
/// what the namespace's record holds for this host process.
pub fn adopt(ns: &crate::ns::Namespaces, known: i32) -> i32 {
    set_current(chain_from(ns.pid.clone()));
    let host = crate::host::pid().get();
    if known > 0 {
        // Its number stands for it from now on, not only once the parent
        // gets to it.
        if let Some(r) = current().first() {
            let _ = r.update(|ns| {
                if let Some(e) = ns.pids.get_mut(&known).filter(|e| e.host == 0) {
                    e.host = host;
                }
                Ok(())
            });
        }
        return known;
    }
    match current().first() {
        Some(r) => r.get().number_of(host).unwrap_or(host),
        None => host,
    }
}

/// Each thread's numbers in the namespaces of the chain, by its number in
/// the first.
pub(crate) static THREAD_NUMS: std::sync::Mutex<BTreeMap<i32, Vec<i32>>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Remember the numbers [`alloc`] gave thread `tid`.
pub fn remember_thread(tid: i32, nums: Vec<i32>) {
    THREAD_NUMS.lock().unwrap_or_else(|e| e.into_inner()).insert(tid, nums);
}

/// Forget a thread's numbers in every namespace of the chain (it exited).
pub fn release_thread(tid: i32) {
    let nums = THREAD_NUMS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&tid)
        .unwrap_or_else(|| vec![tid]);
    for (r, n) in current().iter().zip(nums) {
        let _ = r.update(|ns| {
            if ns.pids.get(&n).is_some_and(|e| e.thread.is_some()) {
                ns.pids.remove(&n);
            }
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pid_namespace_record_is_told_by_its_name() {
        let f = crate::shared::FORMAT;
        assert!(is_pid_dir(format!("/s/v{f}-pid-12-3").as_bytes()));
        assert!(is_pid_dir(format!("v{f}-pid-").as_bytes()));
        assert!(!is_pid_dir(format!("/s/v{f}-net-12").as_bytes()));
        assert!(!is_pid_dir(format!("/s/v{}-pid-12", f + 1).as_bytes()));
        assert!(!is_pid_dir(format!("/s/v{f}0-pid-12").as_bytes()));
        assert!(!is_pid_dir(b"/s/v-pid-12"));
        assert!(!is_pid_dir(format!("/s/v{f}-pid-1/x").as_bytes()));
        assert!(!is_pid_dir(b""));
        assert!(!is_pid_dir(b"/s/v99999999999999999999-pid-"));
    }

    #[test]
    fn numbers_from_one_and_maps_both_ways() {
        let mut ns = PidNs::new(None);
        assert_eq!(ns.alloc(Entry { host: 500, thread: None }), Some(1));
        assert_eq!(ns.alloc(Entry { host: 500, thread: Tid::new(100_064) }), Some(2));
        assert_eq!(ns.alloc(Entry { host: 600, thread: None }), Some(3));
        assert_eq!(ns.number_of(600), Some(3));
        assert_eq!(ns.number_of(500), Some(1));
        assert_eq!(ns.host_of(2), Some(500));
        ns.release(500);
        assert_eq!(ns.host_of(1), None);
        assert_eq!(ns.alloc(Entry { host: 700, thread: None }), Some(4));
        let mut e = Enc::new();
        ns.encode(&mut e);
        let b = e.into_bytes();
        let back = PidNs::decode(&mut Dec::new(&b));
        assert_eq!(back.pids, ns.pids);
    }
}
