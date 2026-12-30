//! fwe's record of each process, which other fwe processes read: its cgroup
//! (what `cgroup.procs` lists and writing to it changes), the shared
//! records of its namespaces (which keep them from being collected, see
//! [`crate::shared::collect`]), and its line of ancestors and whether it
//! is a child subreaper (who takes its children if it ends, see
//! [`crate::reaper`]). One for each host pid, in the process store's memory
//! ([`crate::procstore`]), with the process's start time, so the record of
//! a process that has gone is never taken for a new one with its pid.
//!
//! A process that ends where a reaper might adopt it leaves an [`Ended`]
//! record of how it ended, which its parent's `wait` removes, or else the
//! reaper that adopts it once its parent is gone.

use crate::ids::HostPid;
use crate::snapshot::{Dec, Enc};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

/// What fwe records of a process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcRecord {
    /// When the host process started, in microseconds since the epoch.
    pub start: u64,
    /// Its cgroup, a path from the hierarchy's root: empty until known
    /// (a record a just-forked child or its parent writes first, which the
    /// other then fills), and the root's then ([`ProcRecord::cgroup`]).
    pub cgroup: Vec<u8>,
    /// The directories of the shared records of its namespaces.
    pub ns: Vec<Vec<u8>>,
    /// Its name (`comm`), command line (NUL-separated) and program's path,
    /// for `/proc/<pid>`.
    pub comm: Vec<u8>,
    pub cmdline: Vec<u8>,
    pub exe: Vec<u8>,
    /// Its parent, the parent's parent and so on, as (host pid, start
    /// time), up to the first process fwe did not start.
    pub lineage: Vec<Proc>,
    /// The init of its parent's pid namespace, which its adoption stops at
    /// (`None` in the initial namespace).
    pub bound: Option<Proc>,
    /// Whether it is a child subreaper (`PR_SET_CHILD_SUBREAPER`).
    pub subreaper: bool,
    /// The orphans below it that already had their adopter when it became
    /// a subreaper, which it does not take from that adopter.
    pub declined: Vec<Proc>,
    /// The orphans it adopted as a subreaper, which stay its own once it
    /// no longer is one.
    pub kept: Vec<Proc>,
    /// Its process group, as it last set it (what a `wait` for a group
    /// matches it by once it is gone).
    pub pgid: i32,
    /// Whether the host reaps its children as they end (it ignores
    /// `SIGCHLD`, or set `SA_NOCLDWAIT`): no reaper is to take them.
    pub autoreap: bool,
    /// Its `oom_score_adj` (-1000 to 1000), which its children inherit.
    pub oom_score_adj: i32,
    /// The least `oom_score_adj` it can set without `CAP_SYS_RESOURCE`: the
    /// last one a privileged process set it to (inherited too).
    pub oom_score_adj_min: i32,
    /// Its user and group ids, as the kernel holds them (real, effective,
    /// saved and filesystem user ids, then the same of groups): what its
    /// files in `/proc` are owned by.
    pub ids: [u32; 8],
    /// Its supplementary groups (initial namespace ids): what
    /// `SO_PEERGROUPS` and its `/proc/<pid>/status` give.
    pub groups: Vec<u32>,
    /// Resource limits another process set for it with `prlimit`
    /// (resource, soft, hard), which it takes up at its next system call
    /// (it is woken to, [`crate::signote::limits_set`]).
    pub limits: Vec<(u32, u64, u64)>,
    /// Its resource limits as it last published them (resource, soft,
    /// hard): what another process's `prlimit` reads.
    pub rlimits: Vec<(u32, u64, u64)>,
    /// Its nice value (-20 to 19, `setpriority`), which its children
    /// inherit.
    pub nice: i32,
    /// Its scheduling policy and attributes ([`crate::sched`]), which its
    /// children inherit.
    pub sched: Sched,
    /// Its main thread's timer slack and the default a slack of 0 restores
    /// (`PR_SET_TIMERSLACK`, `/proc/<pid>/timerslack_ns`), in nanoseconds.
    pub slack: (u64, u64),
    /// Whether it has run a program of its own since its fork (Linux's
    /// `PF_FORKNOEXEC` cleared): a parent can no longer move it to another
    /// process group.
    pub execed: bool,
    /// The auxiliary vector its program started with (`/proc/<pid>/auxv`,
    /// where a debugger finds where the program was loaded).
    pub auxv: Vec<u8>,
    /// The namespaces it holds apart from its own (records' directories):
    /// those its threads are in, and those its namespace descriptors and
    /// sockets are of, which they hold as the process does its own.
    pub held: Vec<Vec<u8>>,
    /// Its parent (the head of its line) is not its parent on the host:
    /// it was made with `CLONE_PARENT`, so its parent waits for it as a
    /// reaper waits for one it adopted ([`crate::reaper`]).
    pub foster: bool,
    /// Its CPU affinity (`sched_setaffinity`), a mask of 64-bit words;
    /// empty for every CPU. Its children inherit it; another process sets
    /// and reads it here.
    pub affinity: Vec<u64>,
    /// What another process's access to it, and its `/proc/<pid>/status`,
    /// depend on.
    pub sec: Security,
}

/// What of a process's security state others look at: its capability
/// sets (`capget`, `/proc/<pid>/status`, whether a tracer holds at least
/// its permitted set), whether it is dumpable, who it lets trace it
/// (`PR_SET_PTRACER`), and its `no_new_privs` and seccomp state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Security {
    /// Effective, permitted, inheritable, bounding and ambient sets.
    pub caps: [u64; 5],
    /// Its dumpable value ([`crate::coredump::dumpable`]).
    pub dumpable: u8,
    /// The host pid of the process that can trace it besides its
    /// ancestors (`PR_SET_PTRACER`), -1 for any, 0 for none.
    pub ptracer: i32,
    pub no_new_privs: bool,
    /// Its seccomp mode (0, 1 strict, 2 filtering) and number of filters.
    pub seccomp: u8,
    pub filters: u32,
}

impl Default for Security {
    /// A process fwe knows nothing more of: root's, dumpable.
    fn default() -> Self {
        let c = crate::caps::Caps::default();
        Security {
            caps: [c.effective, c.permitted, c.inheritable, c.bounding, c.ambient],
            dumpable: crate::coredump::SUID_DUMP_USER,
            ptracer: 0,
            no_new_privs: false,
            seccomp: 0,
            filters: 0,
        }
    }
}

impl Security {
    fn encode(&self, e: &mut Enc) {
        for c in self.caps {
            e.u64(c);
        }
        e.u8(self.dumpable);
        e.i32(self.ptracer);
        e.bool(self.no_new_privs);
        e.u8(self.seccomp);
        e.u32(self.filters);
    }

    fn decode(d: &mut Dec) -> Security {
        let caps = [d.u64(), d.u64(), d.u64(), d.u64(), d.u64()];
        let (dumpable, ptracer, no_new_privs) = (d.u8(), d.i32(), d.bool());
        Security { caps, dumpable, ptracer, no_new_privs, seccomp: d.u8(), filters: d.u32() }
    }
}

/// The security state this process last published ([`publish_security`]).
// fork: taken only under the kernel lock.
static PUBLISHED: std::sync::Mutex<Option<Security>> = std::sync::Mutex::new(None);

/// This process's security state is `s`: written to its record when it
/// changed.
pub fn publish_security(s: Security) {
    let mut p = PUBLISHED.lock().unwrap_or_else(|e| e.into_inner());
    if *p != Some(s) && change(me(), |r| r.sec = s).is_ok() {
        *p = Some(s);
    }
}

/// Host process `pid`'s security state, if fwe has its record.
pub fn security(pid: HostPid) -> Option<Security> {
    read(pid).map(|r| r.sec)
}

/// A host process, as its pid and its start time.
pub type Proc = (HostPid, u64);

/// A process's scheduling policy and attributes, as `sched_setattr` sets
/// them (the nice value is the record's own).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sched {
    pub policy: u32,
    /// The real-time priority (1 to 99, for `SCHED_FIFO` and `SCHED_RR`).
    pub priority: u32,
    /// `SCHED_RESET_ON_FORK`.
    pub reset_on_fork: bool,
    /// `SCHED_DEADLINE`'s runtime, deadline and period, in nanoseconds.
    pub runtime: u64,
    pub deadline: u64,
    pub period: u64,
    /// The utilisation clamps (0 to 1024), and whether each was set.
    pub util_min: Option<u32>,
    pub util_max: Option<u32>,
}

impl Sched {
    /// Whether its policy is a real-time one (`SCHED_FIFO`, `SCHED_RR`),
    /// which the host is asked to keep ([`crate::host::set_thread_realtime`]).
    #[inline]
    pub fn realtime(&self) -> bool {
        use fwe_abi::sched::*;
        matches!(self.policy, SCHED_FIFO | SCHED_RR)
    }

    fn encode(&self, e: &mut Enc) {
        e.u32(self.policy);
        e.u32(self.priority);
        e.bool(self.reset_on_fork);
        e.u64(self.runtime);
        e.u64(self.deadline);
        e.u64(self.period);
        for v in [self.util_min, self.util_max] {
            e.bool(v.is_some());
            e.u32(v.unwrap_or(0));
        }
    }

    fn decode(d: &mut Dec) -> Sched {
        let (policy, priority, reset_on_fork) = (d.u32(), d.u32(), d.bool());
        let (runtime, deadline, period) = (d.u64(), d.u64(), d.u64());
        let mut clamp = || {
            let (set, v) = (d.bool(), d.u32());
            set.then_some(v)
        };
        let (util_min, util_max) = (clamp(), clamp());
        Sched { policy, priority, reset_on_fork, runtime, deadline, period, util_min, util_max }
    }
}

fn put_procs(e: &mut Enc, ps: &[Proc]) {
    e.u64(ps.len() as u64);
    for (p, s) in ps {
        e.i32(p.get());
        e.u64(*s);
    }
}

fn get_procs(d: &mut Dec) -> Vec<Proc> {
    let n = d.count(12);
    // (A pid that is not one marks the record bad, and it is not taken.)
    (0..n).filter_map(|_| Some((d.host_pid()?, d.u64()))).collect()
}

fn put_opt(e: &mut Enc, p: Option<Proc>) {
    put_procs(e, p.as_slice());
}

fn get_opt(d: &mut Dec) -> Option<Proc> {
    get_procs(d).first().copied()
}

/// The directory `name` in fwe's private directory, made the first time
/// this process asks for it.
fn made_dir(cell: &'static std::sync::OnceLock<Vec<u8>>, name: &str) -> Option<Vec<u8>> {
    if let Some(d) = cell.get() {
        return Some(d.clone());
    }
    let mut d = crate::fs::shm::user_dir().ok()?;
    d.extend_from_slice(format!("/v{}-{name}", crate::shared::FORMAT).as_bytes());
    // SAFETY: [ffi] a NUL-terminated path in fwe's private directory.
    unsafe { libc::mkdir(std::ffi::CString::new(d.clone()).ok()?.as_ptr(), 0o700) };
    Some(cell.get_or_init(|| d).clone())
}

/// The directory beside the process records where the sockets a process
/// is sent descriptors on are bound ([`crate::signote`]), and whose name
/// the initial pid namespace's records are named under.
pub fn records_dir() -> Option<Vec<u8>> {
    static DIR: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    made_dir(&DIR, "procs")
}

/// Host process `pid`'s parent as the host has it, if it exists.
pub fn host_parent(pid: HostPid) -> Option<i32> {
    host_info(pid).map(|(_, ppid, _)| ppid)
}

/// When host process `pid` started, if it exists.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn start_time(pid: HostPid) -> Option<u64> {
    if pid == crate::host::pid() {
        return own_start();
    }
    host_info(pid).map(|(start, _, _)| start)
}

/// This process's start time, asked of the host once (a fork child's is
/// its own: its pid is another).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn own_start() -> Option<u64> {
    use std::sync::atomic::Ordering::SeqCst;
    let pid = crate::host::pid();
    if OWN_START_OF.load(SeqCst) == pid.get() {
        return Some(OWN_START.load(SeqCst));
    }
    let (start, _, _) = host_info(pid)?;
    own_start_is(start);
    Some(start)
}

/// The process [`OWN_START`] is the start time of.
static OWN_START_OF: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
/// This process's start time, once known ([`own_start`]).
static OWN_START: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// This process's start time is `start`, as the host gave it to the
/// process that wrote its record (a fork child's parent, which wrote it
/// before the child went on): not asked of the host again.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn own_start_is(start: u64) {
    use std::sync::atomic::Ordering::SeqCst;
    // (Two threads storing at once store the same.)
    OWN_START.store(start, SeqCst);
    OWN_START_OF.store(crate::host::pid().get(), SeqCst);
}

/// The process whose line of ancestors, bound and foster flag are kept
/// below ([`keep_line`]): a fork child of it inherits them, and keeps its
/// own.
static KEPT_FOR: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
static KEPT_LINEAGE: std::sync::atomic::AtomicPtr<Proc> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
static KEPT_LEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// The bound's pid (0 for none) and start time.
static KEPT_BOUND: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
static KEPT_BOUND_START: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static KEPT_FOSTER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// In a fork child, as it starts: its line of ancestors and its bound
/// (`line`) and whether it is a foster child (`foster`), as its parent
/// made them for its record. Nothing changes them in the record once the
/// fork made them, so its end is recorded with these ([`exiting`]),
/// without a read of its record, which would copy it to the heap: in a
/// fork child, every page of the host allocator's it touches is a fault.
/// (The line's memory is kept for the process's life: a fork child of
/// this one keeps its own over it.) Called while the process has one
/// thread.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn keep_line(line: (Vec<Proc>, Option<Proc>), foster: bool) {
    use std::sync::atomic::Ordering::SeqCst;
    let (lineage, bound) = line;
    let lineage = std::mem::ManuallyDrop::new(lineage);
    KEPT_LINEAGE.store(lineage.as_ptr().cast_mut(), SeqCst);
    KEPT_LEN.store(lineage.len(), SeqCst);
    KEPT_BOUND.store(bound.map_or(0, |b| b.0.get()), SeqCst);
    KEPT_BOUND_START.store(bound.map_or(0, |b| b.1), SeqCst);
    KEPT_FOSTER.store(foster, SeqCst);
    KEPT_FOR.store(crate::host::pid().get(), SeqCst);
}

/// What a process's end is recorded with: its start time, its line of
/// ancestors, its bound and whether it is a foster child ([`exiting`]).
type Ending = (u64, std::borrow::Cow<'static, [Proc]>, Option<Proc>, bool);

/// What [`keep_line`] kept, if it kept it for this process.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn kept_line() -> Option<(&'static [Proc], Option<Proc>, bool)> {
    use std::sync::atomic::Ordering::SeqCst;
    if KEPT_FOR.load(SeqCst) != crate::host::pid().get() {
        return None;
    }
    let (at, len) = (KEPT_LINEAGE.load(SeqCst), KEPT_LEN.load(SeqCst));
    let lineage: &'static [Proc] = if len == 0 {
        &[]
    } else {
        // SAFETY: [ptr] `keep_line` stored a vector's elements and length, and
        // never lets that memory go.
        unsafe { std::slice::from_raw_parts(at, len) }
    };
    let bound = HostPid::new(KEPT_BOUND.load(SeqCst)).map(|p| (p, KEPT_BOUND_START.load(SeqCst)));
    Some((lineage, bound, KEPT_FOSTER.load(SeqCst)))
}

fn encode(r: &ProcRecord) -> Vec<u8> {
    encode_fields(&Fields {
        start: r.start,
        cgroup: &r.cgroup,
        ns: &r.ns,
        comm: &r.comm,
        cmdline: &r.cmdline,
        exe: &r.exe,
        lineage: &r.lineage,
        bound: r.bound,
        foster: r.foster,
        subreaper: r.subreaper,
        declined: &r.declined,
        kept: &r.kept,
        pgid: r.pgid,
        autoreap: r.autoreap,
        oom_score_adj: r.oom_score_adj,
        oom_score_adj_min: r.oom_score_adj_min,
        ids: r.ids,
        groups: &r.groups,
        limits: &r.limits,
        nice: r.nice,
        sched: r.sched,
        slack: r.slack,
        execed: r.execed,
        auxv: &r.auxv,
        held: &r.held,
        affinity: &r.affinity,
        rlimits: &r.rlimits,
        sec: r.sec,
    })
}

/// A record's fields as [`encode`] writes them, each where it is: a
/// record is written from parts kept elsewhere with no copy of each made
/// ([`Prepared::of`]).
struct Fields<'a> {
    start: u64,
    cgroup: &'a [u8],
    ns: &'a [Vec<u8>],
    comm: &'a [u8],
    cmdline: &'a [u8],
    exe: &'a [u8],
    lineage: &'a [Proc],
    bound: Option<Proc>,
    foster: bool,
    subreaper: bool,
    declined: &'a [Proc],
    kept: &'a [Proc],
    pgid: i32,
    autoreap: bool,
    oom_score_adj: i32,
    oom_score_adj_min: i32,
    ids: [u32; 8],
    groups: &'a [u32],
    limits: &'a [(u32, u64, u64)],
    nice: i32,
    sched: Sched,
    slack: (u64, u64),
    execed: bool,
    auxv: &'a [u8],
    held: &'a [Vec<u8>],
    affinity: &'a [u64],
    rlimits: &'a [(u32, u64, u64)],
    sec: Security,
}

fn encode_fields(r: &Fields) -> Vec<u8> {
    // Made with room for the last record encoded, which most are near: an
    // encoder that grew would leave a block of each size it had on the
    // heap's lists (each a page written, after a fork a fault).
    let mut e = Enc::with_capacity(LAST_SIZE.load(std::sync::atomic::Ordering::Relaxed));
    e.u64(r.start);
    e.bytes(r.cgroup);
    e.u64(r.ns.len() as u64);
    for d in r.ns {
        e.bytes(d);
    }
    e.bytes(r.comm);
    e.bytes(r.cmdline);
    e.bytes(r.exe);
    put_procs(&mut e, r.lineage);
    put_opt(&mut e, r.bound);
    e.bool(r.foster);
    e.bool(r.subreaper);
    put_procs(&mut e, r.declined);
    put_procs(&mut e, r.kept);
    e.i32(r.pgid);
    e.bool(r.autoreap);
    e.i32(r.oom_score_adj);
    e.i32(r.oom_score_adj_min);
    for id in r.ids {
        e.u32(id);
    }
    e.u64(r.groups.len() as u64);
    for &g in r.groups {
        e.u32(g);
    }
    e.u64(r.limits.len() as u64);
    for &(res, soft, hard) in r.limits {
        e.u32(res);
        e.u64(soft);
        e.u64(hard);
    }
    e.i32(r.nice);
    r.sched.encode(&mut e);
    e.u64(r.slack.0);
    e.u64(r.slack.1);
    e.bool(r.execed);
    e.bytes(r.auxv);
    e.u64(r.held.len() as u64);
    for d in r.held {
        e.bytes(d);
    }
    e.u64(r.affinity.len() as u64);
    for &w in r.affinity {
        e.u64(w);
    }
    e.u64(r.rlimits.len() as u64);
    for &(res, soft, hard) in r.rlimits {
        e.u32(res);
        e.u64(soft);
        e.u64(hard);
    }
    r.sec.encode(&mut e);
    let bytes = e.into_bytes();
    LAST_SIZE.store(bytes.len(), std::sync::atomic::Ordering::Relaxed);
    bytes
}

/// The size of the record [`encode`] last made.
static LAST_SIZE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Each process with a record, as a line: its host pid, its pid in each
/// pid namespace from the initial one down to its own (what its
/// `/proc/<pid>/status` gives as `NSpid`), its name and its command line:
/// what ties the host's view of a hung run (its pids, its samples) to the
/// guest's. Not waited for: a record that cannot be read now is said so.
pub fn describe() -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for pid in crate::procstore::pids() {
        let Some(r) = read_any(pid) else {
            let _ = writeln!(out, "host {}: no record readable", pid.get());
            continue;
        };
        let levels = crate::pidns::levels_of(&r.ns);
        let pids: Vec<String> = levels
            .iter()
            .map(|l| crate::pidns::number_in(l, pid.get(), None).to_string())
            .collect();
        let cmdline: Vec<String> = r
            .cmdline
            .split(|&b| b == 0)
            .filter(|a| !a.is_empty())
            .take(8)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        let _ = writeln!(
            out,
            "host {}: pids {} {} [{}]",
            pid.get(),
            pids.join(" "),
            String::from_utf8_lossy(&r.comm),
            cmdline.join(" ")
        );
    }
    out
}

/// The record of live host process `pid`.
pub fn read(pid: HostPid) -> Option<ProcRecord> {
    if pid == crate::host::pid() {
        return with_held(pid, read_own(pid));
    }
    let r = read_any(pid).filter(|r| start_time(pid) == Some(r.start));
    if r.is_none() && crate::procstore::unwritten(pid) {
        // A process just forked writes its own record as it starts
        // ([`own_whole`]): wait for it, as it is there on Linux, however
        // long a busy host keeps it from writing; not for one gone, gone
        // into the program without one, or stopped by the host before it
        // wrote (a stop of the terminal's process group), which a continue
        // it might be waiting for here would end.
        let live = || host_info(pid).is_some_and(|(_, _, zombie)| !zombie);
        let busy = crate::procstore::Busy::new();
        loop {
            if let Some(r) = read_any(pid).filter(|r| start_time(pid) == Some(r.start)) {
                return with_held(pid, Some(r));
            }
            if !live() {
                // Gone before it wrote one.
                crate::procstore::forget_unwritten(pid);
                break;
            }
            if host_stopped(pid) {
                break;
            }
            // One that went into the program without a record writes none
            // (it writes it before): ended in the guest's terms, say, as a
            // VM process tearing its VM down is.
            if start_time(pid).is_some_and(|s| !crate::procstore::not_yet_entered(pid, s)) {
                break;
            }
            busy.sleep(std::time::Duration::from_micros(50));
        }
    }
    with_held(pid, r)
}

/// This process forked `child`, which writes its own record as it starts:
/// every process waits for it to, as on Linux the child is there once the
/// fork returns ([`crate::procstore::mark_unwritten`]).
pub fn child_writes_own(child: HostPid) {
    crate::procstore::mark_unwritten(child);
    // A child let go before this might have written it already, its write
    // clearing the mark first: the mark goes again, or it would outlive
    // the child (and a process that has the pid next would be waited for).
    if read_any(child).is_some_and(|r| start_time(child) == Some(r.start)) {
        crate::procstore::forget_unwritten(child);
    }
}

/// This process's record as last read, by its version then
/// ([`crate::procstore::version`]).
#[allow(clippy::type_complexity)]
static OWN: std::sync::Mutex<Option<(HostPid, u32, std::sync::Arc<ProcRecord>)>> =
    std::sync::Mutex::new(None);

/// [`read`] of this process's own record (host pid `me`).
fn read_own(me: HostPid) -> Option<ProcRecord> {
    own_record(me).map(|r| (*r).clone())
}

/// This process's own record (host pid `me`), shared: read again only
/// once it changed, which its version tells (a thread started reads it,
/// for its creator's timer slack; a fork, for what its child inherits).
fn own_record(me: HostPid) -> Option<std::sync::Arc<ProcRecord>> {
    let version = crate::procstore::version(me)?;
    {
        let own = OWN.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((pid, v, r)) = own.as_ref()
            && (*pid, *v) == (me, version)
        {
            return Some(r.clone());
        }
    }
    let start = own_start()?;
    let r = std::sync::Arc::new(read_any(me).filter(|r| r.start == start)?);
    // Kept only if it did not change while it was read.
    if version % 2 == 0 && crate::procstore::version(me) == Some(version) {
        *OWN.lock().unwrap_or_else(|e| e.into_inner()) = Some((me, version, r.clone()));
    }
    Some(r)
}

/// `f` of this process's record, without a copy of it: what [`read`] of
/// it would give.
fn with_own<R>(f: impl FnOnce(&ProcRecord) -> R) -> Option<R> {
    let me = me();
    if BATCHING.load(std::sync::atomic::Ordering::SeqCst) {
        return read(me).map(|r| f(&r));
    }
    own_record(me).map(|r| f(&r))
}

/// The record kept for host pid `pid`, whether or not its process lives.
fn read_any(pid: HostPid) -> Option<ProcRecord> {
    decode(&crate::procstore::get(pid)?)
}

/// The head of a record [`encode`] wrote: when its process started, its
/// pid namespaces (the records of, [`crate::pidns::is_pid_dir`]) and its
/// parent (the first of its line).
fn decode_head(bytes: &[u8]) -> Option<(u64, Vec<Vec<u8>>, Option<HostPid>)> {
    let mut d = Dec::new(bytes);
    let start = d.u64();
    d.skip_bytes();
    let n = d.count(8);
    let mut ns = Vec::new();
    for _ in 0..n {
        let dir = d.bytes_ref();
        if crate::pidns::is_pid_dir(dir) {
            ns.push(dir.to_vec());
        }
    }
    for _ in 0..3 {
        d.skip_bytes();
    }
    // The first of its line, the rest left unread.
    let parent = if d.count(12) > 0 { d.host_pid() } else { None };
    d.whole().then_some((start, ns, parent))
}

/// The head of host pid `pid`'s record ([`decode_head`]), read from the
/// record's first bytes, where it fits but for a long command line, with
/// no copy of the rest: a reaping parent's every page written is a fault
/// after a fork.
fn head_of(pid: HostPid) -> Option<(u64, Vec<Vec<u8>>, Option<HostPid>)> {
    let mut first = [0u8; 1024];
    let n = crate::procstore::record_start(pid, &mut first)?;
    match decode_head(&first[..n]) {
        // The head runs past the bytes read: the whole record.
        None if n == first.len() => crate::procstore::get(pid).and_then(|b| decode_head(&b)),
        head => head,
    }
}

/// What a process's end is recorded with, of the record [`encode`] wrote:
/// when it started, its line, the process it is bound to and whether it is
/// a foster child; read without the rest.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn decode_ending(bytes: &[u8]) -> Option<(u64, Vec<Proc>, Option<Proc>, bool)> {
    let mut d = Dec::new(bytes);
    let start = d.u64();
    d.skip_bytes();
    for _ in 0..d.count(8) {
        d.skip_bytes();
    }
    for _ in 0..3 {
        d.skip_bytes();
    }
    let (lineage, bound, foster) = (get_procs(&mut d), get_opt(&mut d), d.bool());
    d.whole().then_some((start, lineage, bound, foster))
}

fn decode(bytes: &[u8]) -> Option<ProcRecord> {
    let mut d = Dec::new(bytes);
    let (start, cgroup) = (d.u64(), d.bytes());
    let n = d.count(8);
    let ns = (0..n).map(|_| d.bytes()).collect();
    let (comm, cmdline, exe) = (d.bytes(), d.bytes(), d.bytes());
    let (lineage, bound, foster) = (get_procs(&mut d), get_opt(&mut d), d.bool());
    let subreaper = d.bool();
    let (declined, kept) = (get_procs(&mut d), get_procs(&mut d));
    let (pgid, autoreap, oom_score_adj, oom_score_adj_min) = (d.i32(), d.bool(), d.i32(), d.i32());
    let mut ids = [0u32; 8];
    for id in &mut ids {
        *id = d.u32();
    }
    let n = d.count(4);
    let groups = (0..n).map(|_| d.u32()).collect();
    let n = d.count(20);
    let limits = (0..n).map(|_| (d.u32(), d.u64(), d.u64())).collect();
    let nice = d.i32();
    let sched = Sched::decode(&mut d);
    let slack = (d.u64(), d.u64());
    let execed = d.bool();
    let auxv = d.bytes();
    let n = d.count(8);
    let held = (0..n).map(|_| d.bytes()).collect();
    let n = d.count(8);
    let affinity = (0..n).map(|_| d.u64()).collect();
    let n = d.count(20);
    let rlimits = (0..n).map(|_| (d.u32(), d.u64(), d.u64())).collect();
    let sec = Security::decode(&mut d);
    d.finish().ok()?;
    Some(ProcRecord {
        start,
        cgroup,
        ns,
        comm,
        cmdline,
        exe,
        lineage,
        bound,
        subreaper,
        declined,
        kept,
        pgid,
        autoreap,
        oom_score_adj,
        oom_score_adj_min,
        ids,
        groups,
        limits,
        nice,
        sched,
        slack,
        execed,
        auxv,
        held,
        foster,
        affinity,
        rlimits,
        sec,
    })
}

/// This process ends of a Linux signal, with Linux wait status `status`
/// (the signal, and `0x80` if it dumped core): what its parent's `wait` is
/// to report, which the host cannot say when the host has no such signal,
/// ignores it by default (`SIGIO`), or wrote no core.
pub fn ending(status: i32) {
    crate::procstore::set_end(crate::host::pid(), status);
}

/// The Linux wait status host process `pid` left as it ended of a signal.
/// Async-signal-safe (a `SIGCHLD` handler asks): it allocates nothing.
pub fn end_status(pid: HostPid) -> Option<i32> {
    crate::procstore::end_status(pid)
}

/// Host process `pid` was reaped, or this one starts with that number:
/// its end status goes.
pub fn forget_end(pid: HostPid) {
    crate::procstore::forget_end(pid);
}

/// Forget host process `pid` (it ended), whose record's lock is `held`.
/// Where a new process has the pid already, the signal mailbox stays: it
/// is the new one's, which might have been given it before it wrote its
/// own record.
pub fn remove(held: &crate::procstore::Held, pid: HostPid) {
    crate::procstore::remove(held, pid);
    if start_time(pid).is_some() {
        return;
    }
    crate::signote::remove(pid);
}

/// Remove what is kept beside the records for processes that are gone,
/// older than `young`: the reply sockets a process left bound
/// (`<pid>.fd<n>`, [`crate::signote`]), as when it was killed waiting for
/// a descriptor.
pub fn collect_leftovers(young: std::time::Duration) {
    let Some(d) = records_dir() else { return };
    let Ok(entries) = std::fs::read_dir(OsStr::from_bytes(&d)) else { return };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        let pid = match name.split_once('.') {
            Some((p, token))
                if token.strip_prefix("fd").is_some_and(|n| n.parse::<u64>().is_ok()) =>
            {
                p
            }
            _ => continue,
        };
        let Some(pid) = pid.parse::<i32>().ok().and_then(HostPid::new) else { continue };
        if start_time(pid).is_some() || read(pid).is_some() {
            continue;
        }
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age >= young);
        if old {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Every live process fwe has a record of, forgetting those that ended
/// (zombies too).
pub fn all() -> Vec<(HostPid, ProcRecord)> {
    listed(true).0
}

/// [`all`], without waiting for the processes just forked that are still
/// to write their records ([`crate::procstore::mark_unwritten`]): whether
/// there are live ones, beside.
pub fn all_written() -> (Vec<(HostPid, ProcRecord)>, bool) {
    listed(false)
}

fn listed(wait: bool) -> (Vec<(HostPid, ProcRecord)>, bool) {
    let mut out = Vec::new();
    let mut unwritten = false;
    for pid in crate::procstore::pids() {
        if !wait
            && crate::procstore::unwritten(pid)
            && read_any(pid).filter(|r| start_time(pid) == Some(r.start)).is_none()
        {
            if host_info(pid).is_some_and(|(_, _, zombie)| !zombie) {
                unwritten = true;
            } else {
                // Gone before it wrote one.
                crate::procstore::forget_unwritten(pid);
            }
            continue;
        }
        // A zombie has ended (Linux lists it in no cgroup either): its
        // record goes, and how it ended is kept for whoever reaps it.
        // Read again once before it is taken for gone: another process
        // might have been replacing the record, or the host not answered.
        let live = || read(pid).filter(|r| alive((pid, r.start)));
        match live().or_else(live) {
            Some(r) => out.push((pid, r)),
            None => gone(pid),
        }
    }
    (out, unwritten)
}

/// The first fwe process of the run that host process `pid` (with record
/// `r`) belongs to: the last of its line of ancestors, or itself if it has
/// none.
fn run_root(pid: HostPid, r: &ProcRecord) -> Proc {
    r.lineage.last().copied().unwrap_or((pid, r.start))
}

/// The live processes of this process's run of fwe: those started, one
/// from another, from the same first fwe process (which a program run
/// under fwe sees as its whole system, where `kill(-1)` reaches).
pub fn run() -> Vec<HostPid> {
    let me = me();
    let Some(mine) = read(me) else { return vec![me] };
    let root = run_root(me, &mine);
    all().into_iter().filter(|(pid, r)| run_root(*pid, r) == root).map(|(pid, _)| pid).collect()
}

/// Host process `pid`, which has a record, has gone: forget its record. It
/// ended without leaving one of how it ended (it was killed by `SIGKILL`,
/// which it cannot see coming), so leave that for it if a reaper might
/// take it. A zombie has ended too, but its record stays until it is
/// reaped: `/proc/<pid>` shows it, as Linux shows a zombie.
pub fn gone(pid: HostPid) {
    let Some(held) = crate::procstore::lock(pid) else { return };
    if let Some(r) = read_any(pid)
        && !alive((pid, r.start))
    {
        // A namespace's init takes its namespace with it.
        crate::pidns::init_gone(&r.ns, pid.get());
        // An account the process left itself stands.
        let told = crate::procstore::has_ended(pid, r.start);
        if !told
            && crate::reaper::takes_end((pid, r.start), &r.lineage, r.bound, r.foster)
            && !parent_autoreaps(&r.lineage)
        {
            write_ended(&Ended {
                pid,
                start: r.start,
                status: fwe_abi::signal::SIGKILL as i32,
                pgid: r.pgid,
                numbers: numbers_in(&r.ns, pid),
                lineage: r.lineage,
                bound: r.bound,
                foster: r.foster,
            });
        }
        let zombie = host_info(pid).is_some_and(|(start, _, z)| z && start == r.start);
        if !zombie {
            remove(&held, pid);
        }
    }
}

/// Whether the parent at the head of `lineage` lives and has the host reap
/// its children as they end: then no reaper is to take one of them.
fn parent_autoreaps(lineage: &[Proc]) -> bool {
    lineage.first().is_some_and(|&p| alive(p) && read(p.0).is_some_and(|r| r.autoreap))
}

/// Host process `pid` (this one or a child) has changed process group.
pub fn record_pgid(pid: HostPid) {
    let pgid = crate::host::sys::getpgid(pid.get());
    if read(pid).is_some_and(|r| r.pgid != pgid) {
        let _ = change(pid, |r| r.pgid = pgid);
    }
}

/// The host reaps this process's children as they end, or not.
pub fn own_autoreap(on: bool) {
    // Written only when it changes.
    if with_own(|r| r.autoreap != on) == Some(true) {
        let _ = change(me(), |r| r.autoreap = on);
    }
}

/// Host process `host`'s numbers in the pid namespaces that `dirs` (a
/// process's namespaces' records) name, and those above them.
pub(crate) fn numbers_in(dirs: &[Vec<u8>], host: HostPid) -> Vec<(Vec<u8>, i32)> {
    let prefix = format!("v{}-pid-", crate::shared::FORMAT);
    let mut out: Vec<(Vec<u8>, i32)> = Vec::new();
    for d in dirs {
        if !d.rsplit(|&b| b == b'/').next().is_some_and(|n| n.starts_with(prefix.as_bytes())) {
            continue;
        }
        let Ok(r) = crate::shared::Record::<crate::pidns::PidNs>::join(d, 0) else { continue };
        for ns in crate::pidns::chain_from(Some(std::sync::Arc::new(r))) {
            if let Some(n) = ns.get().number_of(host.get())
                && !out.iter().any(|(d, _)| d == ns.dir())
            {
                out.push((ns.dir().to_vec(), n));
            }
        }
    }
    out
}

/// The host pid of this process.
fn me() -> HostPid {
    crate::host::pid()
}

/// This process's cgroup: its record's, made in the root if it has none.
pub fn own_cgroup() -> Vec<u8> {
    with_own(|r| r.cgroup().to_vec()).unwrap_or_else(|| b"/".to_vec())
}

/// Host process `pid`'s cgroup (the root's for one fwe has no record of).
pub fn cgroup_of(pid: HostPid) -> Vec<u8> {
    read(pid).map_or_else(|| b"/".to_vec(), |r| r.cgroup().to_vec())
}

/// The record of a process fwe has none of yet.
impl ProcRecord {
    /// Its cgroup: the root's while none is known.
    pub fn cgroup(&self) -> &[u8] {
        if self.cgroup.is_empty() { b"/" } else { &self.cgroup }
    }
}

fn fresh(pid: HostPid, start: u64) -> ProcRecord {
    ProcRecord {
        start,
        cgroup: Vec::new(),
        ns: Vec::new(),
        comm: Vec::new(),
        cmdline: Vec::new(),
        exe: Vec::new(),
        lineage: Vec::new(),
        bound: None,
        subreaper: false,
        declined: Vec::new(),
        kept: Vec::new(),
        pgid: crate::host::sys::getpgid(pid.get()),
        autoreap: false,
        oom_score_adj: 0,
        oom_score_adj_min: 0,
        // A process's first credentials, until it publishes its own: those
        // fwe starts a program with.
        ids: {
            let c = crate::creds::Creds::default();
            [c.uid, c.euid, c.suid, c.fsuid, c.gid, c.egid, c.sgid, c.fsgid]
        },
        groups: crate::creds::Creds::default().groups().to_vec(),
        limits: Vec::new(),
        // As the host started it (`nice fwe ...`).
        nice: crate::host::nice_of(pid),
        sched: Sched::default(),
        slack: (crate::thread::DEFAULT_SLACK, crate::thread::DEFAULT_SLACK),
        execed: false,
        auxv: Vec::new(),
        held: Vec::new(),
        foster: false,
        affinity: Vec::new(),
        rlimits: Vec::new(),
        sec: Security::default(),
    }
}

/// Change the record of host process `pid` with `f` (making one if it has
/// none).
fn change(pid: HostPid, f: impl FnOnce(&mut ProcRecord)) -> Result<(), i32> {
    let start = start_time(pid).ok_or(fwe_abi::errno::ESRCH)?;
    // Under the record's lock: a parent and its child can change one.
    let held = crate::procstore::lock(pid).ok_or(fwe_abi::errno::ESRCH)?;
    let mut r = with_held(pid, read_any(pid).filter(|r| r.start == start))
        .unwrap_or_else(|| fresh(pid, start));
    f(&mut r);
    crate::procstore::put(&held, pid, &encode(&r));
    crate::procstore::set_task_user(pid, r.ids[0]);
    Ok(())
}

/// Put host process `pid` in `cgroup`.
pub fn set_cgroup(pid: HostPid, cgroup: &[u8]) -> Result<(), i32> {
    change(pid, |r| r.cgroup = cgroup.to_vec())
}

/// Record that host process `pid` is in the namespaces whose shared
/// records are `ns`.
pub fn set_namespaces(pid: HostPid, ns: Vec<Vec<u8>>) {
    let _ = change(pid, |r| r.ns = ns);
}

/// A change to this process's record held back by [`batch`].
type Pending = Box<dyn Fn(&mut ProcRecord) + Send>;

/// The changes [`batch`] holds back, with the process they are for.
// fork: taken only in a single-threaded start or execve, which no fork overlaps.
static BATCH: std::sync::Mutex<Option<(HostPid, Vec<Pending>)>> = std::sync::Mutex::new(None);

/// Whether a [`batch`] runs: only then is [`BATCH`] looked at, so a
/// process forked while another thread reads a record never inherits it
/// locked.
static BATCHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Run `f`, making the changes it makes to this process's own record
/// ([`own_program`], [`own_auxv`], [`own_namespaces`]) in one write at its
/// end: a program's start makes several. Only while the process has one
/// thread (its start, an `execve`).
pub fn batch<R>(f: impl FnOnce() -> R) -> R {
    use std::sync::atomic::Ordering::SeqCst;
    *BATCH.lock().unwrap_or_else(|e| e.into_inner()) = Some((me(), Vec::new()));
    BATCHING.store(true, SeqCst);
    let out = f();
    BATCHING.store(false, SeqCst);
    let held = BATCH.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some((pid, changes)) = held.filter(|(_, c)| !c.is_empty()) {
        let _ = change(pid, |r| changes.iter().for_each(|c| c(r)));
    }
    out
}

/// Change this process's own record with `f`, or hold the change back
/// for [`batch`].
fn change_own(f: impl Fn(&mut ProcRecord) + Send + 'static) {
    let me = me();
    if BATCHING.load(std::sync::atomic::Ordering::SeqCst) {
        let mut b = BATCH.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((pid, changes)) = b.as_mut()
            && *pid == me
        {
            changes.push(Box::new(f));
            return;
        }
    }
    let _ = change(me, f);
}

/// This process's record with the changes [`batch`] holds back.
fn with_held(pid: HostPid, r: Option<ProcRecord>) -> Option<ProcRecord> {
    if !BATCHING.load(std::sync::atomic::Ordering::SeqCst) {
        return r;
    }
    let b = BATCH.lock().unwrap_or_else(|e| e.into_inner());
    match b.as_ref() {
        Some((p, changes)) if *p == pid && !changes.is_empty() => {
            let mut r = r.or_else(|| start_time(pid).map(|start| fresh(pid, start)))?;
            changes.iter().for_each(|c| c(&mut r));
            Some(r)
        }
        _ => r,
    }
}

/// This process runs the program `exe` (its file's path), by a path whose
/// last component is `named` (its `comm`, as Linux's `execve` names the
/// thread), with command line `cmdline`.
pub fn own_program(exe: &[u8], named: &[u8], cmdline: &[u8]) {
    let comm = named[..named.len().min(15)].to_vec();
    let (exe, cmdline) = (exe.to_vec(), cmdline.to_vec());
    change_own(move |r| {
        r.exe = exe.clone();
        r.cmdline = cmdline.clone();
        r.comm = comm.clone();
        r.execed = true;
    });
}

/// This process's command line is `cmdline` (`PR_SET_MM`).
pub fn own_cmdline(cmdline: &[u8]) {
    let cmdline = cmdline.to_vec();
    change_own(move |r| r.cmdline = cmdline.clone());
}

/// This process's program file is `exe` (`PR_SET_MM_EXE_FILE`).
pub fn own_exe(exe: &[u8]) {
    let exe = exe.to_vec();
    change_own(move |r| r.exe = exe.clone());
}

/// This process's program started with auxiliary vector `auxv`.
pub fn own_auxv(auxv: &[u8]) {
    let auxv = auxv.to_vec();
    change_own(move |r| r.auxv = auxv.clone());
}

/// This process holds the namespaces and records whose directories are
/// `held` besides its own namespaces ([`ProcRecord::held`]).
pub fn own_held(held: Vec<Vec<u8>>) {
    let _ = change(me(), |r| r.held = held);
}

/// This process's main thread is named `comm`.
pub fn own_comm(comm: &[u8]) {
    let _ = change(me(), |r| r.comm = comm.to_vec());
}

/// This process's name (`comm`), as its `/proc` files give it.
pub fn own_comm_now() -> Vec<u8> {
    with_own(|r| r.comm.clone()).unwrap_or_default()
}

/// This process is in the namespaces `ns`.
pub fn own_namespaces(ns: Vec<Vec<u8>>) {
    change_own(move |r| r.ns = ns.clone());
}

/// What a fork child takes of this process's record, as it is when it
/// forks: its ids, OOM adjustments, nice value and scheduling, and its
/// security state (which the forking process sets, [`Inherit::sec`]).
#[derive(Clone, Debug, Default)]
pub struct Inherit {
    ids: [u32; 8],
    groups: Vec<u32>,
    /// The child's security state: the forking process's, with the
    /// capabilities the child has (every one, in a new user namespace).
    pub sec: Security,
    oom: (i32, i32),
    /// The child's nice value and scheduling: the forking thread's, as
    /// [`passed_on`] gives them.
    pub nice: i32,
    pub sched: Sched,
    /// The forking thread's timer slack: the child's, and its default.
    slack: u64,
    /// The child is made with `CLONE_PARENT` ([`ProcRecord::foster`]).
    pub foster: bool,
    /// The CPU affinity ([`ProcRecord::affinity`]).
    affinity: Vec<u64>,
    /// The resource limits ([`ProcRecord::rlimits`]).
    rlimits: Vec<(u32, u64, u64)>,
}

/// What a thread or process made by one with scheduling `s` and nice value
/// `nice` takes of them: those, but an ordinary policy and a nice value no
/// less than 0 from one that asked to reset on fork, as Linux's
/// `sched_fork` gives a task.
pub fn passed_on(s: Sched, nice: i32) -> (Sched, i32) {
    if !s.reset_on_fork {
        return (s, nice);
    }
    use fwe_abi::sched::*;
    let realtime = matches!(s.policy, SCHED_FIFO | SCHED_RR | SCHED_DEADLINE);
    let sched = if realtime {
        Sched::default()
    } else {
        Sched { reset_on_fork: false, util_min: None, util_max: None, ..s }
    };
    (sched, if realtime { 0 } else { nice.max(0) })
}

/// What a child forked now inherits ([`Inherit`]): a child of a process
/// that asked to reset on fork starts as an ordinary one, its nice value no
/// less than 0, as on Linux.
pub fn inherit() -> Inherit {
    with_own(inherit_of).unwrap_or_default()
}

fn inherit_of(r: &ProcRecord) -> Inherit {
    let (sched, nice) = passed_on(r.sched, r.nice);
    let slack = crate::thread::slack();
    Inherit {
        ids: r.ids,
        groups: r.groups.clone(),
        sec: r.sec,
        oom: (r.oom_score_adj, r.oom_score_adj_min),
        nice,
        sched,
        slack,
        foster: false,
        affinity: r.affinity.clone(),
        rlimits: r.rlimits.clone(),
    }
}

/// Write `i` for a child that starts on state handed to it.
pub fn save_inherit(e: &mut Enc, i: &Inherit) {
    for id in i.ids {
        e.u32(id);
    }
    e.u64(i.groups.len() as u64);
    for &g in &i.groups {
        e.u32(g);
    }
    e.i32(i.oom.0);
    e.i32(i.oom.1);
    e.i32(i.nice);
    i.sched.encode(e);
    e.u64(i.slack);
    e.bool(i.foster);
    e.u64(i.affinity.len() as u64);
    for &w in &i.affinity {
        e.u64(w);
    }
    e.u64(i.rlimits.len() as u64);
    for &(res, soft, hard) in &i.rlimits {
        e.u32(res);
        e.u64(soft);
        e.u64(hard);
    }
    i.sec.encode(e);
}

/// What [`save_inherit`] wrote.
pub fn load_inherit(d: &mut Dec) -> Inherit {
    let mut ids = [0u32; 8];
    for id in &mut ids {
        *id = d.u32();
    }
    let n = d.count(4);
    let groups = (0..n).map(|_| d.u32()).collect();
    let oom = (d.i32(), d.i32());
    let nice = d.i32();
    let sched = Sched::decode(d);
    let slack = d.u64();
    let foster = d.bool();
    let n = d.count(8);
    let affinity = (0..n).map(|_| d.u64()).collect();
    let n = d.count(20);
    let rlimits = (0..n).map(|_| (d.u32(), d.u64(), d.u64())).collect();
    let sec = Security::decode(d);
    Inherit { ids, groups, sec, oom, nice, sched, slack, foster, affinity, rlimits }
}

/// Set `r`'s inherited part.
fn apply(r: &mut ProcRecord, i: &Inherit) {
    r.ids = i.ids;
    r.groups = i.groups.clone();
    (r.oom_score_adj, r.oom_score_adj_min) = i.oom;
    r.nice = i.nice;
    r.sched = i.sched;
    // `SCHED_RESET_ON_FORK`: the child starts as an ordinary process (a
    // real-time or deadline policy, and a raised priority, not passed on).
    if r.sched.reset_on_fork {
        r.sched = Sched::default();
        r.nice = r.nice.max(0);
    }
    if i.slack != 0 {
        r.slack = (i.slack, i.slack);
    }
    r.foster = i.foster;
    r.affinity = i.affinity.clone();
    r.rlimits = i.rlimits.clone();
    r.sec = i.sec;
}

/// A child `child` of this process starts in this process's cgroup (or in
/// `cgroup`, from `CLONE_INTO_CGROUP`), in the namespaces `ns`, with the
/// line of ancestors and bound of `line` ([`child_line`]), what it
/// inherits (`inherit`, unless the child has written it already, see
/// [`own_line`]) and this process's mappings as the child's until it
/// publishes its own ([`crate::maps::publish_as`]).
pub fn forked(
    child: HostPid,
    ns: Vec<Vec<u8>>,
    line: &(Vec<Proc>, Option<Proc>),
    inherit: &Inherit,
    cgroup: Option<&[u8]>,
) {
    let (comm, cmdline, exe) =
        with_own(|r| (r.comm.clone(), r.cmdline.clone(), r.exe.clone())).unwrap_or_default();
    let cgroup = cgroup.map_or_else(own_cgroup, <[u8]>::to_vec);
    let maps = crate::maps::published(start_time(child).unwrap_or(0));
    // What the child has written of itself (its program, namespaces and
    // cgroup) stands: it might have changed it since.
    let _ = change(child, |r| {
        let child_wrote = !r.lineage.is_empty();
        if !child_wrote || r.cgroup.is_empty() {
            r.cgroup = cgroup;
        }
        if !child_wrote {
            r.ns = ns;
        }
        if r.exe.is_empty() {
            (r.comm, r.cmdline, r.exe) = (comm, cmdline, exe);
        }
        if r.lineage.is_empty() {
            apply(r, inherit);
        }
        (r.lineage, r.bound) = line.clone();
        // An ignored SIGCHLD is inherited, and so is the host's reaping.
        r.autoreap = crate::host::children_reaped_by_host();
        // Whichever of the two writes first, under the record's lock, the
        // child's mappings are there from the start; the child's own stand.
        if !child_wrote {
            crate::maps::publish_as(child, &maps);
        }
    });
}

/// Host process `pid`'s nice value: as `setpriority` set it, or for a
/// process fwe has no record of, the host's.
pub fn nice(pid: HostPid) -> i32 {
    read(pid).map_or_else(|| crate::host::nice_of(pid), |r| r.nice)
}

/// Host process `pid`'s scheduling attributes, if fwe has its record.
pub fn sched(pid: HostPid) -> Option<Sched> {
    read(pid).map(|r| r.sched)
}

/// [`sched`] and [`nice`] of one read of the record.
pub fn sched_and_nice(pid: HostPid) -> (Sched, i32) {
    read(pid).map_or_else(|| (Sched::default(), crate::host::nice_of(pid)), |r| (r.sched, r.nice))
}

/// Change host process `pid`'s scheduling attributes and nice value with
/// `f`, under its record's lock (`f`'s error is the result, the record
/// unchanged).
pub fn change_sched(
    pid: HostPid,
    f: impl FnOnce(&Sched, i32) -> Result<(Sched, i32), i32>,
) -> Result<(), i32> {
    let mut out = Ok(());
    let mut nice = None;
    change(pid, |r| match f(&r.sched, r.nice) {
        Ok((s, n)) => {
            (r.sched, r.nice) = (s, n);
            nice = Some(n);
        }
        Err(e) => out = Err(e),
    })?;
    if let Some(n) = nice {
        crate::host::set_nice(pid, n);
    }
    out
}

/// Host process `pid`'s nice value is now `nice`: kept in its record,
/// and the host process given it as far as the host lets
/// ([`crate::host::set_nice`]).
pub fn set_nice(pid: HostPid, nice: i32) -> Result<(), i32> {
    change(pid, |r| r.nice = nice)?;
    crate::host::set_nice(pid, nice);
    Ok(())
}

/// Host process `pid`'s CPU affinity, `None` for a process fwe has no
/// record of (empty: every CPU).
pub fn affinity(pid: HostPid) -> Option<Vec<u64>> {
    read(pid).map(|r| r.affinity)
}

/// Host process `pid`'s CPU affinity is now `mask`.
pub fn set_affinity(pid: HostPid, mask: Vec<u64>) -> Result<(), i32> {
    change(pid, |r| r.affinity = mask)
}

/// This process's CPU affinity as last read, with its pid and record's
/// version then.
pub(crate) static OWN_AFFINITY: std::sync::Mutex<Option<(HostPid, u32, Vec<u64>)>> =
    std::sync::Mutex::new(None);

/// This process's CPU affinity, read again only once its record changed
/// (by it or by another process): for `getcpu`, often called.
pub fn own_affinity() -> Vec<u64> {
    let me = me();
    let version = crate::procstore::version(me);
    let mut c = OWN_AFFINITY.lock().unwrap_or_else(|e| e.into_inner());
    if let (Some((pid, v, mask)), Some(now)) = (c.as_ref(), version)
        && *pid == me
        && *v == now
        && now % 2 == 0
    {
        return mask.clone();
    }
    let mask = affinity(me).unwrap_or_default();
    if let Some(v) = version {
        *c = Some((me, v, mask.clone()));
    }
    mask
}

/// Host process `pid`'s `oom_score_adj` (0 for one fwe has no record of).
pub fn oom_score_adj(pid: HostPid) -> i32 {
    read(pid).map_or(0, |r| r.oom_score_adj)
}

/// Leave resource limit `res` (soft, hard) for host process `pid` to take
/// up ([`take_limits`]).
pub fn push_limit(pid: HostPid, res: u32, soft: u64, hard: u64) -> Result<(), i32> {
    change(pid, |r| {
        r.limits.retain(|l| l.0 != res);
        r.limits.push((res, soft, hard));
    })
}

/// Another process left limits for this one and woke it to take them
/// up ([`crate::signote::limits_set`]).
static LIMITS_LEFT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// In the wake handler: another process left limits for this one, to be
/// taken up at its next system call. Async-signal-safe.
pub fn limits_left() {
    LIMITS_LEFT.store(true, std::sync::atomic::Ordering::Release);
}

/// Whether limits were left for this process since it last looked:
/// what each system call asks first, cheaply.
pub fn take_limits_left() -> bool {
    LIMITS_LEFT.load(std::sync::atomic::Ordering::Relaxed)
        && LIMITS_LEFT.swap(false, std::sync::atomic::Ordering::AcqRel)
}

/// This process's resource limits are now `limits` (resource, soft,
/// hard), for other processes to read ([`limit_of`]).
pub fn set_own_rlimits(limits: Vec<(u32, u64, u64)>) {
    let _ = change(me(), |r| r.rlimits = limits);
}

/// Host process `pid`'s limit `res` (soft, hard): one left for it to take
/// up, else what it published. `None` for a process fwe has no record of.
pub fn limit_of(pid: HostPid, res: u32) -> Option<Option<(u64, u64)>> {
    let r = read(pid)?;
    let left = r.limits.iter().find(|l| l.0 == res);
    Some(left.or_else(|| r.rlimits.iter().find(|l| l.0 == res)).map(|l| (l.1, l.2)))
}

/// The limits another process left for this one, taken.
pub fn take_limits() -> Vec<(u32, u64, u64)> {
    let me = me();
    // Looked at where it is, as at most forks there are none: no copy of
    // the record is made for the look.
    if with_own(|r| r.limits.is_empty()).unwrap_or(true) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let _ = change(me, |r| out = std::mem::take(&mut r.limits));
    out
}

/// The user namespace host process `pid` is in, as its record's directory
/// (empty: the initial one, which is also that of a process fwe has no
/// record of): what a capability over the process is asked in.
pub fn user_ns(pid: HostPid) -> Vec<u8> {
    read(pid).and_then(|r| crate::nsfd::dir_among(b"user", &r.ns)).unwrap_or_default()
}

/// Host process `pid`'s ids ([`ProcRecord::ids`]; root's for one fwe has
/// no record of).
pub fn ids(pid: HostPid) -> [u32; 8] {
    read(pid).map_or([0; 8], |r| r.ids)
}

/// The real user id of process `pid` as its record keeps it, which it
/// does while the process lives, while it is a zombie and until whoever
/// reaps it is done: what its `SIGCHLD` names as its sender's (`si_uid`).
/// `None` for a process fwe has no record of. Read from the word the
/// store keeps beside the record ([`crate::procstore::task_user`]), with
/// no copy of the record: a reaping parent writes no page for it.
pub fn kept_uid(pid: HostPid) -> Option<u32> {
    crate::procstore::task_user(pid)
}

/// This process's ids are now `ids` ([`ProcRecord::ids`]), its
/// supplementary groups `groups`.
pub fn set_own_ids(ids: [u32; 8], groups: &[u32]) {
    let _ = change(me(), |r| {
        r.ids = ids;
        if r.groups != groups {
            r.groups = groups.to_vec();
        }
    });
}

/// Host process `pid`'s supplementary groups, if fwe has a record of it.
pub fn groups(pid: HostPid) -> Option<Vec<u32>> {
    read(pid).map(|r| r.groups)
}

/// Host process `pid`'s main thread's timer slack and its default.
pub fn slack(pid: HostPid) -> (u64, u64) {
    // This process's is looked at where it is (each fork looks), with no
    // copy of the record.
    let slack = if pid == me() { with_own(|r| r.slack) } else { read(pid).map(|r| r.slack) };
    slack.unwrap_or((crate::thread::DEFAULT_SLACK, crate::thread::DEFAULT_SLACK))
}

/// Set host process `pid`'s main thread's timer slack to `value` (0: its
/// default).
pub fn set_slack(pid: HostPid, value: u64) -> Result<(), i32> {
    change(pid, |r| r.slack.0 = if value == 0 { r.slack.1 } else { value })
}

/// Host process `pid`'s `oom_score_adj` and the least it can set without
/// `CAP_SYS_RESOURCE`.
pub fn oom_score_adj_range(pid: HostPid) -> (i32, i32) {
    read(pid).map_or((0, 0), |r| (r.oom_score_adj, r.oom_score_adj_min))
}

/// Set host process `pid`'s `oom_score_adj`, and, set by a privileged
/// process (`floor`), the least it can set without privilege.
pub fn set_oom_score_adj(pid: HostPid, value: i32, floor: bool) -> Result<(), i32> {
    change(pid, |r| {
        r.oom_score_adj = value;
        if floor {
            r.oom_score_adj_min = value;
        }
    })
}

/// The line of ancestors a child of this process has (this process, then
/// its own), and the init of this process's pid namespace (the bound of
/// the child's adoption), which `fork` hands the child.
pub fn child_line() -> (Vec<Proc>, Option<Proc>) {
    let me = me();
    let mut line = Vec::new();
    if let Some(start) = start_time(me) {
        line.push((me, start));
    }
    with_own(|r| line.extend_from_slice(&r.lineage));
    let bound = crate::pidns::current()
        .first()
        .and_then(|r| HostPid::new(r.get().host_of(1)?))
        .and_then(|h| Some((h, start_time(h)?)));
    (line, bound)
}

/// A line of ancestors and bound, in a fork's snapshot.
pub fn save_line(e: &mut Enc, line: &(Vec<Proc>, Option<Proc>)) {
    put_procs(e, &line.0);
    put_opt(e, line.1);
}

/// What [`save_line`] saved.
pub fn load_line(d: &mut Dec) -> (Vec<Proc>, Option<Proc>) {
    (get_procs(d), get_opt(d))
}

/// This process (just forked) has the line of ancestors and bound `line`,
/// what it inherited of its parent's record (`inherit`), the namespaces
/// `ns` it starts in and the auxiliary vector `auxv` of the program it
/// runs, with the mappings it inherited published
/// ([`crate::maps::publish_as`]): written by the child first, so it reads
/// its own from the start, and the parent's later write ([`forked`]) keeps
/// what it changed since (a namespace it unshared, say).
pub fn own_line(
    line: &(Vec<Proc>, Option<Proc>),
    inherit: &Inherit,
    ns: Vec<Vec<u8>>,
    auxv: &[u8],
) {
    let me = me();
    let maps = crate::maps::published(start_time(me).unwrap_or(0));
    let _ = change(me, |r| {
        if r.lineage.is_empty() {
            apply(r, inherit);
            r.ns = ns;
        }
        (r.lineage, r.bound) = line.clone();
        crate::maps::publish_as(me, &maps);
        // The program its parent runs, which it runs too until it execs.
        r.auxv = auxv.to_vec();
    });
}

/// What a parent alone knows of its child's record as it forks: its own
/// program (the child runs it until it execs), the cgroup the child starts
/// in, and whether the host reaps the parent's children.
#[derive(Clone, Debug)]
pub struct FromParent {
    comm: Vec<u8>,
    cmdline: Vec<u8>,
    exe: Vec<u8>,
    cgroup: Vec<u8>,
    autoreap: bool,
}

impl FromParent {
    /// This process's, for a child that starts in `cgroup` (else in this
    /// process's).
    pub fn of(cgroup: Option<&[u8]>) -> FromParent {
        let (comm, cmdline, exe) =
            with_own(|r| (r.comm.clone(), r.cmdline.clone(), r.exe.clone())).unwrap_or_default();
        FromParent {
            comm,
            cmdline,
            exe,
            cgroup: cgroup.map_or_else(own_cgroup, <[u8]>::to_vec),
            autoreap: crate::host::children_reaped_by_host(),
        }
    }
}

/// [`own_line`] for a child whose parent writes none of its record: all of
/// what [`forked`] would have written too, from `from`.
pub fn own_whole(
    line: &(Vec<Proc>, Option<Proc>),
    inherit: &Inherit,
    ns: Vec<Vec<u8>>,
    auxv: &[u8],
    from: &FromParent,
) {
    let me = me();
    let maps = crate::maps::published(start_time(me).unwrap_or(0));
    let _ = change(me, |r| {
        crate::maps::publish_as(me, &maps);
        fill_child(r, line, inherit, ns, auxv, from);
    });
}

/// What [`own_whole`] writes into a child's record `r`.
fn fill_child(
    r: &mut ProcRecord,
    line: &(Vec<Proc>, Option<Proc>),
    inherit: &Inherit,
    ns: Vec<Vec<u8>>,
    auxv: &[u8],
    from: &FromParent,
) {
    if r.lineage.is_empty() {
        apply(r, inherit);
        r.ns = ns;
    }
    if r.cgroup.is_empty() {
        r.cgroup = from.cgroup.clone();
    }
    if r.exe.is_empty() {
        (r.comm, r.cmdline, r.exe) = (from.comm.clone(), from.cmdline.clone(), from.exe.clone());
    }
    (r.lineage, r.bound) = line.clone();
    r.autoreap = from.autoreap;
    r.auxv = auxv.to_vec();
}

/// A fork child's whole record, made by its parent as the child would
/// make it ([`own_whole`] on a record of its own, with the limits
/// [`crate::syscalls::publish_limits`] adds), and written by the parent
/// ([`prepared_for`]) while the child waits: the child would take it
/// through the code and memory the making needs, every page of them a
/// fault in a process just forked. Its start time is patched in as it is
/// written.
#[derive(Clone, Debug)]
pub struct Prepared(Vec<u8>, u32);

impl Prepared {
    /// The record [`fresh`] then [`fill_child`] would make, with the
    /// limits `rlimits`, written from the parts where they are: nothing
    /// is made on the heap but its bytes (every page written between
    /// forks is a fault in a parent after its fork).
    pub fn of(
        line: &(Vec<Proc>, Option<Proc>),
        inherit: &Inherit,
        ns: &[Vec<u8>],
        auxv: &[u8],
        from: &FromParent,
        rlimits: &[(u32, u64, u64)],
    ) -> Prepared {
        // As [`apply`] makes them of what it inherits: a child of a process
        // that resets on fork starts as an ordinary one.
        let (sched, nice) = match inherit.sched {
            s if s.reset_on_fork => (Sched::default(), inherit.nice.max(0)),
            s => (s, inherit.nice),
        };
        let slack = match inherit.slack {
            0 => (crate::thread::DEFAULT_SLACK, crate::thread::DEFAULT_SLACK),
            s => (s, s),
        };
        let fields = Fields {
            start: 0,
            cgroup: &from.cgroup,
            ns,
            comm: &from.comm,
            cmdline: &from.cmdline,
            exe: &from.exe,
            lineage: &line.0,
            bound: line.1,
            foster: inherit.foster,
            subreaper: false,
            declined: &[],
            kept: &[],
            // Its process group is this process's, which it inherits.
            pgid: crate::host::sys::getpgid(me().get()),
            autoreap: from.autoreap,
            oom_score_adj: inherit.oom.0,
            oom_score_adj_min: inherit.oom.1,
            ids: inherit.ids,
            groups: &inherit.groups,
            limits: &[],
            nice,
            sched,
            slack,
            execed: false,
            auxv,
            held: &[],
            affinity: &inherit.affinity,
            rlimits,
            sec: inherit.sec,
        };
        Prepared(encode_fields(&fields), inherit.ids[0])
    }
}

/// Write `prepared` as host process `pid`'s record, with its start time
/// (patched in: a record begins with it, [`encode`]), unless a record of
/// it with that start time is there already.
fn write_prepared(pid: HostPid, prepared: &mut Prepared) -> bool {
    let Some(started) = start_time(pid) else { return false };
    // Its mappings, this process's, there before its record is.
    let maps = crate::maps::published(started);
    let Some(held) = crate::procstore::lock(pid) else { return false };
    let start = started.to_le_bytes();
    if crate::procstore::record_head::<8>(pid) == Some(start) {
        return false;
    }
    crate::maps::publish_as(pid, &maps);
    prepared.0[..8].copy_from_slice(&start);
    crate::procstore::put(&held, pid, &prepared.0);
    crate::procstore::set_task_user(pid, prepared.1);
    true
}

/// In a parent, its child `child` just forked and waiting to go on: the
/// record made for it ([`Prepared`]) written as the child's, with its start
/// time. False, writing nothing, when the child is not there to tell its
/// start time, or a record of it is there already.
pub fn prepared_for(child: HostPid, prepared: &mut Prepared) -> bool {
    write_prepared(child, prepared)
}

/// Make this process a child subreaper, or not, with the orphans below it
/// it is not to adopt (`declined`) and those it keeps (`kept`), see
/// [`crate::reaper::set_subreaper`].
pub fn set_own_subreaper(on: bool, declined: Vec<Proc>, kept: Vec<Proc>) {
    let _ = change(me(), |r| (r.subreaper, r.declined, r.kept) = (on, declined, kept));
}

/// Whether this process is a child subreaper.
pub fn own_subreaper() -> bool {
    with_own(|r| r.subreaper) == Some(true)
}

/// Whether host process `pid` is stopped, and by which signal (the
/// host's): in a stop of fwe's ([`crate::signote::job_stop_of`]) or the
/// host's. `None` if it runs or is gone.
pub fn stopped_by(pid: HostPid) -> Option<i32> {
    if let Some(sig) = crate::signote::job_stop_of(pid) {
        return crate::host::signal_to_host(sig).or(Some(libc::SIGSTOP));
    }
    host_stopped_by(pid)
}

/// Whether host process `pid` is stopped on the host (a stop only the
/// host's `SIGCONT` ends).
pub fn host_stopped(pid: HostPid) -> bool {
    host_stopped_by(pid).is_some()
}

/// Whether this process stops in fwe: its parent is one of fwe's, which
/// learns of its stops through fwe (a foster child's, `CLONE_PARENT`,
/// follows it as a reaper does), or it has none on the host (an orphan,
/// `launchd`'s, which a reaper of fwe's might have adopted). Not where a
/// living process that is not fwe's (a shell) needs to see it stop.
pub fn stops_in_fwe() -> bool {
    crate::host::parent_pid().is_some_and(|p| p.get() == 1 || crate::host::is_fwe(p))
}

/// Whether this process is a foster child ([`ProcRecord::foster`]).
pub fn own_foster() -> bool {
    with_own(|r| r.foster) == Some(true)
}

/// [`stopped_by`] of the host's stop alone.
fn host_stopped_by(pid: HostPid) -> Option<i32> {
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_bsdinfo = crate::host::sys::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
        // SAFETY: [ffi] a valid out-buffer of `size` bytes.
        let n = unsafe {
            libc::proc_pidinfo(
                pid.get(),
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        if n != size || info.pbi_status != libc::SSTOP {
            return None;
        }
        // The signal is `p_xstat` of the process's `kinfo_proc`, which the
        // libc crate does not describe: a `u16` 280 bytes into its 648.
        const SIZE: usize = 648;
        const XSTAT: usize = 280;
        let mut buf = [0u8; SIZE];
        let mut len = SIZE;
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid.get()];
        // SAFETY: [ffi] a valid name and out-buffer of `len` bytes.
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                4,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if r != 0 || len != SIZE {
            return Some(libc::SIGSTOP);
        }
        Some(i32::from(u16::from_ne_bytes([buf[XSTAT], buf[XSTAT + 1]])))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        None
    }
}

/// What the host keeps of any process in its `kinfo_proc`, which it
/// gives for a zombie, and for another user's process, where
/// `proc_pidinfo` answers nothing.
pub struct Kinfo {
    /// Its start, in microseconds since the epoch.
    pub start: u64,
    pub ppid: i32,
    pub pgid: i32,
    /// The host's state (`SIDL` 1, `SRUN` 2, `SSLEEP` 3, `SSTOP` 4,
    /// `SZOMB` 5).
    pub state: u8,
    /// It is working its way through its exit (`P_WEXIT`).
    pub exiting: bool,
    pub comm: Vec<u8>,
    /// Its real, effective and saved user ids, as the host has them.
    pub uids: [u32; 3],
    /// Its real, effective and saved group ids.
    pub gids: [u32; 3],
    /// Its supplementary groups.
    pub groups: Vec<u32>,
}

/// Host process `pid`'s `kinfo_proc`, which the libc crate does not
/// describe (648 bytes: the start time at 0, the flags at 32, the state at
/// 36, the command name at 243; then `kp_eproc`: the real and saved user
/// and group ids of `e_pcred` at 392 to 404, `e_ucred`'s effective user id
/// at 420 and its groups, the first the effective group, counted at 424
/// and from 428; the parent and process group at 560 and 564).
#[cfg(target_os = "macos")]
pub fn kinfo(pid: HostPid) -> Option<Kinfo> {
    const SIZE: usize = 648;
    let mut buf = [0u8; SIZE];
    let mut len = SIZE;
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid.get()];
    // SAFETY: [ffi] a valid name and out-buffer of `len` bytes.
    let r = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            4,
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    // A pid with no process gives an empty answer.
    if r != 0 || len != SIZE {
        return None;
    }
    let i64_at = |at: usize| i64::from_ne_bytes(buf[at..at + 8].try_into().unwrap());
    let i32_at = |at: usize| i32::from_ne_bytes(buf[at..at + 4].try_into().unwrap());
    let comm = &buf[243..243 + 17];
    Some(Kinfo {
        start: (i64_at(0).max(0) as u64) * 1_000_000 + i32_at(8).max(0) as u64,
        ppid: i32_at(560),
        pgid: i32_at(564),
        state: buf[36],
        // `P_WEXIT`.
        exiting: i32_at(32) & 0x2000 != 0,
        comm: comm[..comm.iter().position(|&b| b == 0).unwrap_or(comm.len())].to_vec(),
        uids: [i32_at(392) as u32, i32_at(420) as u32, i32_at(396) as u32],
        gids: [i32_at(400) as u32, i32_at(428) as u32, i32_at(404) as u32],
        groups: {
            let n = (i16::from_ne_bytes([buf[424], buf[425]]).clamp(0, 16)) as usize;
            (0..n).map(|k| i32_at(428 + 4 * k) as u32).collect()
        },
    })
}

#[cfg(not(target_os = "macos"))]
pub fn kinfo(_: HostPid) -> Option<Kinfo> {
    None
}

/// Whether host process `pid` is a zombie: ended, not yet reaped. Asks
/// the host for its `kinfo_proc` into a buffer on the stack, so
/// async-signal-safe (errno kept).
pub fn is_zombie(pid: HostPid) -> bool {
    #[cfg(target_os = "macos")]
    {
        const SIZE: usize = 648;
        let mut buf = [0u8; SIZE];
        let mut len = SIZE;
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid.get()];
        let saved = crate::host::last_errno();
        // SAFETY: [ffi] a valid name and out-buffer of `len` bytes.
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                4,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        crate::host::set_errno(saved);
        // `p_stat` (SZOMB is 5), as `kinfo` reads it.
        r == 0 && len == SIZE && buf[36] == 5
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        false
    }
}

/// Host process `pid`'s `kinfo_proc`, if it is a zombie.
pub fn zombie_info(pid: HostPid) -> Option<Kinfo> {
    kinfo(pid).filter(|k| k.state == 5)
}

/// Whether host process `p` is alive (not ended, nor a zombie) and the one
/// that started then.
pub fn alive(p: Proc) -> bool {
    host_info(p.0).is_some_and(|(start, _, zombie)| start == p.1 && !zombie)
}

/// [`alive`] of a process kept as bare numbers (a pid and a start time)
/// where processes share state: none whose pid is not one is.
pub fn alive_kept((pid, start): (i32, u64)) -> bool {
    HostPid::new(pid).is_some_and(|p| alive((p, start)))
}

/// Host process `pid`'s start time, parent and whether it is a zombie;
/// `None` once it is gone (only then).
pub fn host_info(pid: HostPid) -> Option<(u64, i32, bool)> {
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_bsdinfo = crate::host::sys::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
        // SAFETY: [ffi] a valid out-buffer of `size` bytes.
        let n = unsafe {
            libc::proc_pidinfo(
                pid.get(),
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        // SZOMB is 5.
        if n == size {
            return Some((
                info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
                info.pbi_ppid as i32,
                info.pbi_status == 5,
            ));
        }
        // A process that is not there at all (one just reaped, say) is
        // told apart in one cheap call (`ESRCH`; a zombie is still there),
        // where the `sysctl` below costs tens of microseconds.
        if crate::host::probe(pid) == crate::host::Probe::Gone {
            return None;
        }
        // The host tells nothing that way of a zombie, nor of a process
        // still ending (its descriptors not yet closed, so not gone): its
        // `kinfo_proc`. Asked again for as long as the host says the
        // process is there: on a loaded host both looks can fail for a live
        // one (one being made or ending), and `None` is taken for gone, a
        // lock's holder's taken over, a child's record forgotten.
        let mut tries = 0u32;
        loop {
            if let Some(k) = kinfo(pid) {
                return Some((k.start, k.ppid, k.state == 5));
            }
            if crate::host::probe(pid) == crate::host::Probe::Gone {
                return None;
            }
            if tries < 8 {
                crate::host::sys::sched_yield();
            } else {
                crate::procstore::Busy::new().sleep(std::time::Duration::from_millis(1));
            }
            tries = tries.saturating_add(1);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after = stat.rsplit_once(')')?.1;
        let f: Vec<&str> = after.split_whitespace().collect();
        Some((f.get(19)?.parse().ok()?, f.get(1)?.parse().ok()?, f.first() == Some(&"Z")))
    }
}

/// How a process ended, kept until whoever reaps it takes it: its parent
/// or, once that has gone too, the reaper that adopts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ended {
    pub pid: HostPid,
    pub start: u64,
    /// Its wait status, in Linux's layout.
    pub status: i32,
    /// Its process group then.
    pub pgid: i32,
    pub lineage: Vec<Proc>,
    pub bound: Option<Proc>,
    /// Its pid namespaces' records, and its number in each.
    pub numbers: Vec<(Vec<u8>, i32)>,
    /// It was a foster child ([`ProcRecord::foster`]).
    pub foster: bool,
}

impl Ended {
    fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.i32(self.pid.get());
        e.u64(self.start);
        e.i32(self.status);
        e.i32(self.pgid);
        put_procs(&mut e, &self.lineage);
        put_opt(&mut e, self.bound);
        e.u64(self.numbers.len() as u64);
        for (d, n) in &self.numbers {
            e.bytes(d);
            e.i32(*n);
        }
        e.bool(self.foster);
        e.into_bytes()
    }

    fn decode(bytes: &[u8]) -> Option<Ended> {
        let mut d = Dec::new(bytes);
        let (pid, start, status, pgid) = (d.host_pid(), d.u64(), d.i32(), d.i32());
        let (lineage, bound) = (get_procs(&mut d), get_opt(&mut d));
        let n = d.count(12);
        let numbers = (0..n).map(|_| (d.bytes(), d.i32())).collect();
        let foster = d.bool();
        d.finish().ok()?;
        let pid = pid?;
        Some(Ended { pid, start, status, pgid, lineage, bound, numbers, foster })
    }

    /// Its number in the pid namespace whose record is `dir`.
    pub fn number_in(&self, dir: &[u8]) -> Option<i32> {
        self.numbers.iter().find(|(d, _)| d == dir).map(|(_, n)| *n)
    }
}

/// Record how a process ended.
pub fn write_ended(e: &Ended) {
    crate::procstore::put_ended(e.pid, e.start, &e.encode());
}

/// Every record of a process that ended and is not yet reaped.
pub fn all_ended() -> Vec<Ended> {
    ended_where(|_| true)
}

/// The records of processes with host pid `pid` that ended and are not yet
/// reaped (an older one might have had its number).
fn ended_of(pid: HostPid) -> Vec<Ended> {
    ended_where(|p| p == pid)
}

/// The ended records of the host pids `wanted` picks.
fn ended_where(wanted: impl Fn(HostPid) -> bool) -> Vec<Ended> {
    crate::procstore::ended(wanted).iter().filter_map(|b| Ended::decode(b)).collect()
}

/// Take the record of how `e` ended: whoever takes it reaps the process.
pub fn take_ended(e: &Ended) -> bool {
    crate::procstore::take_ended(e.pid, e.start)
}

/// Reap ended process `e`, adopted: take the account of how it ended, and
/// its record with it, under the record's lock, so that no one finding it
/// gone ([`gone`]) takes it for one killed outright and records a second
/// end. Whoever takes the account reaps the process.
pub fn take_adopted_end(e: &Ended) -> bool {
    let held = crate::procstore::lock(e.pid);
    if !take_ended(e) {
        return false;
    }
    if let Some(held) = &held
        && read_any(e.pid).is_some_and(|r| r.start == e.start)
        && !alive((e.pid, e.start))
    {
        remove(held, e.pid);
    }
    true
}

/// Child `pid` was reaped by its parent: forget it, and how it ended.
pub fn reaped(pid: HostPid) {
    forget_end(pid);
    crate::reaper::forget_exit_signal(pid.get());
    // The record goes, unless a process that has the pid since wrote it:
    // one look at its head, under its lock.
    if let Some(held) = crate::procstore::lock(pid) {
        match head_of(pid) {
            Some((start, ns, parent)) if parent == Some(me()) => {
                let now = start_time(pid);
                if now != Some(start) {
                    // An init killed outright: its namespace goes with it.
                    crate::pidns::init_gone(&ns, pid.get());
                    crate::procstore::remove(&held, pid);
                    // Its mailbox, unless a process has the pid now.
                    if now.is_none() {
                        crate::signote::remove(pid);
                    }
                }
            }
            Some(_) => {}
            // It ended before it wrote one: it writes none.
            None if crate::procstore::unwritten(pid)
                && !host_info(pid).is_some_and(|(_, _, zombie)| !zombie) =>
            {
                crate::procstore::forget_unwritten(pid);
            }
            None => {}
        }
    }
    for e in ended_of(pid) {
        // Only the one the parent reaped: an older process with its pid
        // had another parent, now gone.
        if e.lineage.first().is_some_and(|&(p, _)| p == me()) {
            take_ended(&e);
        }
    }
}

/// This process is ending with Linux wait status `status`: leave a record
/// of how it ended if a reaper might take it.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn exiting(status: i32) {
    // One end at a time: another thread ending the process meanwhile waits.
    crate::procstore::end_alone();
    // A failed process that asked for memory below 4 GiB says so.
    crate::mm::low_memory_at_end(status);
    // The robust futexes its threads hold.
    crate::release_robust_lists();
    // Its files closed, as it ends (inotify's close events), and its
    // instances gone.
    crate::inotify::exiting();
    // Its program file is busy no more; no tracer waits on it.
    crate::textbusy::exiting();
    // Its `O_TMPFILE` files' hidden names, as their descriptors close.
    crate::tmpfile::exiting();
    // What it sent with its messages, for receivers yet to read them.
    #[cfg(not(target_os = "linux"))]
    crate::scm::settle_pending();
    // Its files of fwe's store, and their locks.
    crate::filestore::desc::exiting();
    crate::ptrace::exiting(status);
    crate::thread::process_ending();
    // Its System V IPC attachments and undo adjustments, as it ends.
    crate::sysvipc::process_leaving(false);
    // The files it keeps open and writes, closed before it ends.
    crate::maps::close_for_exit();
    let me = me();
    // Ending of a Linux signal: its status as recorded ([`ending`]).
    let status = end_status(me).unwrap_or(status);
    // Its accounting record, if accounting is on.
    crate::acct::process_ending(status);
    crate::pidns::exiting();
    if crate::host::children_reaped_by_host() {
        forget_children(me);
    }
    // Under the record's lock: whoever finds the process gone (`gone`)
    // checks its record and records how it ended under the same lock, so
    // it sees the record with this account written, or no record at all.
    let _lock = crate::procstore::lock(me);
    // Only what its end is recorded with: a fork child's as it kept it
    // ([`keep_line`]), once its record is seen to be its own; else read
    // from the record as it is now (a fork child's, just written, is none
    // this process has read).
    let ending: Option<Ending> = if BATCHING.load(std::sync::atomic::Ordering::SeqCst) {
        ending_batched(me)
    } else if let Some((lineage, bound, foster)) = kept_line() {
        own_start()
            .filter(|s| crate::procstore::record_head::<8>(me) == Some(s.to_le_bytes()))
            .map(|start| (start, lineage.into(), bound, foster))
    } else {
        ending_read(me)
    };
    if let Some((start, lineage, bound, foster)) = ending
        && crate::reaper::takes_end((me, start), &lineage, bound, foster)
        && !parent_autoreaps(&lineage)
    {
        write_end(me, start, status, lineage, bound, foster);
    }
    // The record stays while the process is a zombie, for `/proc/<pid>`:
    // whoever reaps it, or finds it gone from the host, removes it
    // ([`reaped`], [`gone`]).
}

/// [`exiting`]'s [`Ending`] for `me`, its changes to its own record
/// batched ([`BATCHING`]).
#[inline(never)]
fn ending_batched(me: HostPid) -> Option<Ending> {
    read(me).map(|r| (r.start, r.lineage.into(), r.bound, r.foster))
}

/// [`exiting`]'s [`Ending`] for `me`, read from its record as it is now.
#[inline(never)]
fn ending_read(me: HostPid) -> Option<Ending> {
    own_start().and_then(|start| {
        crate::procstore::get(me)
            .and_then(|b| decode_ending(&b))
            .filter(|&(s, ..)| s == start)
            .map(|(s, lineage, bound, foster)| (s, lineage.into(), bound, foster))
    })
}

/// [`exiting`]: the record of how `me` ended, with status `status`, for
/// the reaper that takes it.
#[inline(never)]
fn write_end(
    me: HostPid,
    start: u64,
    status: i32,
    lineage: std::borrow::Cow<'static, [Proc]>,
    bound: Option<Proc>,
    foster: bool,
) {
    let e = Ended {
        pid: me,
        start,
        status,
        pgid: crate::host::sys::getpgrp(),
        numbers: crate::pidns::current()
            .iter()
            .filter_map(|ns| Some((ns.dir().to_vec(), ns.get().number_of(me.get())?)))
            .collect(),
        lineage: lineage.into_owned(),
        bound,
        foster,
    };
    write_ended(&e);
    crate::reaper::ended_for((me, start), &e.lineage, bound, foster);
}

/// The host reaped the children of `parent` as they ended (it ignores
/// `SIGCHLD`, or set `SA_NOCLDWAIT`): forget those that ended, which no
/// reaper is to take.
#[inline(never)]
fn forget_children(parent: HostPid) {
    for e in all_ended().into_iter().filter(|e| e.lineage.first().is_some_and(|p| p.0 == parent)) {
        take_ended(&e);
    }
    for pid in crate::procstore::pids() {
        let Some(held) = crate::procstore::lock(pid) else { continue };
        if let Some(r) = read_any(pid)
            && r.lineage.first().is_some_and(|p| p.0 == parent)
            && start_time(pid) != Some(r.start)
        {
            remove(&held, pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The record a parent prepares for its child is, byte for byte, the
    /// one the child would make of the same parts ([`fresh`],
    /// [`fill_child`] and its limits), whether or not it resets on fork.
    #[test]
    fn a_prepared_record_is_the_one_the_child_would_make() {
        let me = me();
        for (reset, nice, slack) in [(false, -3, 0), (true, -3, 50_000), (true, 4, 0)] {
            let inherit = Inherit {
                ids: [1, 2, 3, 4, 5, 6, 7, 8],
                groups: vec![10, 20],
                sec: Security { no_new_privs: true, ..Security::default() },
                oom: (100, -5),
                nice,
                sched: Sched { policy: 2, priority: 9, reset_on_fork: reset, ..Sched::default() },
                slack,
                foster: true,
                affinity: vec![0xf, 0x3],
                rlimits: vec![(7, 1, 2)],
            };
            let from = FromParent {
                comm: b"sh".to_vec(),
                cmdline: b"sh\0-c\0x".to_vec(),
                exe: b"/bin/sh".to_vec(),
                cgroup: b"/a/b".to_vec(),
                autoreap: true,
            };
            let line = (vec![(me, 11), (HostPid::new(1).unwrap(), 1)], Some((me, 11)));
            let ns = vec![b"/s/v1-pid-2".to_vec(), b"/s/v1-mnt-3".to_vec()];
            let (auxv, rlimits) = (b"auxv".to_vec(), vec![(7, 3, 4), (9, 5, 6)]);
            let prepared = Prepared::of(&line, &inherit, &ns, &auxv, &from, &rlimits);
            let mut r = fresh(me, 0);
            fill_child(&mut r, &line, &inherit, ns, &auxv, &from);
            r.rlimits = rlimits;
            assert_eq!(prepared.0, encode(&r));
            assert_eq!(prepared.1, r.ids[0]);
        }
    }

    /// A record carries what others check of the process's security.
    #[test]
    fn records_carry_the_security_state() {
        let mut r = fresh(HostPid::new(1).unwrap(), 2);
        assert_eq!(r.sec.dumpable, crate::coredump::SUID_DUMP_USER);
        r.sec = Security {
            caps: [1, 2, 3, 4, 5],
            dumpable: 0,
            ptracer: -1,
            no_new_privs: true,
            seccomp: 2,
            filters: 3,
        };
        assert_eq!(decode(&encode(&r)), Some(r));
    }

    #[test]
    fn a_batch_writes_once_and_its_changes_are_read_meanwhile() {
        let exe = format!("/batch-test-{}", std::process::id()).into_bytes();
        batch(|| {
            own_program(&exe, &exe[1..], b"batch\0");
            own_auxv(&[1, 2, 3]);
            // Held back, but this process reads them.
            let held = read(me()).unwrap();
            assert_eq!((held.exe.as_slice(), held.auxv.as_slice()), (&exe[..], &[1, 2, 3][..]));
            assert!(read_any(me()).is_none_or(|r| r.exe != exe), "written before the batch ends");
        });
        let r = read_any(me()).unwrap();
        // Its name is the program's, cut to 15 bytes as Linux's is.
        let comm: Vec<u8> = exe[1..].iter().copied().take(15).collect();
        assert_eq!((r.exe, r.auxv, r.comm), (exe.clone(), vec![1, 2, 3], comm));
        remove(&crate::procstore::lock(me()).unwrap(), me());
    }
}
