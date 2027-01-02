//! Where the process records ([`crate::procreg`]) are kept: memory every
//! fwe process of the user maps, a POSIX shared memory object ([`name`]).
//! A record is memory, not a file: a file's making, opening and removal
//! cost tens of microseconds each, more than the rest of a `fork`.
//!
//! - **Entries**, one for each host pid: a lock, a sequence number (odd
//!   while the record changes), where the record's bytes are and how many,
//!   and the Linux wait status the process left as it ended of a signal;
//!   one of each kind (its record, thread list, mappings...), a pid's side
//!   by side. A bit for each pid with a record lets a listing skip the
//!   rest.
//! - **Blocks** of 4 KiB hold the bytes, chained, taken from and given back
//!   to a bitmap of free ones.
//! - **Ended accounts** (how a process ended, for its reaper): a table of
//!   their own, each taken whole by one reaper, and a count of them.
//! - **Thread numbers** outside a pid namespace ([`crate::thread`]): a
//!   counter blocks of them are taken from, and each block's process.
//! - **Signal mailboxes** ([`crate::signote`]): a pool of them, each given
//!   to a pid as it is first sent a signal through one, and taken back
//!   with its record, or once its process is gone.
//! - **Busy marks**, one for each host pid: its main thread is in fwe's
//!   own work, which the host can make it wait for ([`Busy`]).
//! - **Entry marks**, one for each host pid: the start of the process
//!   whose main thread has gone into the program ([`entered`]).
//! - **Tasks**, one word for each host pid: its real user, as its record
//!   says, and its threads, as it counts them ([`user_tasks`]).
//! - **Named records** ([`named`]): the state of Linux's kernel every
//!   process shares ([`crate::shared::Record`]: namespaces, mount tables,
//!   System V IPC...), each in a slot found by its name, its bytes in
//!   blocks.
//!
//! A reader takes no lock: it reads the sequence number, the bytes and,
//! once they are read, the number again, and reads again if a change came
//! between ([`chain`], the protocol model-checked apart from this memory). While a write
//! is under way (the number odd) it waits for the writer, which a busy
//! host can keep from running a long while, and puts the number right
//! after one that died in its write ([`get_of`]). A writer holds
//! the entry's lock ([`lock`]), writes the new bytes into blocks of its
//! own, makes them the record's, and only then frees the old ones. The
//! lock names its holder's pid: one left by a process that died holding
//! it is taken over. One waited for is marked so ([`WAITED`]): its holder
//! wakes the waiters as it lets go, and only then.

use crate::ids::HostPid;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};

mod chain;
mod go;
pub mod named;

/// Host pids with an entry: those below this (macOS's end at 99999).
const PIDS: usize = 1 << 17;
/// What an entry holds: a process record, or a process's thread list
/// ([`crate::thread`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Record = 0,
    Threads = 1,
    /// Its threads' robust-futex list heads ([`crate::thread`]).
    Robust = 2,
    /// Its mappings, for `/proc/<pid>/maps` ([`crate::maps`]).
    Maps = 3,
    /// Its mount namespace, root, working directory and resource limits,
    /// for `/proc/<pid>/{cwd,root,mountinfo,limits}` ([`crate::fs::Fs::share`]).
    View = 4,
    /// Its Landlock domain's layers, for whether it can signal or trace
    /// another ([`crate::landlock`]).
    Landlock = 5,
    /// Its threads' names, for `/proc/<pid>/task/<tid>/comm`
    /// ([`crate::thread`]).
    ThreadNames = 6,
}
const KINDS: usize = 7;

impl Kind {
    /// The kinds a process writes of itself, besides its record: what its
    /// pid keeps none of once forgotten.
    pub(crate) const OWN: [Kind; KINDS - 1] =
        [Kind::Threads, Kind::Robust, Kind::Maps, Kind::View, Kind::Landlock, Kind::ThreadNames];
}
/// Ended accounts kept at once.
const ENDED: usize = 4096;
/// A block's size, and how many there are (records of 256 MiB at most).
const BLOCK: usize = 4096;
const BLOCKS: usize = 1 << 16;
/// A block's room for bytes, past its link to the next.
const ROOM: usize = BLOCK - 4;

#[repr(C)]
struct Entry {
    /// The pid of the process holding the lock, or 0.
    lock: AtomicU32,
    seq: AtomicU32,
    /// The first block (from 1; 0 for no record) and the record's length.
    head: AtomicU32,
    len: AtomicU32,
    /// How the process ended of a signal ([`set_end`]), with [`END_SET`].
    end: AtomicU32,
    /// Its signal mailbox ([`mailbox`]), from 1 (0: none).
    mailbox: AtomicU32,
}

impl Entry {
    /// Its words the protocol reads and writes ([`chain`]).
    fn words(&self) -> chain::Entry<'_, AtomicU32> {
        chain::Entry { seq: &self.seq, head: &self.head, len: &self.len }
    }
}

const END_SET: u32 = 1 << 31;

#[repr(C)]
struct Ended {
    /// [`FREE`], [`FILLING`], [`FULL`] or [`TAKING`] in the low byte, a
    /// generation above it bumped by every change, and in the high half
    /// the host pid of the process filling or taking it: one killed
    /// meanwhile never ends that, and its slot is taken back
    /// ([`put_ended`]).
    state: AtomicU64,
    pid: AtomicU32,
    start: AtomicU64,
    head: AtomicU32,
    len: AtomicU32,
}

const FREE: u64 = 0;
const FILLING: u64 = 1;
const FULL: u64 = 2;
const TAKING: u64 = 3;

fn st(state: u64) -> u64 {
    state & 0xff
}

/// `state` moved on to `st`, with this process as its writer.
fn next(state: u64, st: u64) -> u64 {
    (state.wrapping_add(0x100) & 0xffff_ff00)
        | st
        | u64::from(crate::host::pid().get() as u32) << 32
}

/// Whether the process that left an ended-account slot in `state` filling
/// or taking it is gone: killed meanwhile, it never ends that.
fn writer_gone(state: u64) -> bool {
    HostPid::new((state >> 32) as i32).is_some_and(|p| !crate::host::probe(p).exists())
}

/// Counts every fwe process shares ([`count`]), first in the store.
#[derive(Clone, Copy)]
pub enum Count {
    /// Pid namespaces with accounting on ([`crate::acct`]); never fewer
    /// than have it.
    Accounting = 0,
    /// Leases held ([`crate::leases`]).
    Leases = 1,
    /// Memfds ever sealed against writing ([`crate::memfd`]).
    WriteSeals = 2,
    /// Whether the registry of watched files is made
    /// ([`crate::inotify::registry`]): 1 once it is.
    Watches = 3,
    /// Whether the record of keys is made ([`crate::keys`]): 1 once it
    /// is, so a fork of a program that never used a key looks no further.
    Keys = 4,
    /// eBPF program identities given ([`crate::bpf`]).
    BpfProgs = 5,
    /// eBPF map identities given ([`crate::bpfmap`]).
    BpfMaps = 6,
    /// Pages in use ([`page`]), never fewer than are: a process that ends
    /// looks for none of its own while none is (no tracing anywhere).
    Pages = 7,
    /// What the registry of watched files holds
    /// ([`crate::inotify::watched_events`]): its instances in the high 32
    /// bits, the events its watches ask for, together, in the low ones.
    Watched = 8,
    /// Open file descriptions numbered ([`crate::fdmarks::fresh_open`]).
    OpenFiles = 9,
}

/// Room for the counts.
const COUNTS: usize = 16;

/// The store's layout: where each part starts in the object.
const COUNTS_AT: usize = 0;
/// The CPU's features as `AT_HWCAP` and `AT_HWCAP2` report them
/// ([`hwcap`]), then whether they are set, past the counts.
const HWCAP_AT: usize = COUNTS_AT + COUNTS * 8;
/// The user's temporary directory as the host named it ([`user_temp`]):
/// its length, then its bytes.
const USER_TEMP_AT: usize = HWCAP_AT + 32;
const USER_TEMP_MAX: usize = 1024;
/// Each pid's line: its entries, one of each kind, then its busy mark
/// ([`Busy`]), its entry mark ([`entered`]), its tasks words
/// ([`user_tasks`]) and its go word ([`let_child_go`]). A process just
/// forked, whose every page touched is a fault, and its parent, which
/// writes for it, find them all on one page (a line never straddles two).
const LINE: usize = 256;
const LINE_BUSY: usize = KINDS * size_of::<Entry>();
const LINE_ENTERED: usize = LINE_BUSY + 8;
const LINE_TASKS: usize = LINE_ENTERED + 8;
const LINE_GO: usize = LINE_TASKS + 8;
const _: () = assert!(LINE_GO + 8 <= LINE && LINE.is_power_of_two() && LINE_BUSY.is_multiple_of(8));
const ENTRIES_AT: usize = (USER_TEMP_AT + 8 + USER_TEMP_MAX).next_multiple_of(LINE);
const USED_AT: usize = ENTRIES_AT + PIDS * LINE;
/// The pids whose record their process writes itself as it starts, and
/// has not yet ([`mark_unwritten`]).
const UNWRITTEN_AT: usize = USED_AT + PIDS / 8;
const ENDED_AT: usize = UNWRITTEN_AT + PIDS / 8;
const FREE_HINT_AT: usize = ENDED_AT + ENDED * size_of::<Ended>();
/// How many ended accounts are kept or being kept or taken
/// ([`Store::ended_kept`]), in the free hint's line.
const ENDED_KEPT_AT: usize = FREE_HINT_AT + 8;
/// Thread-number blocks: the next block's first number, then each
/// block's process.
pub const TID_BLOCKS: usize = 1 << 16;
const TID_NEXT_AT: usize = FREE_HINT_AT + 64;
const TID_OWNERS_AT: usize = TID_NEXT_AT + 64;
/// Signal mailboxes: how many, each's words (its process, then what
/// [`crate::signote`] lays out), and which are given out.
const MAILBOXES: usize = 4096;
pub const MAILBOX_WORDS: usize = 1290;
const MAILBOX_TAKEN_AT: usize = TID_OWNERS_AT + TID_BLOCKS * 4;
const MAILBOXES_AT: usize = MAILBOX_TAKEN_AT + MAILBOXES / 8;
/// Cells of three shared words, each named by a tag ([`cell`]).
const CELLS: usize = 1024;
const CELLS_AT: usize = MAILBOXES_AT + MAILBOXES * MAILBOX_WORDS * 8;
/// Pages of shared words, each named by a tag and kept for a process
/// ([`page`]): the lock under which one is made, then each's tag and
/// process (its host pid and start time: a later process given the pid is
/// another), then the pages.
const PAGES: usize = 1024;
pub const PAGE_WORDS: usize = 512;
const PAGES_LOCK_AT: usize = CELLS_AT + CELLS * 32;
const PAGE_TAGS_AT: usize = PAGES_LOCK_AT + 64;
const PAGE_TAG: usize = 32;
const PAGES_AT: usize = (PAGE_TAGS_AT + PAGES * PAGE_TAG).div_ceil(PAGE_WORDS * 8) * PAGE_WORDS * 8;
/// Named records ([`named`]): the lock under which one is made or
/// removed, the count their identities are taken from, then their slots.
const NAMED_LOCK_AT: usize = PAGES_AT + PAGES * PAGE_WORDS * 8;
const NAMED_NEXT_AT: usize = NAMED_LOCK_AT + 64;
const NAMED_AT: usize = NAMED_NEXT_AT + 64;
/// Tables other parts of fwe lay out ([`area`]), each on pages of its own,
/// and each's lock.
const AREA_LOCKS_AT: usize = NAMED_AT + named::SLOTS * size_of::<named::Named>();
const AREAS_AT: usize = (AREA_LOCKS_AT + AREAS * 64).div_ceil(BLOCK) * BLOCK;
const TAKEN_AT: usize = area_at(AREAS);
const BLOCKS_AT: usize = (TAKEN_AT + BLOCKS / 8).div_ceil(BLOCK) * BLOCK;
const SIZE: usize = BLOCKS_AT + BLOCKS * BLOCK;

/// Tables of shared words that other parts of fwe lay out themselves, each
/// a part of the store of its own size ([`area`]).
#[derive(Clone, Copy)]
pub enum Area {
    /// Waiters on futexes in memory processes share ([`crate::sharedfutex`]).
    Futexes = 0,
    /// Programs run and files open for writing ([`crate::textbusy`]).
    TextBusy = 1,
    /// Locks of whole writes to pipes ([`crate::pipelock`]).
    PipeLocks = 2,
    /// Pipes watched by `EPOLLEXCLUSIVE` ([`crate::exclusive`]).
    Exclusive = 3,
    /// Locks of `SOCK_SEQPACKET` sockets' sends and receives
    /// ([`crate::seqpacket`]).
    SeqPacketLocks = 4,
    /// The cgroup hierarchy's lock alone ([`crate::cgroupfs::lock_tree`]).
    CgroupTree = 5,
    /// Each thread's nice value, by thread id ([`crate::thread::thread_nice`]).
    ThreadNice = 6,
    /// Locks of address spaces processes share ([`crate::mmgroup`]).
    MmGroups = 7,
    /// Locks of pty masters' reads ([`crate::pty::read`]).
    PtyReads = 8,
    /// Reads of FIFOs under way ([`crate::fifo`]).
    FifoReads = 9,
}
const AREAS: usize = 10;

/// Each area's size in bytes.
const AREA_BYTES: [usize; AREAS] = [
    FUTEX_BYTES,
    crate::textbusy::BYTES,
    crate::pipelock::BYTES,
    crate::exclusive::BYTES,
    crate::seqpacket::LOCK_BYTES,
    0,
    crate::thread::NICE_BYTES,
    crate::mmgroup::LOCK_BYTES,
    crate::pty::LOCK_BYTES,
    crate::fifo::BYTES,
];

/// Shared futexes' table: the host's futexes on Linux need none.
#[cfg(target_os = "macos")]
const FUTEX_BYTES: usize = crate::sharedfutex::BYTES;
#[cfg(not(target_os = "macos"))]
const FUTEX_BYTES: usize = 0;

/// Where area `i` starts: past those before it, each on pages of its own.
const fn area_at(i: usize) -> usize {
    let mut at = AREAS_AT;
    let mut k = 0;
    while k < i {
        at += AREA_BYTES[k].div_ceil(BLOCK) * BLOCK;
        k += 1;
    }
    at
}

/// Area `a`'s words, zeroes until written, for the process's life.
pub fn area(a: Area) -> &'static [AtomicU64] {
    let s = store();
    // SAFETY: [shared] the area's bytes, inside the mapping, kept for the
    // process's life; atomics only (every bit pattern valid).
    unsafe {
        std::slice::from_raw_parts(
            (s.base + area_at(a as usize)) as *const AtomicU64,
            AREA_BYTES[a as usize] / 8,
        )
    }
}

/// Hold area `a`'s lock while the result lives (taken over from a holder
/// that died holding it).
pub fn lock_area(a: Area) -> Held {
    hold(store().at(AREA_LOCKS_AT + a as usize * 64))
}

/// The store, mapped once per process.
struct Store {
    base: usize,
}

static STORE: OnceLock<Store> = OnceLock::new();

/// The store's name: a POSIX shared memory object of the user's (memory
/// only: a file's dirty pages would be written back to its disk as each
/// process holding them ends, milliseconds on a virtual machine's).
pub(crate) fn name() -> String {
    // Its size too: an object's size is set once, so a layout of another
    // size is another object. (macOS allows names of 31 bytes.)
    format!("/fwe{}v{}p{:x}", crate::host::euid(), crate::shared::FORMAT, SIZE)
}

fn map() -> Result<Store, String> {
    let name = name();
    let c = std::ffi::CString::new(name.clone()).map_err(|e| e.to_string())?;
    let err = |what: &str| format!("{what} {name}: {}", std::io::Error::last_os_error());
    // SAFETY: [ffi] plain host calls; the object is the user's own (checked),
    // and the mapping is kept for the process's life.
    unsafe {
        let fd = libc::shm_open(c.as_ptr(), libc::O_RDWR | libc::O_CREAT, 0o600 as libc::c_uint);
        if fd < 0 {
            return Err(err("opening"));
        }
        // Zeroes (nothing recorded, every block free) the first time; the
        // host gives memory only to the pages written. Its size is set once
        // (macOS refuses to change it after, so a failure here is one made
        // already, which the size below checks).
        libc::ftruncate(fd, SIZE as libc::off_t);
        let Some(st) = sized(fd, SIZE) else {
            libc::close(fd);
            return Err(err("looking at"));
        };
        if st.st_uid != crate::host::euid() || st.st_mode & 0o077 != 0 {
            libc::close(fd);
            return Err(format!(
                "{name} is not the user's own (owner {}, mode {:o})",
                st.st_uid, st.st_mode
            ));
        }
        if (st.st_size as usize) < SIZE {
            libc::close(fd);
            return Err(format!("{name} is {} bytes, not {SIZE}", st.st_size));
        }
        // Between guards: every fwe process's records, which a stack
        // overflowing beside them cannot reach.
        let mapped = crate::host::map_shared_guarded(fd, SIZE);
        libc::close(fd);
        match mapped {
            Ok(mapped) => Ok(Store { base: mapped.keep() }),
            Err(e) => Err(format!("mapping {name}: {e}")),
        }
    }
}

/// The metadata of the shared memory object open (for writing) as `fd`,
/// once it has a size: another process making it at once sizes it, and
/// its size is 0 until that process's `ftruncate` is done (this one's is
/// refused meanwhile). Waited for however long a busy host keeps that
/// process from it; after a while sized here to `len`, which a maker that
/// ended before it sized the object leaves to whoever opens it next (the
/// maker's size, refused if the maker's came first). `None` if it cannot
/// be looked at.
// Its sleep is unmarked: the store it is sized for might be this process's,
// which a busy mark is kept in.
#[allow(clippy::disallowed_methods)]
pub(crate) fn sized(fd: i32, len: usize) -> Option<libc::stat> {
    let mut st: libc::stat = crate::host::sys::zeroed();
    let mut tries = 0u32;
    loop {
        if crate::host::sys::fstat(fd, &mut st) != 0 {
            return None;
        }
        if st.st_size != 0 {
            return Some(st);
        }
        if tries >= 100 {
            crate::host::sys::ftruncate(fd, len as libc::off_t);
        }
        tries = tries.saturating_add(1);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// The store, mapped on first use. fwe cannot run without it (no process
/// would know another): a failure to map it ends the process, saying why.
fn store() -> &'static Store {
    STORE.get_or_init(|| map().unwrap_or_else(|e| fatal(format_args!("the process records: {e}"))))
}

/// The store from a signal handler, which cannot map it: mapped by then
/// ([`init`], as every process starts), else `None`.
fn mapped() -> Option<&'static Store> {
    STORE.get()
}

/// Whether the store is mapped ([`init`]): a mailbox can then be made from
/// a signal handler ([`mailbox`]).
pub fn is_mapped() -> bool {
    STORE.get().is_some()
}

/// End the process: the store cannot do its work.
fn fatal(why: std::fmt::Arguments) -> ! {
    eprintln!("fwe: {why}");
    std::process::exit(1)
}

/// Map the store now, before a signal handler needs it.
pub fn init() {
    store();
    // A process before this one with the pid might have ended busy.
    not_busy();
}

/// While one lives, the calling thread is in fwe's own work (a shared
/// record read, or written under its lock), where the host can make it
/// wait. `/proc` shows it running, as Linux shows a thread doing kernel
/// work: a program waiting for it to sleep (in a semaphore wait, say)
/// would otherwise take a host wait of fwe's for the guest's. The main
/// thread's mark is its process's, which other processes read
/// ([`busy_word`]); each thread's is also its own
/// ([`crate::thread::own_busy_enter`]).
///
/// fwe's own sleeps and waits take one ([`Busy::sleep`],
/// [`crate::shared::busy_wait_word`]); the guest's own are
/// [`guest_sleep`] and [`crate::shared::guest_wait_word`]. The mark is
/// its thread's, so a `Busy` stays on it (neither `Send` nor `Sync`).
pub struct Busy(bool, *const crate::thread::Pending);

/// A busy mark's depth (the [`Busy`] alive) is its low 15 bits, and
/// [`IN_CALL`] the next; its high half counts each [`Busy`] made and each
/// call begun or ended, so a look that reads the mark before and after
/// another of the host's sees whether either changed between.
const BUSY_DEPTH: u32 = 0x7fff;
/// The main thread is in a call of the guest's that a signal ends
/// ([`call_enter`]).
const IN_CALL: u32 = 0x8000;
const BUSY_ENTRY: u32 = 1 << 16;

impl Busy {
    pub fn new() -> Busy {
        let main = crate::thread::tid() == crate::thread::tgid();
        if main && let Some(w) = busy_word(crate::host::pid()) {
            busy_enter(w);
        }
        Busy(main, crate::thread::own_busy_enter())
    }

    /// Sleep for `d` in fwe's own work.
    #[allow(clippy::disallowed_methods)] // the sleep marked busy
    pub fn sleep(&self, d: std::time::Duration) {
        std::thread::sleep(d);
    }
}

/// Sleep for `d` in a wait of the guest's own (a blocking call's), which
/// `/proc` shows asleep, as Linux does.
#[allow(clippy::disallowed_methods)] // the guest's sleep
pub fn guest_sleep(d: std::time::Duration) {
    std::thread::sleep(d);
}

impl Default for Busy {
    fn default() -> Busy {
        Busy::new()
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        crate::thread::own_busy_leave(self.1);
        if self.0
            && let Some(w) = busy_word(crate::host::pid())
        {
            busy_leave(w);
        }
    }
}

fn busy_enter(w: &AtomicU32) {
    w.fetch_add(BUSY_ENTRY | 1, SeqCst);
}

/// The calling thread, if it is its process's main thread, begins a call
/// of the guest's that a signal ends ([`crate::thread::InCall`]): a host
/// wait of its until [`call_leave`] is the guest's, which `/proc` shows
/// asleep, unless fwe's own work goes on in it ([`Busy`]); one at any
/// other time is fwe's.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub(crate) fn call_enter() {
    if crate::thread::tid() == crate::thread::tgid()
        && let Some(w) = busy_word(crate::host::pid())
    {
        mark_call(w);
    }
}

/// The main thread's call of [`call_enter`] ends.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub(crate) fn call_leave() {
    if crate::thread::tid() == crate::thread::tgid()
        && let Some(w) = busy_word(crate::host::pid())
    {
        unmark_call(w);
    }
}

#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn mark_call(w: &AtomicU32) {
    w.fetch_add(BUSY_ENTRY | IN_CALL, SeqCst);
}

#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn unmark_call(w: &AtomicU32) {
    // (Only a mark there: a fork child starts with none.)
    let mut n = w.load(SeqCst);
    while n & IN_CALL != 0 {
        match w.compare_exchange(n, (n & !IN_CALL).wrapping_add(BUSY_ENTRY), SeqCst, SeqCst) {
            Ok(_) => break,
            Err(now) => n = now,
        }
    }
}

fn busy_leave(w: &AtomicU32) {
    // (Not below zero: a fork child starts with none.)
    let mut n = w.load(SeqCst);
    while n & BUSY_DEPTH != 0 {
        match w.compare_exchange(n, n - 1, SeqCst, SeqCst) {
            Ok(_) => break,
            Err(now) => n = now,
        }
    }
}

/// Host process `pid`'s slot in the store's tables, if they reach it.
fn slot(pid: HostPid) -> Option<usize> {
    let i = pid.get() as usize;
    (i < PIDS).then_some(i)
}

fn busy_word(pid: HostPid) -> Option<&'static AtomicU32> {
    let i = slot(pid)?;
    Some(store().at(ENTRIES_AT + i * LINE + LINE_BUSY))
}

/// Host pid `pid`'s busy mark as it is now ([`Busy`]), for
/// [`busy_between`].
pub fn busy_mark(pid: HostPid) -> u32 {
    busy_word(pid).map_or(0, |w| w.load(SeqCst))
}

/// Whether a process whose busy mark read `before` and then `after` was
/// in fwe's own work at some time between: in it at either look, or its
/// work begun or ended between them.
pub fn busy_between(before: u32, after: u32) -> bool {
    before != after || after & BUSY_DEPTH != 0
}

/// Whether a process whose busy mark read `before` and then `after` had
/// its main thread in one call of the guest's that a signal ends all
/// through, fwe's own work not in it: a host wait seen between is the
/// guest's.
pub fn in_call_throughout(before: u32, after: u32) -> bool {
    before == after && after & IN_CALL != 0 && after & BUSY_DEPTH == 0
}

/// This process's main thread goes into the program: its first
/// instruction, or a fork's return in the child. A host wait it is shown in
/// before then is fwe's or the host's work of making it (a fork child
/// waits for its parent), which Linux shows running: a program waiting
/// for its child to sleep in a wait it is on its way to would take that
/// for it ([`not_yet_entered`]). The mark is the process's start, which no
/// later process with the pid has.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn entered() {
    let pid = crate::host::pid();
    if let Some(w) = entered_word(pid)
        && let Some(start) = crate::procreg::own_start()
    {
        w.store(start, SeqCst);
    }
}

/// Whether host process `pid`, which started at `start` (microseconds,
/// as the host says), is one of fwe's (it has a record, or writes its own)
/// that has not yet gone into the program ([`entered`]).
pub fn not_yet_entered(pid: HostPid, start: u64) -> bool {
    (version(pid).is_some() || unwritten(pid))
        && !entered_word(pid).is_some_and(|w| w.load(SeqCst) == start)
}

fn entered_word(pid: HostPid) -> Option<&'static AtomicU64> {
    let i = slot(pid)?;
    Some(store().at(ENTRIES_AT + i * LINE + LINE_ENTERED))
}

/// Host pid `pid`'s go word ([`let_child_go`]).
fn go_word(pid: HostPid) -> Option<&'static AtomicU64> {
    let i = slot(pid)?;
    Some(store().at(ENTRIES_AT + i * LINE + LINE_GO))
}

/// Whether a fork's parent can hold its child `child` until it lets it go
/// ([`let_child_go`]): the store has a go word for it.
pub fn holds_child(child: HostPid) -> bool {
    slot(child).is_some()
}

/// In a fork's parent: let its child `child`, which waits in
/// [`wait_to_go`] for fork `token` (a number no other fork of this host's
/// processes has had), go on, saying whether the parent wrote its record
/// (`wrote`). The child is woken only if it waits already: one that comes
/// to look later finds the word set, and asks the host nothing.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn let_child_go(child: HostPid, token: u64, wrote: bool) {
    let Some(w) = go_word(child) else { return };
    crate::inject::point();
    go::let_go(w, token, wrote, || wake_all64(w));
}

/// In a fork child, host process `me`: wait until its parent, host
/// process `parent`, lets it go on from fork `token` ([`let_child_go`]),
/// or ends first. Whether the parent wrote its record. A word an earlier
/// process with this pid left is another fork's: its token is another.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn wait_to_go(me: HostPid, token: u64, parent: HostPid) -> bool {
    let Some(w) = go_word(me) else { return false };
    go::wait(
        w,
        token,
        // A parent that ended lets it go on, with nothing written for it.
        || crate::host::sys::getppid() != parent.get(),
        |waiting| wait64(w, waiting, 10_000_000),
    )
}

/// Host pid `pid`'s tasks words: its real user + 1 (0: not said), and
/// its threads (0, before it says, counts as 1).
fn tasks_words(pid: HostPid) -> Option<[&'static AtomicU32; 2]> {
    let i = slot(pid)?;
    let at = ENTRIES_AT + i * LINE + LINE_TASKS;
    Some([store().at(at), store().at(at + 4)])
}

/// Host process `pid`'s record says its real user is `uid` (an initial
/// namespace id).
pub fn set_task_user(pid: HostPid, uid: u32) {
    if let Some([user, _]) = tasks_words(pid) {
        user.store(uid.wrapping_add(1), SeqCst);
    }
}

/// The real user [`set_task_user`] last wrote for host pid `pid`, which
/// every write of its record sets and [`remove`] clears with it: `None`
/// for a pid with no record.
pub fn task_user(pid: HostPid) -> Option<u32> {
    let [user, _] = tasks_words(pid)?;
    user.load(SeqCst).checked_sub(1)
}

/// This process has `n` threads.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn set_own_threads(n: u32) {
    set_threads_of(crate::host::pid(), n);
}

/// Host process `pid` has `n` threads ([`set_own_threads`]; a parent's
/// for its child, just forked and waiting to go on).
pub fn set_threads_of(pid: HostPid, n: u32) {
    if let Some([_, threads]) = tasks_words(pid)
        && threads.load(SeqCst) != n
    {
        threads.store(n, SeqCst);
    }
}

/// The tasks (threads, in every process) of user `uid` (an initial
/// namespace id) by the tasks words of the pids `pids`, without a record
/// read or a host call: what `RLIMIT_NPROC` counts.
pub fn user_tasks(uid: u32, pids: impl IntoIterator<Item = HostPid>) -> u64 {
    pids.into_iter()
        .filter_map(tasks_words)
        .filter(|[user, _]| user.load(SeqCst) == uid.wrapping_add(1))
        .map(|[_, threads]| u64::from(threads.load(SeqCst).max(1)))
        .sum()
}

/// This process's main thread is in none of fwe's work: it starts, or is
/// a fork child (the parent's marks are not its own).
pub fn not_busy() {
    if let Some(w) = busy_word(crate::host::pid()) {
        w.store(0, SeqCst);
    }
}

/// The count `c`.
pub fn count(c: Count) -> &'static AtomicU64 {
    store().at(COUNTS_AT + c as usize * 8)
}

/// The user's temporary directory, as a process asked the host for it
/// ([`set_user_temp`]): asking costs milliseconds (a daemon answers).
pub fn user_temp() -> Option<Vec<u8>> {
    let s = store();
    let len: &AtomicU64 = s.at(USER_TEMP_AT);
    let n = len.load(SeqCst) as usize;
    if n == 0 || n > USER_TEMP_MAX {
        return None;
    }
    let words = n.div_ceil(8);
    let bytes: Vec<u8> = (0..words)
        .flat_map(|i| s.at::<AtomicU64>(USER_TEMP_AT + 8 + i * 8).load(SeqCst).to_le_bytes())
        .take(n)
        .collect();
    Some(bytes)
}

/// Keep `dir` as the user's temporary directory ([`user_temp`]); its
/// length is written last, so a reader finds all of it or none.
pub fn set_user_temp(dir: &[u8]) {
    if dir.is_empty() || dir.len() > USER_TEMP_MAX {
        return;
    }
    let s = store();
    for (i, chunk) in dir.chunks(8).enumerate() {
        let mut w = [0u8; 8];
        w[..chunk.len()].copy_from_slice(chunk);
        s.at::<AtomicU64>(USER_TEMP_AT + 8 + i * 8).store(u64::from_le_bytes(w), SeqCst);
    }
    s.at::<AtomicU64>(USER_TEMP_AT).store(dir.len() as u64, SeqCst);
}

/// The CPU's features as a process found them ([`set_hwcap`]): asking the
/// host costs a call for each.
pub fn hwcap() -> Option<(u64, u64)> {
    let s = store();
    (s.at::<AtomicU64>(HWCAP_AT + 16).load(SeqCst) != 0).then(|| {
        (s.at::<AtomicU64>(HWCAP_AT).load(SeqCst), s.at::<AtomicU64>(HWCAP_AT + 8).load(SeqCst))
    })
}

/// Keep the CPU's features for [`hwcap`]; marked set last, so a reader
/// finds both words or none.
pub fn set_hwcap(hwcap: u64, hwcap2: u64) {
    let s = store();
    s.at::<AtomicU64>(HWCAP_AT).store(hwcap, SeqCst);
    s.at::<AtomicU64>(HWCAP_AT + 8).store(hwcap2, SeqCst);
    s.at::<AtomicU64>(HWCAP_AT + 16).store(1, SeqCst);
}

impl Store {
    fn at<T>(&self, offset: usize) -> &T {
        // SAFETY: [shared] an offset inside the mapping, of a value of atomics
        // only (every bit pattern valid), the mapping kept for the process's
        // life.
        unsafe { &*((self.base + offset) as *const T) }
    }

    fn entry(&self, pid: HostPid) -> Option<&Entry> {
        self.entry_of(Kind::Record, pid)
    }

    /// A pid's entries side by side, one of each kind: a process just
    /// forked, which writes several of its own, finds them on one page.
    fn entry_of(&self, kind: Kind, pid: HostPid) -> Option<&Entry> {
        let i = slot(pid)?;
        Some(self.at(ENTRIES_AT + i * LINE + kind as usize * size_of::<Entry>()))
    }

    fn unwritten(&self, word: usize) -> &AtomicU64 {
        self.at(UNWRITTEN_AT + word * 8)
    }

    fn used(&self, word: usize) -> &AtomicU64 {
        self.at(USED_AT + word * 8)
    }

    fn ended(&self, i: usize) -> &Ended {
        self.at(ENDED_AT + i * size_of::<Ended>())
    }

    fn taken(&self, word: usize) -> &AtomicU64 {
        self.at(TAKEN_AT + word * 8)
    }

    /// The lowest word of the block bitmap that might have a free block.
    fn free_hint(&self) -> &AtomicU32 {
        self.at(FREE_HINT_AT)
    }

    /// How many ended-account slots are not free: counted up before one is
    /// filled and down once it is free again, so that none is in use while
    /// it reads 0, and a look for an account, most often when there is
    /// none (a parent reaping its child), reads one word, not the table.
    fn ended_kept(&self) -> &AtomicU32 {
        self.at(ENDED_KEPT_AT)
    }

    /// Block `b` (from 1): its link to the next (0 for none) and its room.
    fn block(&self, b: u32) -> (&AtomicU32, *mut u8) {
        let at = BLOCKS_AT + (b as usize - 1) * BLOCK;
        (self.at(at), (self.base + at + 4) as *mut u8)
    }

    /// Take a free block, as `pid`'s.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn take_block(&self) -> Option<u32> {
        let words = BLOCKS / 64;
        let from = (self.free_hint().load(SeqCst) as usize).min(words);
        for w in (from..words).chain(0..from) {
            let word = self.taken(w);
            let mut cur = word.load(SeqCst);
            while cur != u64::MAX {
                let bit = (!cur).trailing_zeros();
                match word.compare_exchange(cur, cur | 1 << bit, SeqCst, SeqCst) {
                    Ok(_) => {
                        self.free_hint().fetch_max(w as u32, SeqCst);
                        return Some((w * 64) as u32 + bit + 1);
                    }
                    Err(now) => cur = now,
                }
            }
        }
        None
    }

    fn free_chain(&self, b: u32, len: usize) {
        chain::free(self, b, len)
    }

    /// Write `bytes` into new blocks: the first. With no room (256 MiB of
    /// records), the process ends saying so.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn write_chain(&self, bytes: &[u8]) -> u32 {
        self.write_chain_ends(bytes).0
    }

    /// [`Store::write_chain`], and the chain's last block. In the fork
    /// section: a fork child writes its record with it.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn write_chain_ends(&self, bytes: &[u8]) -> (u32, u32) {
        chain::write(self, bytes)
            .unwrap_or_else(|| fatal(format_args!("the process records' memory is full")))
    }

    /// The `len` bytes of the chain from block `b`, as they read now (the
    /// caller checks they were not changed meanwhile); `None` if the chain
    /// is not whole.
    fn read_chain(&self, b: u32, len: usize) -> Option<Vec<u8>> {
        chain::read(self, b, 0, len)
    }
}

/// The store's blocks, their bytes copied plainly ([`chain`] says how
/// that is ordered).
impl chain::Blocks for Store {
    type Cell = AtomicU32;

    fn count(&self) -> usize {
        BLOCKS
    }

    fn room(&self) -> usize {
        ROOM
    }

    #[inline]
    fn link(&self, b: u32) -> &AtomicU32 {
        self.block(b).0
    }

    #[inline]
    fn put(&self, b: u32, at: usize, bytes: &[u8]) {
        assert!(at + bytes.len() <= ROOM);
        let (_, room) = self.block(b);
        // SAFETY: [shared] within block `b`'s room, as checked above.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), room.add(at), bytes.len()) };
    }

    fn get(&self, b: u32, at: usize, n: usize, out: &mut Vec<u8>) {
        assert!(at + n <= ROOM);
        let (_, room) = self.block(b);
        out.reserve(n);
        let len = out.len();
        // SAFETY: [shared] `n` bytes of block `b`'s room, as checked above,
        // into spare capacity of `out` reserved above, then counted.
        unsafe {
            std::ptr::copy_nonoverlapping(room.add(at), out.as_mut_ptr().add(len), n);
            out.set_len(len + n);
        }
    }

    #[inline]
    fn take(&self) -> Option<u32> {
        self.take_block()
    }

    fn give(&self, b: u32) {
        let w = (b as usize - 1) / 64;
        self.taken(w).fetch_and(!(1 << ((b - 1) % 64)), SeqCst);
        self.free_hint().fetch_min(w as u32, SeqCst);
    }
}

/// Take the next block of `size` thread numbers from `first` (up to
/// `end`, then from `first` again) for this process: its first number.
pub fn take_tid_block(first: i32, end: i32, size: i32) -> i32 {
    let s = store();
    let next: &AtomicU32 = s.at(TID_NEXT_AT);
    let mut cur = next.load(SeqCst);
    let n = loop {
        let n = cur as i32;
        let n = if (first..=end - size).contains(&n) { n } else { first };
        let after = if n + size >= end { first } else { n + size };
        match next.compare_exchange(cur, after as u32, SeqCst, SeqCst) {
            Ok(_) => break n,
            Err(now) => cur = now,
        }
    };
    let block = ((n - first) / size) as usize;
    if block < TID_BLOCKS {
        let owner: &AtomicU32 = s.at(TID_OWNERS_AT + block * 4);
        owner.store(crate::host::pid().get() as u32, SeqCst);
    }
    n
}

/// The process that took thread-number block `block` last (0: none).
pub fn tid_block_owner(block: usize) -> i32 {
    let s = store();
    if block >= TID_BLOCKS {
        return 0;
    }
    let owner: &AtomicU32 = s.at(TID_OWNERS_AT + block * 4);
    owner.load(SeqCst) as i32
}

/// A word of shared memory.
pub type Word = AtomicU64;

/// Host pid `pid`'s signal mailbox (its words after its owner's), if it
/// has one. Async-signal-safe once the store is mapped ([`init`]).
pub fn mailbox(pid: HostPid) -> Option<&'static [AtomicU64]> {
    mailbox_in(mapped()?, pid, false)
}

/// [`mailbox`], given one now if it has none (a sender's). Not in a
/// signal handler: it can map the store, and ends the process if every
/// mailbox is taken.
pub fn mailbox_or_make(pid: HostPid) -> Option<&'static [AtomicU64]> {
    mailbox_in(store(), pid, true)
}

fn mailbox_in(s: &'static Store, pid: HostPid, make: bool) -> Option<&'static [AtomicU64]> {
    let e = s.entry(pid)?;
    let words = |i: u32| -> &'static [AtomicU64] {
        let at = MAILBOXES_AT + (i as usize - 1) * MAILBOX_WORDS * 8;
        // SAFETY: [shared] mailbox `i`'s words, inside the mapping, kept for
        // the process's life; atomics only.
        unsafe { std::slice::from_raw_parts((s.base + at) as *const AtomicU64, MAILBOX_WORDS) }
    };
    let i = e.mailbox.load(SeqCst);
    if i != 0 {
        return Some(&words(i)[1..]);
    }
    if !make {
        return None;
    }
    for round in 0..2 {
        if let Some(i) = s.take_mailbox() {
            words(i)[0].store(pid.get() as u64, SeqCst);
            return match e.mailbox.compare_exchange(0, i, SeqCst, SeqCst) {
                Ok(_) => Some(&words(i)[1..]),
                Err(theirs) => {
                    // Another sender gave it one first.
                    s.give_back_mailbox(i, words(i));
                    Some(&words(theirs)[1..])
                }
            };
        }
        if round == 0 {
            // None free: those of processes gone are taken back.
            for i in 1..=MAILBOXES as u32 {
                let owner = HostPid::new(words(i)[0].load(SeqCst) as i32);
                if let Some(o) = owner.filter(|&o| !crate::host::probe(o).exists()) {
                    forget_mailbox(o);
                }
            }
        }
    }
    fatal(format_args!("the signal mailboxes are full ({MAILBOXES} processes have one)"))
}

/// The three shared words of the cell tagged `tag` (not 0): the one
/// tagged so, or with `make` a free one, zeroed, tagged now (`None` if
/// none is free).
pub fn cell(tag: u64, make: bool) -> Option<&'static [Word; 3]> {
    let s = store();
    let tag = tag | 1;
    let at = |i: usize| -> &'static [Word; 4] { s.at(CELLS_AT + i * 32) };
    if let Some(i) = (0..CELLS).find(|&i| at(i)[0].load(SeqCst) == tag) {
        return Some(at(i)[1..].try_into().unwrap());
    }
    if !make {
        return None;
    }
    for i in 0..CELLS {
        let c = at(i);
        if c[0].load(SeqCst) == 0 && c[0].compare_exchange(0, u64::MAX, SeqCst, SeqCst).is_ok() {
            for w in &c[1..] {
                w.store(0, SeqCst);
            }
            c[0].store(tag, SeqCst);
            return Some(c[1..].try_into().unwrap());
        }
    }
    None
}

/// The cell tagged `tag` is free again.
pub fn free_cell(tag: u64) {
    let s = store();
    for i in 0..CELLS {
        let c: &[Word; 4] = s.at(CELLS_AT + i * 32);
        let _ = c[0].compare_exchange(tag | 1, 0, SeqCst, SeqCst);
    }
}

/// The page tagged `tag` (not 0), or with `make` (`Some(owner)`) a new
/// one, zeroed, kept for host process `owner` until [`free_page_if`] frees
/// it or until `owner` is gone (`None`: none so tagged, or the process it
/// was kept for gone, whatever process has its pid now). One there already
/// is kept for `owner` from then on.
///
/// A page's tag and owner change, and a page is freed, only under the
/// pages' lock: a process making a page again (a tracee's mailbox, under a
/// pid that names another process now) and one finding it left by a
/// process gone never both have it, nor two tags one page.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn page(tag: u64, make: Option<i32>) -> Option<&'static [Word; PAGE_WORDS]> {
    match make {
        // None in use: no table to look through.
        None if count(Count::Pages).load(SeqCst) == 0 => None,
        None => tagged_page(tag),
        Some(owner) => make_page(tag, owner, |_| ()),
    }
}

/// [`page`] `tag` made for host process `owner`, and `init` run on its
/// words under the pages' lock: no process that looks for the page then
/// finds it as it was before `init`, which a free decided by its words
/// ([`free_page_if`]) then sees whole.
pub fn page_made(
    tag: u64,
    owner: i32,
    init: impl FnOnce(&'static [Word; PAGE_WORDS]),
) -> Option<&'static [Word; PAGE_WORDS]> {
    make_page(tag, owner, init)
}

/// Page `i` of the shared pages: its tag, the host pid it is kept for and
/// that process's start time.
fn page_tags(s: &'static Store, i: usize) -> &'static [Word; 3] {
    s.at(PAGE_TAGS_AT + i * PAGE_TAG)
}

/// Page `i` of the shared pages: its words.
fn page_words(s: &'static Store, i: usize) -> &'static [Word; PAGE_WORDS] {
    s.at(PAGES_AT + i * PAGE_WORDS * 8)
}

/// The tag of a page being made over to another tag, under the pages'
/// lock: none looks for it.
const PAGE_BUSY: u64 = u64::MAX;

/// The shared page tagged `tag`, if one is.
fn find_page(s: &'static Store, tag: u64) -> Option<usize> {
    (0..PAGES).find(|&i| page_tags(s, i)[0].load(SeqCst) == tag)
}

/// Whether the process shared page `i` is kept for is there: its pid's
/// process started when it did. One there whose start time the host does
/// not tell now (a process being made or ending, on a loaded host) is
/// taken to be it: a page a live process uses is never freed under it.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn page_kept(s: &'static Store, i: usize) -> bool {
    let [_, owner, start] = page_tags(s, i);
    HostPid::new(owner.load(SeqCst) as i32).is_some_and(|o| match crate::procreg::start_time(o) {
        Some(t) => t == start.load(SeqCst),
        None => crate::host::probe(o).exists(),
    })
}

/// [`page`] `tag`, with some in use.
#[inline(never)]
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn tagged_page(tag: u64) -> Option<&'static [Word; PAGE_WORDS]> {
    let s = store();
    let i = find_page(s, tag)?;
    if page_kept(s, i) {
        return Some(page_words(s, i));
    }
    // Left by a process that is gone: freed, if it is so still under the
    // lock (not made again for a live one meanwhile, nor freed).
    let _held = hold(s.at(PAGES_LOCK_AT));
    if page_tags(s, i)[0].load(SeqCst) != tag {
        return find_page(s, tag).filter(|&j| page_kept(s, j)).map(|j| page_words(s, j));
    }
    if page_kept(s, i) {
        return Some(page_words(s, i));
    }
    page_tags(s, i)[0].store(0, SeqCst);
    count(Count::Pages).fetch_sub(1, SeqCst);
    None
}

/// [`page`] `tag`, made for host process `owner` if there is none, and
/// `init` run on it, under the pages' lock.
#[inline(never)]
fn make_page(
    tag: u64,
    owner: i32,
    init: impl FnOnce(&'static [Word; PAGE_WORDS]),
) -> Option<&'static [Word; PAGE_WORDS]> {
    let s = store();
    let tags = |i: usize| page_tags(s, i);
    let words = |i: usize| page_words(s, i);
    let kept = |i: usize| page_kept(s, i);
    let start = crate::procreg::start_time(HostPid::new(owner)?)?;
    let keep_for = |i: usize| {
        tags(i)[1].store(owner as u64, SeqCst);
        tags(i)[2].store(start, SeqCst);
    };
    let _held = hold(s.at(PAGES_LOCK_AT));
    let i = match find_page(s, tag) {
        Some(i) => {
            if !kept(i) {
                // Its tag aside while it is emptied and kept for `owner`:
                // one looking for it meanwhile finds none.
                tags(i)[0].store(PAGE_BUSY, SeqCst);
                for w in words(i) {
                    w.store(0, SeqCst);
                }
                keep_for(i);
                tags(i)[0].store(tag, SeqCst);
            } else {
                keep_for(i);
            }
            i
        }
        None => {
            // Free first, then those of processes gone.
            let Some(i) = (0..PAGES)
                .find(|&i| tags(i)[0].load(SeqCst) == 0)
                .or_else(|| (0..PAGES).find(|&i| tags(i)[0].load(SeqCst) != PAGE_BUSY && !kept(i)))
            else {
                fatal(format_args!("the shared pages are full ({PAGES} are kept)"))
            };
            let seen = tags(i)[0].swap(PAGE_BUSY, SeqCst);
            for w in words(i) {
                w.store(0, SeqCst);
            }
            keep_for(i);
            // A free one counted before it is tagged: the count is never
            // short of the pages in use.
            if seen == 0 {
                count(Count::Pages).fetch_add(1, SeqCst);
            }
            tags(i)[0].store(tag, SeqCst);
            i
        }
    };
    init(words(i));
    Some(words(i))
}

/// The page tagged `tag` is free again if `free` says so of the process
/// it is kept for (its host pid and start time) and its words, under the
/// pages' lock: a process freeing what it last saw as its own page never
/// frees it once another made it again.
pub fn free_page_if(tag: u64, free: impl Fn(i32, u64, &'static [Word; PAGE_WORDS]) -> bool) {
    let s = store();
    let _held = hold(s.at(PAGES_LOCK_AT));
    for i in 0..PAGES {
        let [t, owner, start] = page_tags(s, i);
        if t.load(SeqCst) == tag
            && free(owner.load(SeqCst) as i32, start.load(SeqCst), page_words(s, i))
        {
            t.store(0, SeqCst);
            count(Count::Pages).fetch_sub(1, SeqCst);
        }
    }
}

/// Host pid `pid`'s mailbox goes (its record went, or its process).
pub fn forget_mailbox(pid: HostPid) {
    let s = store();
    let Some(e) = s.entry(pid) else { return };
    let i = e.mailbox.swap(0, SeqCst);
    if i != 0 {
        let at = MAILBOXES_AT + (i as usize - 1) * MAILBOX_WORDS * 8;
        // SAFETY: [shared] as in [`mailbox`].
        let w =
            unsafe { std::slice::from_raw_parts((s.base + at) as *const AtomicU64, MAILBOX_WORDS) };
        s.give_back_mailbox(i, w);
    }
}

impl Store {
    fn take_mailbox(&self) -> Option<u32> {
        for w in 0..MAILBOXES / 64 {
            let word: &AtomicU64 = self.at(MAILBOX_TAKEN_AT + w * 8);
            let mut cur = word.load(SeqCst);
            while cur != u64::MAX {
                let bit = (!cur).trailing_zeros();
                match word.compare_exchange(cur, cur | 1 << bit, SeqCst, SeqCst) {
                    Ok(_) => return Some((w * 64) as u32 + bit + 1),
                    Err(now) => cur = now,
                }
            }
        }
        None
    }

    /// Mailbox `i` (its words `w`), emptied, is free again.
    fn give_back_mailbox(&self, i: u32, w: &[AtomicU64]) {
        for x in w {
            x.store(0, SeqCst);
        }
        let b = i as usize - 1;
        let word: &AtomicU64 = self.at(MAILBOX_TAKEN_AT + b / 64 * 8);
        word.fetch_and(!(1 << (b % 64)), SeqCst);
    }
}

/// The record bytes of host pid `pid`, if it has a record.
pub fn get(pid: HostPid) -> Option<Vec<u8>> {
    get_of(Kind::Record, pid)
}

/// What host pid `pid`'s entry of `kind` holds, if anything.
pub fn get_of(kind: Kind, pid: HostPid) -> Option<Vec<u8>> {
    let s = store();
    let e = s.entry_of(kind, pid)?;
    read_entry(kind, pid, e, |head, len| if head == 0 { None } else { s.read_chain(head, len) })
}

/// The first `n` bytes of host pid `pid`'s record of `kind` (all of it,
/// if shorter), as [`get_of`] reads the whole: none of the rest is copied.
pub fn get_head_of(kind: Kind, pid: HostPid, n: usize) -> Option<Vec<u8>> {
    let s = store();
    let e = s.entry_of(kind, pid)?;
    read_entry(
        kind,
        pid,
        e,
        |head, len| {
            if head == 0 { None } else { s.read_chain(head, len.min(n)) }
        },
    )
}

/// What `read` makes of entry `e` (host pid `pid`'s of `kind`) from its
/// first block and length, read at a moment no writer changed them: a
/// read that began and ended on one even sequence number. A writer in
/// [`replace`] (an odd one) is waited for, not taken for no record: on a
/// busy host it can be kept from running there a long while. One that
/// died there has the sequence put right ([`writer_awaited`]).
fn read_entry<T>(
    kind: Kind,
    pid: HostPid,
    e: &'static Entry,
    read: impl FnMut(u32, usize) -> T,
) -> T {
    chain::read_entry(&e.words(), read, |round, seq| {
        if round >= 16 {
            if !seq.is_multiple_of(2) {
                writer_awaited(kind, pid, e, seq);
            }
            std::thread::yield_now();
        }
    })
}

/// Entry `e` (host pid `pid`'s of `kind`) was seen in a write, its
/// sequence `seq` odd: wait for the writer, a while at most, to look
/// again. A record is written under its lock, whose holder is waited for;
/// another entry by its process (or its parent, for a child that waits
/// to go on). A writer that died in its write left the sequence odd: put
/// right under the lock, taken over, or once the process is gone.
fn writer_awaited(kind: Kind, pid: HostPid, e: &'static Entry, seq: u32) {
    let live = |p: u32| {
        HostPid::new(p as i32).and_then(crate::procreg::host_info).is_some_and(|(_, _, z)| !z)
    };
    let _busy = Busy::new();
    if kind == Kind::Record {
        let seen = e.lock.load(SeqCst);
        if seen != 0 && live(seen & !WAITED) {
            wait_for_lock(&e.lock, seen);
        } else {
            let (_held, _) = hold_word(&e.lock);
            let _ = e.seq.compare_exchange(seq, seq.wrapping_add(1), SeqCst, SeqCst);
        }
    } else if live(pid.get() as u32) {
        wait(&e.seq, seq, 10_000_000);
    } else {
        let _ = e.seq.compare_exchange(seq, seq.wrapping_add(1), SeqCst, SeqCst);
    }
}

/// The first `N` bytes of host pid `pid`'s record (`N` at most a block's
/// room), read as [`get`] reads it but with nothing of the heap: `None`
/// if it has no record or a shorter one. In the fork section: a fork
/// child reads its own as it ends.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn record_head<const N: usize>(pid: HostPid) -> Option<[u8; N]> {
    const { assert!(N <= ROOM) };
    let s = store();
    let e = s.entry_of(Kind::Record, pid)?;
    read_entry(Kind::Record, pid, e, |head, len| {
        let whole = head != 0 && head as usize <= BLOCKS && len >= N;
        whole.then(|| {
            let mut out = [0u8; N];
            let (_, room) = s.block(head);
            // SAFETY: [shared] `N` bytes of a block's room, at most `ROOM`.
            unsafe { std::ptr::copy_nonoverlapping(room, out.as_mut_ptr(), N) };
            out
        })
    })
}

/// The first bytes of host pid `pid`'s record, as many as `out` holds (at
/// most a block's room) or the record has, read as [`get`] reads it but
/// with nothing of the heap: how many, `None` if it has no record.
pub fn record_start(pid: HostPid, out: &mut [u8]) -> Option<usize> {
    let s = store();
    let e = s.entry_of(Kind::Record, pid)?;
    read_entry(Kind::Record, pid, e, |head, len| {
        let n = len.min(out.len()).min(ROOM);
        let there = head != 0 && head as usize <= BLOCKS;
        if there {
            let (_, room) = s.block(head);
            // SAFETY: [shared] `n` bytes of a block's room, at most `ROOM`,
            // into `out`, which holds at least `n`.
            unsafe { std::ptr::copy_nonoverlapping(room, out.as_mut_ptr(), n) };
        }
        there.then_some(n)
    })
}

/// Whether host pid `pid` has a record (is one of fwe's processes).
/// Async-signal-safe once the store is mapped (false before).
pub fn recorded(pid: HostPid) -> bool {
    mapped().and_then(|s| s.entry(pid)).is_some_and(|e| e.head.load(SeqCst) != 0)
}

/// Which version of host pid `pid`'s record there is: it changes with
/// every write ([`put`], [`remove`]).
pub fn version(pid: HostPid) -> Option<u32> {
    Some(store().entry(pid)?.seq.load(SeqCst))
}

/// The locks of fwe's shared memory (every process's) this process's
/// threads hold or are taking ([`Holding`]).
static HOLDING: AtomicU32 = AtomicU32::new(0);

/// A guest's `SIGKILL` came while the process held a lock of shared memory
/// ([`kill_holding_nothing`]): it ends as the last is let go.
static KILL_DEFERRED: AtomicBool = AtomicBool::new(false);

/// In the handler of a guest's `SIGKILL` (relayed, [`crate::host::KILL_RELAY`])
/// that comes before the program runs, or once the process hands itself
/// over to a fresh fwe: end the process with the host's `SIGKILL` now if
/// it holds no lock of shared memory, else as it lets the last go, as
/// Linux acts on `SIGKILL` only on a task's way back to user mode, never
/// with a kernel lock held. A process killed holding one would leave the
/// change it made half made, and the lock to whoever looks while it is a
/// zombie or gone: one whose pid another process took first holds it for
/// good. The mark is set, and a thread holding none kept from taking one
/// (as a stop keeps it), before the count is read, as a lock let go
/// lowers the count before it reads the mark: one of the two ends the
/// process. Async-signal-safe.
pub fn kill_holding_nothing() {
    KILL_DEFERRED.store(true, SeqCst);
    STOPPING.fetch_add(1, SeqCst);
    if HOLDING.load(SeqCst) == 0 {
        crate::host::kill_self(libc::SIGKILL);
    }
}

/// The host thread of this process that ends it, 0 for none yet
/// ([`end_alone`]).
static ENDING: AtomicU64 = AtomicU64::new(0);

/// This thread ends the process (`exit_group`, the last thread's `exit`, a
/// signal's default action, a fault): the first to come does, and one that
/// comes after waits for good, as the process ends with it. Linux ends a
/// process once, whichever of its threads ends it first; two at once here
/// would each release the robust futexes, write the accounting record and
/// tell the parent. A thread that comes after holds no lock of shared
/// memory (each comes from a point that holds none), so the one that ends
/// the process never waits for it ([`end_holding_nothing`];
/// verify/tla/ProcessEnd.tla, `EndAlone`).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn end_alone() {
    // (Named by its host thread: no thread-local written, a page a fork
    // child that ends at once would copy.)
    let me = crate::host::sys::pthread_self() as u64;
    let ender = match ENDING.compare_exchange(0, me, SeqCst, SeqCst) {
        Ok(_) => return,
        Err(ender) if ender == me => return,
        Err(ender) => ender,
    };
    loop {
        wait64(&ENDING, ender, 1_000_000_000);
    }
}

/// The process ends now, its end's work done ([`crate::procreg::exiting`]):
/// once no thread but this one holds a lock of shared memory, as Linux ends
/// a process's threads only on their way back to user mode, never with a
/// kernel lock held. From now on, a thread that holds none waits for good
/// before it takes one, as in a stop ([`stop_holding_nothing`]); one that
/// holds one goes on to let it go ([`Holding::enter`] looks at the mark
/// again once counted: verify/tla/ProcessEnd.tla, `Recheck`). The
/// caller's own (a fork child's that ends at once, which its parent's
/// thread held as it forked) are not waited for.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn end_holding_nothing() {
    let own = DEPTH.with(|d| d.get());
    STOPPING.fetch_add(1, SeqCst);
    loop {
        let held = HOLDING.load(SeqCst);
        if held <= own {
            return;
        }
        wait(&HOLDING, held, 10_000_000);
    }
}

/// The threads of this process stopping it ([`stop_holding_nothing`]):
/// while there are any, a thread that holds no lock of shared memory waits
/// before it takes one.
static STOPPING: AtomicU32 = AtomicU32::new(0);

thread_local! {
    /// The [`Holding`]s of this thread.
    static DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// A lock of fwe's shared memory this thread holds or is taking, counted
/// so that the process stops holding none ([`stop_holding_nothing`]): as
/// Linux stops a task only on its way back to user mode, never with a
/// kernel lock held, which would leave every other process that needs it
/// waiting until the stopped one is continued.
#[must_use = "dropped at once, it lets go at once"]
pub(crate) struct Holding(());

impl Holding {
    /// One more lock this thread holds or takes: while the process stops,
    /// a thread that holds none waits until it is continued first (one that
    /// holds one goes on, to let it go).
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub(crate) fn enter() -> Holding {
        let outer = DEPTH.with(|d| d.get()) == 0;
        loop {
            if outer {
                loop {
                    let s = STOPPING.load(SeqCst);
                    if s == 0 {
                        break;
                    }
                    wait(&STOPPING, s, 10_000_000);
                }
            }
            HOLDING.fetch_add(1, SeqCst);
            // A stop that began meanwhile goes first.
            if outer && STOPPING.load(SeqCst) != 0 {
                leave();
                continue;
            }
            DEPTH.with(|d| d.set(d.get() + 1));
            return Holding(());
        }
    }
}

impl Drop for Holding {
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    fn drop(&mut self) {
        DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
        leave();
    }
}

/// One lock fewer held or being taken: a stop waiting for none is woken.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn leave() {
    if HOLDING.fetch_sub(1, SeqCst) == 1 {
        // The last let go: a guest's `SIGKILL` that came meanwhile acts now.
        if KILL_DEFERRED.load(SeqCst) {
            crate::host::kill_self(libc::SIGKILL);
        }
        if STOPPING.load(SeqCst) != 0 {
            wake(&HOLDING);
        }
    }
}

/// Stop this process with `stop` (the host's stop signal raised), from a
/// thread that holds no lock of shared memory, once no other thread holds
/// one: until it is continued and `stop` returns, a thread that holds none
/// waits before taking one, and one that holds one goes on to let it go.
pub fn stop_holding_nothing(stop: impl FnOnce()) {
    debug_assert_eq!(DEPTH.with(|d| d.get()), 0, "a stop with a shared lock held");
    STOPPING.fetch_add(1, SeqCst);
    loop {
        let held = HOLDING.load(SeqCst);
        if held == 0 {
            break;
        }
        wait(&HOLDING, held, 10_000_000);
    }
    stop();
    if STOPPING.fetch_sub(1, SeqCst) == 1 {
        wake(&STOPPING);
    }
}

/// In a fork child: the locks held are the forking thread's alone (the
/// others' threads are not the child's), and nothing stops it.
pub(crate) fn forked_child_holds() {
    HOLDING.store(DEPTH.with(|d| d.get()), SeqCst);
    // A kill of the parent's is the parent's, and so is its end.
    KILL_DEFERRED.store(false, SeqCst);
    STOPPING.store(0, SeqCst);
    ENDING.store(0, SeqCst);
}

/// A held record lock ([`lock`]), let go when dropped.
#[must_use = "dropped at once, it lets go at once"]
pub struct Held {
    word: &'static AtomicU32,
    _holding: Holding,
}

impl Drop for Held {
    fn drop(&mut self) {
        // Woken only if waited for: a wake is a host call.
        if self.word.swap(0, SeqCst) & WAITED != 0 {
            wake(self.word);
        }
    }
}

/// The bit of a lock word ([`hold_word`]) that says a process waits for
/// it, or for its holder to let it go ([`writer_awaited`]): set before
/// the wait, so the holder wakes it as it lets go. The rest of the word is
/// the holder's pid, which no pid reaches.
const WAITED: u32 = 1 << 31;

/// Mark lock `word`, which holds `seen`, waited for, and wait while it
/// says so: until its holder lets it go, 10 ms at most (to look at the
/// holder again). Not at all if the word changed meanwhile.
fn wait_for_lock(word: &AtomicU32, seen: u32) {
    let marked = seen | WAITED;
    if seen & WAITED == 0 && word.compare_exchange(seen, marked, SeqCst, SeqCst).is_err() {
        return;
    }
    wait(word, marked, 10_000_000);
}

/// Hold host pid `pid`'s record lock while the result lives.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn lock(pid: HostPid) -> Option<Held> {
    Some(hold(&store().entry(pid)?.lock))
}

/// Hold the lock `word` (its holder's host pid, 0: free) while the result
/// lives. A lock its holder left as it died is taken over.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn hold(word: &'static AtomicU32) -> Held {
    hold_word(word).0
}

/// Hold the lock `word` of shared memory of fwe's (its holder's host pid,
/// 0: free, with [`WAITED`] set while another waits) while the result
/// lives, and whether it was taken over from a holder that died holding
/// it (which might have left a change half made).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub(crate) fn hold_word(word: &'static AtomicU32) -> (Held, bool) {
    let me = crate::host::pid().get() as u32;
    // Once it has waited, it takes the lock marked waited for: others
    // that waited with it might wait still, and its letting go wakes them.
    let mut taken = me;
    loop {
        let holding = Holding::enter();
        crate::inject::point();
        match word.compare_exchange(0, taken, SeqCst, SeqCst) {
            Ok(_) => return (Held { word, _holding: holding }, false),
            Err(seen) => {
                let holder = seen & !WAITED;
                // Gone, or a zombie (it died holding the lock): taken over,
                // with its mark (its waiters wait still). So is one this
                // process's pid names while none of its threads holds or
                // takes a lock but this one: an earlier process of its pid
                // died holding it.
                let live = if holder == me {
                    HOLDING.load(SeqCst) > 1
                } else {
                    HostPid::new(holder as i32)
                        .and_then(crate::procreg::host_info)
                        .is_some_and(|(_, _, z)| !z)
                };
                if !live
                    && word.compare_exchange(seen, me | (seen & WAITED), SeqCst, SeqCst).is_ok()
                {
                    return (Held { word, _holding: holding }, true);
                }
                // Not counted while it waits (a stop of this process need
                // not wait for another's lock). Woken as it is let go; a
                // while at most, to look at the holder again.
                drop(holding);
                let _busy = Busy::new();
                wait_for_lock(word, seen);
                taken = me | WAITED;
            }
        }
    }
}

/// Write `bytes` as host pid `pid`'s record, under its lock (`_held`).
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn put(_held: &Held, pid: HostPid, bytes: &[u8]) {
    let s = store();
    let Some(e) = s.entry(pid) else { return };
    let head = s.write_chain(bytes);
    let (old, old_len) = replace(e, head, bytes.len() as u32);
    s.used(pid.get() as usize / 64).fetch_or(1 << (pid.get() as usize % 64), SeqCst);
    s.unwritten(pid.get() as usize / 64).fetch_and(!(1 << (pid.get() as usize % 64)), SeqCst);
    s.free_chain(old, old_len as usize);
}

/// Host pid `pid`, just forked, writes its record itself as it starts:
/// until it has, every process's listing ([`pids`]) has it, and a read of
/// it waits ([`crate::procreg::read`]), as on Linux a child is there once
/// `fork` returns.
pub fn mark_unwritten(pid: HostPid) {
    if (1..PIDS as i32).contains(&pid.get()) {
        store().unwritten(pid.get() as usize / 64).fetch_or(1 << (pid.get() as usize % 64), SeqCst);
    }
}

/// Whether host pid `pid` is to write its record and has not yet.
pub fn unwritten(pid: HostPid) -> bool {
    (1..PIDS as i32).contains(&pid.get())
        && store().unwritten(pid.get() as usize / 64).load(SeqCst)
            & (1 << (pid.get() as usize % 64))
            != 0
}

/// Host pid `pid` will write no record (it is gone).
pub fn forget_unwritten(pid: HostPid) {
    if (1..PIDS as i32).contains(&pid.get()) {
        store()
            .unwritten(pid.get() as usize / 64)
            .fetch_and(!(1 << (pid.get() as usize % 64)), SeqCst);
    }
}

/// Forget host pid `pid`'s record, under its lock (`_held`), and every
/// other entry of the process (its thread list, mappings, view...): it is
/// gone, and they would hold their blocks until another process had its
/// pid.
pub fn remove(_held: &Held, pid: HostPid) {
    let s = store();
    let Some(e) = s.entry(pid) else { return };
    let (old, old_len) = replace(e, 0, 0);
    s.used(pid.get() as usize / 64).fetch_and(!(1 << (pid.get() as usize % 64)), SeqCst);
    s.free_chain(old, old_len as usize);
    if let Some(words) = tasks_words(pid) {
        for w in words {
            w.store(0, SeqCst);
        }
    }
    for kind in Kind::OWN {
        if let Some(e) = s.entry_of(kind, pid) {
            let (old, old_len) = replace(e, 0, 0);
            s.free_chain(old, old_len as usize);
        }
    }
}

/// Write `bytes` as this process's entry of `kind` (one it alone writes,
/// its threads taking turns): `None` for none.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn put_own(kind: Kind, bytes: Option<&[u8]>) {
    put_of(kind, crate::host::pid(), bytes);
}

/// In a parent, its child `pid`: its entry of `kind` holds `bytes`.
/// Written while the child waits to go on (so writing nothing itself), or
/// for an entry the child writes only under a lock the parent holds.
pub fn put_for(kind: Kind, pid: HostPid, bytes: &[u8]) {
    put_of(kind, pid, Some(bytes));
}

/// In a parent, its child `pid`, just forked and waiting to go on: its
/// entry of `kind` holds nothing.
pub fn clear_for(kind: Kind, pid: HostPid) {
    put_of(kind, pid, None);
}

#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn put_of(kind: Kind, pid: HostPid, bytes: Option<&[u8]>) {
    let s = store();
    let Some(e) = s.entry_of(kind, pid) else { return };
    // (None where there is none already writes nothing.)
    if bytes.is_none() && e.head.load(SeqCst) == 0 {
        return;
    }
    let (head, len) = match bytes {
        Some(b) => (s.write_chain(b), b.len() as u32),
        None => (0, 0),
    };
    let (old, old_len) = replace(e, head, len);
    s.free_chain(old, old_len as usize);
}

/// Make the chain from `head` of `len` bytes entry `e`'s record, under its
/// lock: the old chain and its length. The sequence number is set, not
/// counted on, so one left odd by a writer that died between its two
/// changes is put right. Counted as a lock held ([`Holding`]): readers
/// wait while it is odd. In the fork section: a fork child writes its
/// record with it, and how it ended.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
fn replace(e: &Entry, head: u32, len: u32) -> (u32, u32) {
    let _holding = Holding::enter();
    chain::replace(&e.words(), head, len, crate::inject::point)
}

/// The store as it stands, for a test's report of a hang or failure
/// (`fwe --probe records`): each pid's record and entries (a write under
/// way shows its odd sequence), the lock holders, its busy mark, go word
/// and whether it is to write its own record, and the ended accounts and
/// area locks held. Read without taking any lock.
pub fn describe() -> String {
    use std::fmt::Write;
    let s = store();
    let mut out = String::new();
    for pid in pids() {
        let Some(e) = s.entry(pid) else { continue };
        let _ = write!(
            out,
            "pid {}: record seq {} len {} lock {}{} end {:#x} mailbox {}",
            pid.get(),
            e.seq.load(SeqCst),
            e.len.load(SeqCst),
            e.lock.load(SeqCst) & !WAITED,
            if e.lock.load(SeqCst) & WAITED != 0 { " (waited for)" } else { "" },
            e.end.load(SeqCst),
            e.mailbox.load(SeqCst)
        );
        for kind in Kind::OWN {
            if let Some(k) = s.entry_of(kind, pid) {
                let seq = k.seq.load(SeqCst);
                if seq != 0 || k.len.load(SeqCst) != 0 {
                    let _ = write!(out, "; {kind:?} seq {seq} len {}", k.len.load(SeqCst));
                }
            }
        }
        if let Some(b) = busy_word(pid) {
            let _ = write!(out, "; busy {:#x}", b.load(SeqCst));
        }
        if let Some(g) = go_word(pid) {
            let _ = write!(out, "; go {:#x}", g.load(SeqCst));
        }
        if unwritten(pid) {
            out.push_str("; unwritten");
        }
        out.push('\n');
    }
    for i in 0..AREAS {
        let holder = s.at::<AtomicU32>(AREA_LOCKS_AT + i * 64).load(SeqCst);
        if holder != 0 {
            let _ = writeln!(out, "area lock {i} held by {holder}");
        }
    }
    let kept = s.ended_kept().load(SeqCst);
    let mut busy = 0;
    for i in 0..ENDED {
        if matches!(st(s.ended(i).state.load(SeqCst)), FILLING | TAKING) {
            busy += 1;
        }
    }
    let _ = writeln!(out, "ended accounts kept {kept}, being filled or taken {busy}");
    out
}

/// Every host pid with a record, or to write one ([`mark_unwritten`]).
pub fn pids() -> Vec<HostPid> {
    let s = store();
    let mut out = Vec::new();
    for w in 0..PIDS / 64 {
        let mut bits = s.used(w).load(SeqCst) | s.unwritten(w).load(SeqCst);
        while bits != 0 {
            let b = bits.trailing_zeros();
            out.extend(HostPid::new((w * 64) as i32 + b as i32));
            bits &= bits - 1;
        }
    }
    out
}

/// Record that host process `pid` ends of a signal, with Linux wait status
/// `status`.
pub fn set_end(pid: HostPid, status: i32) {
    if let Some(e) = store().entry(pid) {
        e.end.store((status as u32 & !END_SET) | END_SET, SeqCst);
    }
}

/// The status [`set_end`] recorded for host pid `pid`. Async-signal-safe
/// once the store is mapped ([`init`]).
pub fn end_status(pid: HostPid) -> Option<i32> {
    let s = mapped()?;
    let v = s.entry(pid)?.end.load(SeqCst);
    (v & END_SET != 0).then_some((v & !END_SET) as i32)
}

/// Forget the status [`set_end`] recorded for host pid `pid`.
pub fn forget_end(pid: HostPid) {
    if let Some(e) = store().entry(pid) {
        e.end.store(0, SeqCst);
    }
}

/// Keep an ended account of host process `pid` that started at `start`,
/// in place of one kept of it already.
pub fn put_ended(pid: HostPid, start: u64, bytes: &[u8]) {
    let s = store();
    take_ended(pid, start);
    let head = s.write_chain(bytes);
    for i in 0..ENDED {
        let slot = s.ended(i);
        let mut cur = slot.state.load(SeqCst);
        // One a process killed as it filled or took it left: free again
        // (its account's blocks, which it might not have named, are lost).
        if matches!(st(cur), FILLING | TAKING)
            && writer_gone(cur)
            && slot.state.compare_exchange(cur, next(cur, FREE), SeqCst, SeqCst).is_ok()
        {
            s.ended_kept().fetch_sub(1, SeqCst);
            cur = next(cur, FREE);
        }
        if st(cur) != FREE {
            continue;
        }
        s.ended_kept().fetch_add(1, SeqCst);
        if slot.state.compare_exchange(cur, next(cur, FILLING), SeqCst, SeqCst).is_err() {
            s.ended_kept().fetch_sub(1, SeqCst);
            continue;
        }
        slot.pid.store(pid.get() as u32, SeqCst);
        slot.start.store(start, SeqCst);
        slot.head.store(head, SeqCst);
        slot.len.store(bytes.len() as u32, SeqCst);
        slot.state.store(next(cur, FULL), SeqCst);
        return;
    }
    fatal(format_args!("the table of ended processes is full ({ENDED} not reaped)"));
}

/// The ended accounts kept of processes whose host pid `wanted` picks.
pub fn ended(wanted: impl Fn(HostPid) -> bool) -> Vec<Vec<u8>> {
    let s = store();
    let mut out = Vec::new();
    if s.ended_kept().load(SeqCst) == 0 {
        return out;
    }
    for i in 0..ENDED {
        let slot = s.ended(i);
        let cur = slot.state.load(SeqCst);
        if st(cur) != FULL || !HostPid::new(slot.pid.load(SeqCst) as i32).is_some_and(&wanted) {
            continue;
        }
        let (head, len) = (slot.head.load(SeqCst), slot.len.load(SeqCst) as usize);
        let bytes = s.read_chain(head, len);
        // Still the account it was as it was read.
        if slot.state.load(SeqCst) == cur
            && let Some(bytes) = bytes
        {
            out.push(bytes);
        }
    }
    out
}

/// Take the ended account of host process `pid` that started at `start`:
/// whether this caller took it (one caller does).
pub fn take_ended(pid: HostPid, start: u64) -> bool {
    let s = store();
    if s.ended_kept().load(SeqCst) == 0 {
        return false;
    }
    for i in 0..ENDED {
        let slot = s.ended(i);
        let cur = slot.state.load(SeqCst);
        if st(cur) != FULL
            || slot.pid.load(SeqCst) != pid.get() as u32
            || slot.start.load(SeqCst) != start
            || slot.state.compare_exchange(cur, next(cur, TAKING), SeqCst, SeqCst).is_err()
        {
            continue;
        }
        let (head, len) = (slot.head.load(SeqCst), slot.len.load(SeqCst) as usize);
        s.free_chain(head, len);
        slot.state.store(next(next(cur, TAKING), FREE), SeqCst);
        s.ended_kept().fetch_sub(1, SeqCst);
        return true;
    }
    false
}

/// Whether an ended account of host process `pid` that started at `start`
/// is kept.
pub fn has_ended(pid: HostPid, start: u64) -> bool {
    let s = store();
    s.ended_kept().load(SeqCst) != 0
        && (0..ENDED).any(|i| {
            let slot = s.ended(i);
            st(slot.state.load(SeqCst)) == FULL
                && slot.pid.load(SeqCst) == pid.get() as u32
                && slot.start.load(SeqCst) == start
        })
}

/// Wait while `word` is `value`, `timeout_ns` at most, for another process
/// to change it and [`wake`] it.
fn wait(word: &AtomicU32, value: u32, timeout_ns: u64) {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn __ulock_wait2(op: u32, a: *mut libc::c_void, v: u64, t: u64, v2: u64) -> i32;
        }
        // `UL_COMPARE_AND_WAIT_SHARED | ULF_NO_ERRNO`.
        // SAFETY: [shared] waits on a word of the shared mapping while it holds
        // `value`.
        unsafe {
            __ulock_wait2(3 | 0x0100_0000, word.as_ptr().cast(), value.into(), timeout_ns, 0)
        };
    }
    #[cfg(not(target_os = "macos"))]
    {
        let t = libc::timespec {
            tv_sec: (timeout_ns / 1_000_000_000) as libc::time_t,
            tv_nsec: (timeout_ns % 1_000_000_000) as libc::c_long,
        };
        // SAFETY: [shared] a futex wait on a word of the shared mapping.
        unsafe {
            libc::syscall(libc::SYS_futex, word.as_ptr(), libc::FUTEX_WAIT, value, &t);
        }
    }
}

/// [`wait`] on a 64-bit word: while its low half reads `value`'s (every
/// change of the words this waits on changes it).
fn wait64(word: &AtomicU64, value: u64, timeout_ns: u64) {
    // SAFETY: [shared] the word's low half, at its address (little-endian), an
    // atomic of its own size inside it.
    let low = unsafe { &*(word.as_ptr() as *const AtomicU32) };
    wait(low, value as u32, timeout_ns);
}

/// Wake whoever [`wait64`]s on `word`.
fn wake_all64(word: &AtomicU64) {
    // SAFETY: [shared] as in [`wait64`].
    let low = unsafe { &*(word.as_ptr() as *const AtomicU32) };
    wake(low);
}

/// Wake whoever [`wait`]s on `word`.
fn wake(word: &AtomicU32) {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn __ulock_wake(op: u32, a: *mut libc::c_void, v: u64) -> i32;
        }
        // `UL_COMPARE_AND_WAIT_SHARED | ULF_WAKE_ALL | ULF_NO_ERRNO`.
        // SAFETY: [shared] wakes waiters on a word of the shared mapping.
        unsafe { __ulock_wake(3 | 0x0000_0100 | 0x0100_0000, word.as_ptr().cast(), 0) };
    }
    #[cfg(not(target_os = "macos"))]
    {
        // SAFETY: [shared] a futex wake on a word of the shared mapping.
        unsafe { libc::syscall(libc::SYS_futex, word.as_ptr(), libc::FUTEX_WAKE, i32::MAX) };
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // tests sleep as they like
mod tests {
    use super::*;

    /// The process's end waits for another thread to let go of the lock
    /// of shared memory it holds; from then on a thread that holds none
    /// does not take one, and another thread that comes to its own end
    /// waits for this one's, whose own second look goes on at once.
    #[test]
    fn the_end_waits_for_held_locks_and_keeps_new_ones_out() {
        let name = "the_end_waits_for_held_locks_and_keeps_new_ones_out";
        if !crate::alone::in_own_process(module_path!(), name) {
            return;
        }
        use std::sync::Arc;
        use std::time::Duration;
        let let_go = Arc::new(AtomicBool::new(false));
        let (held, holds) = std::sync::mpsc::channel();
        let holder = {
            let let_go = let_go.clone();
            std::thread::spawn(move || {
                let h = Holding::enter();
                held.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(200));
                let_go.store(true, SeqCst);
                drop(h);
            })
        };
        holds.recv().unwrap();
        end_alone();
        end_holding_nothing();
        assert!(let_go.load(SeqCst), "the end came with another thread's lock held");
        holder.join().unwrap();
        let took = Arc::new(AtomicBool::new(false));
        {
            let took = took.clone();
            std::thread::spawn(move || {
                let _h = Holding::enter();
                took.store(true, SeqCst);
            });
        }
        let ended = Arc::new(AtomicBool::new(false));
        {
            let ended = ended.clone();
            std::thread::spawn(move || {
                end_alone();
                ended.store(true, SeqCst);
            });
        }
        std::thread::sleep(Duration::from_millis(300));
        assert!(!took.load(SeqCst), "a lock taken after the end");
        assert!(!ended.load(SeqCst), "a second end went on");
        end_alone();
    }

    /// A store another process is making is waited for until it has its
    /// size.
    #[test]
    fn fwes_work_begun_or_ended_between_two_looks_is_seen() {
        let w = AtomicU32::new(0);
        let idle = w.load(SeqCst);
        assert!(!busy_between(idle, w.load(SeqCst)));
        busy_enter(&w);
        let inside = w.load(SeqCst);
        assert!(busy_between(idle, inside), "begun between");
        assert!(busy_between(inside, inside), "in it at both");
        busy_leave(&w);
        let after = w.load(SeqCst);
        assert!(busy_between(inside, after), "ended between");
        assert!(busy_between(idle, after), "begun and ended between");
        assert!(!busy_between(after, w.load(SeqCst)));
        // A leave with none (a fork child's) keeps the mark as it is.
        busy_leave(&w);
        assert_eq!(w.load(SeqCst), after);
    }

    /// A wait is the guest's only within one call, fwe's work not in it.
    #[test]
    fn a_wait_is_the_guests_only_all_through_one_call() {
        let w = AtomicU32::new(0);
        let idle = w.load(SeqCst);
        assert!(!in_call_throughout(idle, idle), "outside a call");
        mark_call(&w);
        let calling = w.load(SeqCst);
        assert!(in_call_throughout(calling, calling));
        assert!(!in_call_throughout(idle, calling), "begun between");
        busy_enter(&w);
        let working = w.load(SeqCst);
        assert!(!in_call_throughout(working, working), "fwe's work in it");
        busy_leave(&w);
        let back = w.load(SeqCst);
        assert!(in_call_throughout(back, back));
        unmark_call(&w);
        let out = w.load(SeqCst);
        assert!(!in_call_throughout(back, out), "ended between");
        assert!(!in_call_throughout(out, out));
        assert_eq!(out & (IN_CALL | BUSY_DEPTH), 0);
        mark_call(&w);
        unmark_call(&w);
        assert!(!in_call_throughout(out, w.load(SeqCst)), "another between");
        unmark_call(&w);
        assert_eq!(w.load(SeqCst) & IN_CALL, 0, "no mark to take");
    }

    #[test]
    fn a_store_being_sized_elsewhere_is_waited_for() {
        let name = std::ffi::CString::new(format!("/fwe-t{}", std::process::id())).unwrap();
        // SAFETY: [ffi] plain host calls on an object of the test's own.
        unsafe {
            let fd = libc::shm_open(name.as_ptr(), libc::O_RDWR | libc::O_CREAT, 0o600);
            assert!(fd >= 0);
            let other = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(30));
                libc::ftruncate(fd, 1 << 20);
            });
            // (Its own size, which it would set only after 100 ms, is not
            // the maker's.)
            let st = sized(fd, 1 << 14).unwrap();
            other.join().unwrap();
            assert_eq!(st.st_size, 1 << 20);
            libc::close(fd);
            libc::shm_unlink(name.as_ptr());
        }
    }

    #[test]
    fn a_store_its_maker_never_sized_is_sized_by_its_opener() {
        let name = std::ffi::CString::new(format!("/fwe-u{}", std::process::id())).unwrap();
        // SAFETY: [ffi] plain host calls on an object of the test's own.
        unsafe {
            let fd = libc::shm_open(name.as_ptr(), libc::O_RDWR | libc::O_CREAT, 0o600);
            assert!(fd >= 0);
            let st = sized(fd, 1 << 14).unwrap();
            assert_eq!(st.st_size, 1 << 14);
            libc::close(fd);
            libc::shm_unlink(name.as_ptr());
        }
    }

    /// A pid forgotten (its process gone) keeps no entry of any kind, so
    /// no block of the store stays taken for it.
    #[test]
    fn a_forgotten_pid_keeps_no_entry_of_any_kind() {
        let me = crate::host::pid();
        let s = store();
        let kinds = Kind::OWN;
        let saved: Vec<Option<Vec<u8>>> = kinds.iter().map(|&k| get_of(k, me)).collect();
        for &k in &kinds {
            put_own(k, Some(&[1u8; 5000]));
        }
        let held = lock(me).unwrap();
        let record = get_of(Kind::Record, me);
        remove(&held, me);
        for &k in &kinds {
            let e = s.entry_of(k, me).unwrap();
            assert_eq!((e.head.load(SeqCst), e.len.load(SeqCst)), (0, 0));
        }
        // This process's own entries as they were.
        if let Some(r) = record {
            put(&held, me, &r);
        }
        drop(held);
        for (&k, b) in kinds.iter().zip(saved) {
            put_own(k, b.as_deref());
        }
    }

    /// A page made is found by its tag, zeroed, and counted, until it is
    /// freed. (The store is every process's: the count is looked at only
    /// from below.)
    #[test]
    fn pages_are_found_by_tag_until_freed() {
        let tag = 7 << 32 | u64::from(std::process::id());
        let me = crate::host::pid().get();
        assert!(page(tag, None).is_none());
        let p = page(tag, Some(me)).unwrap();
        assert!(count(Count::Pages).load(SeqCst) >= 1);
        assert!(p.iter().all(|w| w.load(SeqCst) == 0));
        p[3].store(42, SeqCst);
        assert_eq!(page(tag, None).unwrap()[3].load(SeqCst), 42);
        assert_eq!(page(tag, Some(me)).unwrap()[3].load(SeqCst), 42);
        // Not freed for another owner, nor for words that say no.
        free_page_if(tag, |o, _, _| o != me);
        free_page_if(tag, |_, _, w| w[3].load(SeqCst) != 42);
        assert_eq!(page(tag, None).unwrap()[3].load(SeqCst), 42);
        free_page_if(tag, |o, _, _| o == me);
        assert!(page(tag, None).is_none());
        assert_eq!(page(tag, Some(me)).unwrap()[3].load(SeqCst), 0);
        // Made with its words set under the lock.
        let p = page_made(tag, me, |w| w[5].store(9, SeqCst)).unwrap();
        assert_eq!((p[3].load(SeqCst), p[5].load(SeqCst)), (0, 9));
        free_page_if(tag, |_, _, _| true);
    }

    /// A record whose writer is in its write is waited for, not read as
    /// none, however long the writer takes; one a writer that died left in
    /// its write is read once its sequence number is put right.
    #[test]
    fn a_record_in_a_write_is_waited_for() {
        // A pid no process has: above macOS's last (99999), inside the
        // store's, one for each test process.
        let pid = HostPid::new((std::process::id() as i32 % 10_000) + 100_000).unwrap();
        let held = lock(pid).unwrap();
        put(&held, pid, b"there");
        let e = store().entry(pid).unwrap();
        let seq = e.seq.load(SeqCst);
        e.seq.store(seq | 1, SeqCst);
        // The write ends once the reader waits for it: it marks the lock
        // of the record's holder (this thread) waited for.
        let writer = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while e.lock.load(SeqCst) & WAITED == 0 {
                assert!(std::time::Instant::now() < deadline, "the reader never waited");
                std::thread::yield_now();
            }
            e.seq.store((seq | 1).wrapping_add(1), SeqCst);
        });
        assert_eq!(get(pid).as_deref(), Some(&b"there"[..]));
        writer.join().unwrap();
        drop(held);
        // Its lock held by a process that is gone, the number left odd.
        e.lock.store(pid.get() as u32, SeqCst);
        e.seq.store(e.seq.load(SeqCst) | 1, SeqCst);
        assert_eq!(get(pid).as_deref(), Some(&b"there"[..]));
        assert!(e.seq.load(SeqCst).is_multiple_of(2));
        let held = lock(pid).unwrap();
        remove(&held, pid);
    }

    /// A record written is read back whole, across blocks, replaced and
    /// removed, its blocks given back; an ended account is taken once.
    #[test]
    fn records_are_kept_replaced_and_removed() {
        // A pid no process has: above macOS's last (99999), inside the
        // store's, one for each test process.
        let pid = HostPid::new((std::process::id() as i32 % 10_000) + 110_000).unwrap();
        let held = lock(pid).unwrap();
        let big: Vec<u8> = (0..3 * ROOM + 17).map(|i| i as u8).collect();
        put(&held, pid, &big);
        assert_eq!(get(pid), Some(big.clone()));
        assert!(pids().contains(&pid));
        let v = version(pid);
        put(&held, pid, b"small");
        assert_eq!(get(pid).as_deref(), Some(&b"small"[..]));
        assert_ne!(version(pid), v);
        remove(&held, pid);
        assert_eq!(get(pid), None);
        assert!(!pids().contains(&pid));
        drop(held);

        put_ended(pid, 7, b"how it ended");
        assert!(has_ended(pid, 7));
        assert_eq!(ended(|p| p == pid), vec![b"how it ended".to_vec()]);
        assert!(take_ended(pid, 7));
        assert!(!take_ended(pid, 7));
        assert!(ended(|p| p == pid).is_empty());

        set_end(pid, 9);
        assert_eq!(end_status(pid), Some(9));
        forget_end(pid);
        assert_eq!(end_status(pid), None);
    }
}
