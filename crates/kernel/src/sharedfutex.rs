//! Shared futexes: those without `FUTEX_PRIVATE_FLAG`, which Linux keys by
//! the memory the futex word is in, so a process can wait on a word in
//! memory it shares with another (a `MAP_SHARED` mapping, a file in
//! `/dev/shm`) and be woken from there: process-shared locks, conditions
//! and semaphores, and test harnesses that count whom they woke.
//!
//! Every fwe process maps one table ([`table`]), in memory they all map
//! ([`crate::procstore::area`]). A waiter takes a slot in it, writes its
//! futex's key there (what memory the word is in, as Linux keys the page:
//! a shared mapping of a file by the file and the offset in it, from the
//! process's record of its mappings; other shared memory by the memory
//! object and offset [`crate::mm::region::sharing`] tells; private memory
//! by the process and address), and sleeps on the slot's own state word, a
//! shared host address wait (`__ulock_wait2` with
//! `UL_COMPARE_AND_WAIT_SHARED`). A wake claims the waiting slots of
//! the key, oldest first, marking each woken and waking its word: so it
//! knows exactly whom it woke, as Linux reports it, which the host's own
//! address waits cannot say. A requeue moves a slot to another key.
//!
//! A waiter is seen in its slot before it reads the word again, and a
//! waker's change of the word is seen before it looks at the slots (a
//! full fence on each side, the word's store being a plain one): so a wake
//! never misses a waiter that read the word before the change.
//!
//! A slot's state carries a generation, which every change of what the
//! slot stands for bumps (freeing it, moving it to another futex): a wake
//! claims a slot only in the state it saw it in, so never one freed and
//! taken again meanwhile, nor one moved off the futex it is waking. A slot
//! is its owner's, a process known by pid and start time: one whose owner
//! has gone (killed while it waited) is freed by the next process that
//! looks, and a process frees what its pid holds as it starts or runs
//! another program (`execve`), whose threads cannot be waiting.

use fwe_abi::{err, errno};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use std::time::Instant;

const UL_COMPARE_AND_WAIT_SHARED: u32 = 3;
const ULF_NO_ERRNO: u32 = 0x0100_0000;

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

/// One waiter.
#[repr(C)]
struct Slot {
    /// Generation (above) and state (the low byte): [`FREE`], [`TAKEN`]
    /// while it is filled in, [`WAITING`], [`MOVING`] while a requeue
    /// changes its key, [`WOKEN`].
    state: AtomicU32,
    /// The `FUTEX_WAIT_BITSET` bits it waits for (all, for `FUTEX_WAIT`;
    /// none, for a priority-inheritance lock, which no wake takes).
    bits: AtomicU32,
    /// A priority-inheritance lock's waiter's thread id, which an unlock
    /// hands the lock to ([`pi_hand`]); 0 for any other.
    tid: AtomicU32,
    /// The host pid of the process waiting.
    owner: AtomicU32,
    /// When it came, from [`Header::tickets`]: the oldest is woken first.
    ticket: AtomicU32,
    /// When the owner started ([`crate::procreg::start_time`]).
    owner_start: AtomicU64,
    /// The futex's key.
    key: [AtomicU64; 3],
}

const FREE: u32 = 0;
const TAKEN: u32 = 1;
const WAITING: u32 = 2;
const WOKEN: u32 = 3;
const MOVING: u32 = 4;

/// The first slot's room: the counter tickets are drawn from, and how far
/// into the table a slot has ever been taken (a waiter takes the first
/// free one), so a wake looks no further.
#[repr(C)]
struct Header {
    tickets: AtomicU32,
    high: AtomicU32,
}

/// The slots that might be in use: those up to the highest ever taken.
fn in_use(t: &[Slot]) -> &[Slot] {
    let high = header().map_or(t.len(), |h| h.high.load(SeqCst) as usize);
    &t[..high.min(t.len())]
}

/// Slots in the table (more threads than this waiting on shared futexes
/// at once, across every fwe process of the user, is beyond any program
/// fwe runs).
const SLOTS: usize = 16384;
/// The table's size: the header (in a slot's room), then the slots
/// ([`crate::procstore::Area::Futexes`]).
pub(crate) const BYTES: usize = (SLOTS + 1) * size_of::<Slot>();

fn st(state: u32) -> u32 {
    state & 0xff
}

fn with_state(state: u32, st: u32) -> u32 {
    (state & !0xff) | st
}

/// `state` as what the slot stands for changes: the next generation.
fn next(state: u32, st: u32) -> u32 {
    (state.wrapping_add(0x100) & !0xff) | st
}

/// The table, mapped once per process.
fn table() -> Option<&'static [Slot]> {
    static TABLE: OnceLock<Option<usize>> = OnceLock::new();
    let base = (*TABLE.get_or_init(map_table))?;
    // SAFETY: [shared] a live shared mapping of `SLOTS + 1` slots (the first
    // the header), never unmapped; slots are only touched atomically.
    Some(unsafe { std::slice::from_raw_parts((base as *const Slot).add(1), SLOTS) })
}

fn header() -> Option<&'static Header> {
    let t = table()?;
    // SAFETY: [shared] the header is the slot before the first, in the same
    // mapping.
    Some(unsafe { &*(t.as_ptr().sub(1) as *const Header) })
}

fn map_table() -> Option<usize> {
    Some(crate::procstore::area(crate::procstore::Area::Futexes).as_ptr() as usize)
}

/// Where guest address `uaddr` is in the host's address space (a backend
/// might have given the call it already translated).
fn host_of(uaddr: u64) -> u64 {
    crate::uaccess::g2h(crate::uaccess::guest_of(uaddr))
}

/// The key of the futex word at guest address `uaddr`, as Linux tells
/// futexes apart: shared memory by what it is, private memory by process
/// and address. The word MUST have been read first (a shared page the
/// process has not touched has no memory object yet, so no identity).
fn key_of(uaddr: u64) -> Option<[u64; 3]> {
    let host = host_of(uaddr);
    Some(match crate::mm::region::sharing(host)? {
        Some((0, _)) => return None,
        Some((object, offset)) => file_key(crate::uaccess::guest_of(uaddr)).unwrap_or([
            1 << 63 | object as u64,
            offset,
            0,
        ]),
        // Private memory is its address space's, which a group of
        // processes can share ([`crate::mmgroup`]).
        None => match crate::mmgroup::group() {
            0 => [me() as u64, host, 0],
            g => [g, host, 0],
        },
    })
}

/// The key of a word of a shared mapping of a file at guest `uaddr`: its
/// file (device and inode) and its offset in it, as Linux keys a file's
/// page, whatever host object holds the file and wherever it is mapped.
/// Bits 63 and 62 set: no memory object's key (bit 63 alone) nor a
/// group's (bit 62 alone).
fn file_key(uaddr: u64) -> Option<[u64; 3]> {
    let r = crate::maps::record();
    let p = r
        .areas_in(uaddr, uaddr.saturating_add(4))
        .into_iter()
        .next()
        .filter(|p| p.start <= uaddr)?;
    let o = &p.value.object;
    let file = p.value.shared && (o.dev, o.ino) != (0, 0) && o.dev >> 62 == 0;
    file.then(|| [3 << 62 | o.dev, o.ino, o.offset + (uaddr - p.start)])
}

fn me() -> u32 {
    crate::host::pid().get() as u32
}

/// This process, as slots name their owner: (pid, start time). Without a
/// lock, which a fork could copy held: the start time is kept lock-free
/// ([`crate::procreg::own_start`]).
fn me_proc() -> (u32, u64) {
    (me(), crate::procreg::own_start().unwrap_or(0))
}

/// Whether slot `s`'s owner still runs.
fn owner_alive(s: &Slot) -> bool {
    let (pid, start) = (s.owner.load(SeqCst), s.owner_start.load(SeqCst));
    (pid, start) == me_proc() || crate::procreg::alive_kept((pid as i32, start))
}

/// Free slot `s`, seen in state `seen`, if it is still so: `step` (one of
/// verify/tla/FutexTable.tla's) that frees it, traced ([`traced`]).
fn free(s: &Slot, seen: u32, step: &str) -> bool {
    let freed = s.state.compare_exchange(seen, next(seen, FREE), SeqCst, SeqCst).is_ok();
    if freed {
        traced(step, s, seen, next(seen, FREE));
    }
    freed
}

/// Slot `s`'s state changed from `old` to `new` by `step`, one of
/// verify/tla/FutexTable.tla's steps (`take`, `wait`, `leave`, `reclaim`,
/// `wake`, `hold`, `letgo`, `wakeheld`), told to the trace file when the
/// run traces to one: what verify/tla/FutexTableTrace.tla checks the code
/// against ([`crate::trace::spec_step`]). Async-signal-safe.
fn traced(step: &str, s: &Slot, old: u32, new: u32) {
    if crate::trace::to_a_file() {
        let fields =
            [("slot", index_of(s) as i64), ("old", i64::from(old)), ("new", i64::from(new))];
        crate::trace::spec_step("FutexTable", step, &fields);
    }
}

/// Slot `s`'s place in the table.
fn index_of(s: &Slot) -> usize {
    let base = table().map_or(0, |t| t.as_ptr() as usize);
    (std::ptr::from_ref(s) as usize).wrapping_sub(base) / size_of::<Slot>()
}

/// This process starts (or runs another program): what its pid holds in
/// the table is no waiter's, whether left by a process its pid had
/// before or by its own threads before the `execve`.
pub fn process_started() {
    let Some(t) = table() else { return };
    let pid = me();
    for s in in_use(t) {
        let cur = s.state.load(SeqCst);
        if st(cur) != FREE && s.owner.load(SeqCst) == pid {
            free(s, cur, "reclaim");
        }
    }
}

/// Take a free slot for this waiter, filled in and waiting: its index and
/// state. With none free, the waiting slots of processes that have gone
/// are freed: not one being filled in, whose owner is still its last
/// one's until its taker writes its own. Taken and filled in as one step
/// to a guest's `SIGKILL` ([`crate::host::kill_waits_for`]): a taker
/// killed partway would leave the slot taken for good.
fn take_slot(t: &[Slot], key: [u64; 3], bits: u32, tid: u32) -> Option<(usize, u32)> {
    crate::host::kill_waits_for(|| take_slot_now(t, key, bits, tid))
}

/// [`take_slot`]'s work.
fn take_slot_now(t: &[Slot], key: [u64; 3], bits: u32, tid: u32) -> Option<(usize, u32)> {
    for round in 0..2 {
        for (i, s) in t.iter().enumerate() {
            let cur = s.state.load(SeqCst);
            if st(cur) != FREE {
                if round == 1 && st(cur) == WAITING && !owner_alive(s) {
                    free(s, cur, "reclaim");
                }
                continue;
            }
            if s.state.compare_exchange(cur, with_state(cur, TAKEN), SeqCst, SeqCst).is_err() {
                continue;
            }
            traced("take", s, cur, with_state(cur, TAKEN));
            let (pid, start) = me_proc();
            s.key[0].store(key[0], SeqCst);
            s.key[1].store(key[1], SeqCst);
            s.key[2].store(key[2], SeqCst);
            s.bits.store(bits, SeqCst);
            s.tid.store(tid, SeqCst);
            s.owner.store(pid, SeqCst);
            s.owner_start.store(start, SeqCst);
            traced("own", s, with_state(cur, TAKEN), with_state(cur, TAKEN));
            let h = header()?;
            s.ticket.store(h.tickets.fetch_add(1, SeqCst), SeqCst);
            // Before it is seen waiting, so a wake's scan reaches it.
            h.high.fetch_max(i as u32 + 1, SeqCst);
            let waiting = with_state(cur, WAITING);
            s.state.store(waiting, SeqCst);
            traced("wait", s, with_state(cur, TAKEN), waiting);
            // Seen waiting before the futex's word is read again: the
            // store above, a release, could otherwise be seen after that
            // plain read (the [`wake`] side's fence is the other half).
            std::sync::atomic::fence(SeqCst);
            return Some((i, waiting));
        }
    }
    None
}

/// Give back this waiter's slot `s`: `Ok` if it was still waiting, `Err`
/// if a wake claimed it first (the waiter was woken). A requeue moving it
/// meanwhile is let finish.
fn give_back(s: &Slot) -> Result<(), ()> {
    let mut spins = 0u32;
    loop {
        let cur = s.state.load(SeqCst);
        match st(cur) {
            WAITING if free(s, cur, "leave") => return Ok(()),
            WOKEN => {
                s.state.store(next(cur, FREE), SeqCst);
                traced("leave", s, cur, next(cur, FREE));
                return Err(());
            }
            _ => {
                // Being moved to another futex ([`requeue`]): back at once,
                // unless its mover was stopped there.
                spins += 1;
                if spins < 128 {
                    std::hint::spin_loop();
                } else {
                    std::thread::yield_now();
                }
            }
        }
    }
}

/// Block while the word at guest `uaddr` still equals `val`, until a wake
/// for `bits` claims this waiter, the `deadline` passes or a signal for
/// the guest comes (`EINTR`), checked in slices as the private wait does.
pub fn wait(uaddr: u64, val: u32, deadline: Option<Instant>, bits: u32) -> i64 {
    // Read first, as Linux finds the word's page before keying it.
    match crate::futex::load(uaddr) {
        Ok(v) if v == val => {}
        Ok(_) => return err(errno::EAGAIN),
        Err(e) => return err(e),
    }
    let (Some(t), Some(key)) = (table(), key_of(uaddr)) else {
        return crate::futex::wait_private_bits(uaddr, val, deadline, bits);
    };
    let Some((i, waiting)) = take_slot(t, key, bits, 0) else {
        return err(errno::ENOMEM);
    };
    crate::inject::point();
    let slot = &t[i];
    // Keyed by this process before a group formed for its address space,
    // and taken after the group's waiters were moved to its key
    // ([`group_formed`]): moved so itself.
    let g = crate::mmgroup::group();
    if g != 0 && key[0] == u64::from(me()) && key[2] == 0 {
        rekey(slot, waiting, [g, key[1], 0]);
    }
    // Waiting before the word is read again: a waker that changed it first
    // is seen here, and one that changes it after finds this slot.
    match crate::futex::load(uaddr) {
        Ok(v) if v == val => {}
        other => {
            return match give_back(slot) {
                Ok(()) => err(other.err().unwrap_or(errno::EAGAIN)),
                // Claimed meanwhile: woken, and counted so.
                Err(()) => 0,
            };
        }
    }
    let word = slot.state.as_ptr().cast::<libc::c_void>();
    loop {
        let cur = slot.state.load(SeqCst);
        // Only a wake ends the wait (or moves it, a requeue): as on Linux,
        // the word is compared once, as the wait begins, and a change to it
        // afterwards wakes nobody.
        if st(cur) == WOKEN {
            let _ = give_back(slot);
            return 0;
        }
        let gone = |e| match give_back(slot) {
            Ok(()) => err(e),
            Err(()) => 0,
        };
        if crate::thread::wait_ends() {
            return gone(errno::EINTR);
        }
        if crate::thread::pending() & crate::signalfd::watched() != 0 {
            crate::signal::drain_to_signalfd();
        }
        let now = Instant::now();
        let slice = match deadline {
            Some(d) if now >= d => return gone(errno::ETIMEDOUT),
            Some(d) => (d - now).min(crate::futex::SIGNAL_CHECK),
            None => crate::futex::SIGNAL_CHECK,
        };
        if let Some(step) = deadline.and_then(|d| crate::futex::near(d, now)) {
            // Close to the deadline: on time, looking for the wake between
            // short steps.
            crate::futex::precise_sleep(step);
            continue;
        }
        // SAFETY: [shared] the slot's word, in fwe's shared table; the host
        // sleeps while it still reads `cur`.
        unsafe {
            __ulock_wait2(
                UL_COMPARE_AND_WAIT_SHARED | ULF_NO_ERRNO,
                word,
                cur as u64,
                slice.as_nanos().max(1) as u64,
                0,
            )
        };
    }
}

/// `futex_waitv`'s wait on the shared futex at guest `uaddr` (its word
/// read first): the slot it waits in, or `None` where the word's memory
/// has no shared identity (a private futex's queue then takes it).
pub fn enter(uaddr: u64) -> Option<Result<usize, i32>> {
    let (t, key) = (table()?, key_of(uaddr)?);
    Some(take_slot(t, key, u32::MAX, 0).map(|(i, _)| i).ok_or(errno::ENOMEM))
}

/// A priority-inheritance lock's waiter, thread `tid`, on the shared
/// futex at guest `uaddr` (its word read first): the slot it waits in, or
/// `None` where the word's memory has no shared identity.
pub fn pi_enter(uaddr: u64, tid: u32) -> Option<Result<usize, i32>> {
    let (t, key) = (table()?, key_of(uaddr)?);
    Some(take_slot(t, key, 0, tid).map(|(i, _)| i).ok_or(errno::ENOMEM))
}

/// Sleep in slot `i` ([`pi_enter`]) for at most `most`, or until it is
/// woken.
pub fn nap(i: usize, most: std::time::Duration) {
    let Some(t) = table() else { return };
    let s = &t[i];
    let cur = s.state.load(SeqCst);
    if st(cur) != WAITING {
        return;
    }
    // SAFETY: [shared] the slot's word, in fwe's shared table; the host sleeps
    // while it still reads `cur`.
    unsafe {
        __ulock_wait2(
            UL_COMPARE_AND_WAIT_SHARED | ULF_NO_ERRNO,
            s.state.as_ptr().cast(),
            cur as u64,
            most.as_nanos().max(1) as u64,
            0,
        )
    };
}

/// The priority-inheritance lock waiters of `key`, oldest first: each
/// one's index and state. A slot left by a process that has gone is
/// freed on the way.
fn pi_waiters(t: &[Slot], key: [u64; 3]) -> Vec<(usize, u32)> {
    let mut waiting: Vec<(u32, usize, u32)> = Vec::new();
    for (i, s) in in_use(t).iter().enumerate() {
        // One a requeue is moving is waited for: moved onto this key, it is
        // a waiter this claim is to find.
        let state = settled(s);
        if st(state) != WAITING
            || s.tid.load(SeqCst) == 0
            || s.key[0].load(SeqCst) != key[0]
            || s.key[1].load(SeqCst) != key[1]
            || s.key[2].load(SeqCst) != key[2]
        {
            continue;
        }
        if !owner_alive(s) {
            free(s, state, "reclaim");
            continue;
        }
        waiting.push((s.ticket.load(SeqCst), i, state));
    }
    waiting.sort_by_key(|w| w.0);
    waiting.into_iter().map(|(_, i, state)| (i, state)).collect()
}

/// Whether a priority-inheritance lock's waiter other than slot `mine`
/// waits on the shared futex at guest `uaddr`; `None` where the word's
/// memory has no shared identity.
pub fn pi_waiting(uaddr: u64, mine: Option<usize>) -> Option<bool> {
    // The word's change seen before the slots are looked at ([`wake`]).
    std::sync::atomic::fence(SeqCst);
    let (t, key) = (table()?, key_of(uaddr)?);
    Some(pi_waiters(t, key).iter().any(|&(i, _)| Some(i) != mine))
}

/// Hand the priority-inheritance lock at guest `uaddr` to its oldest
/// waiter: `give` makes the word that waiter's thread id's, `false` if the
/// word changed meanwhile. `Some(Ok(true))` once handed (the waiter woken),
/// `Some(Ok(false))` with no waiter, `Some(Err(()))` if the word or the
/// waiter changed (to look again), `None` where the word's memory has no
/// shared identity.
pub fn pi_hand(uaddr: u64, give: impl FnOnce(u32) -> bool) -> Option<Result<bool, ()>> {
    let (t, key) = (table()?, key_of(uaddr)?);
    let Some(&(i, state)) = pi_waiters(t, key).first() else { return Some(Ok(false)) };
    let s = &t[i];
    // Held while the word changes, so its waiter does not leave meanwhile
    // ([`give_back`] waits it out); and let go before a guest's `SIGKILL`
    // ends this process ([`crate::host::kill_waits_for`]), as every wake
    // waits for a held slot ([`settled`]).
    let handed = crate::host::kill_waits_for(|| {
        if s.state.compare_exchange(state, with_state(state, MOVING), SeqCst, SeqCst).is_err() {
            return false;
        }
        traced("hold", s, state, with_state(state, MOVING));
        if !give(s.tid.load(SeqCst)) {
            s.state.store(state, SeqCst);
            traced("letgo", s, with_state(state, MOVING), state);
            return false;
        }
        s.state.store(with_state(state, WOKEN), SeqCst);
        traced("wakeheld", s, with_state(state, MOVING), with_state(state, WOKEN));
        true
    });
    if !handed {
        return Some(Err(()));
    }
    // SAFETY: [shared] wakes whoever sleeps on the slot's word; reads nothing.
    unsafe { __ulock_wake(UL_COMPARE_AND_WAIT_SHARED | ULF_NO_ERRNO, s.state.as_ptr().cast(), 0) };
    Some(Ok(true))
}

/// Whether slot `i` ([`enter`]) has been woken.
pub fn woken(i: usize) -> bool {
    table().is_some_and(|t| st(t[i].state.load(SeqCst)) == WOKEN)
}

/// Leave slot `i` ([`enter`]): whether it was woken meanwhile.
pub fn leave(i: usize) -> bool {
    table().is_some_and(|t| give_back(&t[i]).is_err())
}

/// Wake up to `count` waiters of the futex at guest `uaddr` waiting for
/// any of `bits`, oldest first: the number woken.
pub fn wake(uaddr: u64, count: u32, bits: u32) -> i64 {
    // The waker's plain store to the word (the guest's, or fwe's for it) is
    // seen before the slots are looked at: a store can otherwise be seen
    // after a later load, even an acquiring one, and a waiter that took its
    // slot in between would read the old word and sleep while this wake
    // finds no slot. [`take_slot`]'s fence is the other half: of the
    // waiter's slot and the waker's word, each sees the other's.
    std::sync::atomic::fence(SeqCst);
    crate::inject::point();
    // No slot waiting: nothing to wake, and no key to work out (two looks
    // at the host's regions). A waiter takes its slot before it looks at
    // the word again, so one that comes after this look sees the word the
    // waker changed. A slot a requeue is moving is a waiter too: it waits
    // again once moved, and only looks for its wake, not at the word.
    if let Some(t) = table()
        && !in_use(t).iter().any(|s| matches!(st(s.state.load(SeqCst)), WAITING | MOVING))
        && !crate::futex::any_private_waiting()
    {
        return 0;
    }
    let (Some(t), Some(key)) = (table(), key_of(uaddr)) else {
        return crate::futex::wake_private_bits(uaddr, count, bits);
    };
    claim(t, key, bits, count, |s, state| {
        if s.state.compare_exchange(state, with_state(state, WOKEN), SeqCst, SeqCst).is_err() {
            return false;
        }
        traced("wake", s, state, with_state(state, WOKEN));
        // SAFETY: [shared] wakes whoever sleeps on the slot's word; reads
        // nothing.
        unsafe {
            __ulock_wake(UL_COMPARE_AND_WAIT_SHARED | ULF_NO_ERRNO, s.state.as_ptr().cast(), 0)
        };
        true
    })
}

/// Move waiting slot `s` (in `state`) to key `to`, as a requeue moves one:
/// held while its key changes, so no wake claims it half moved, and in a
/// new generation. Whether it was moved (not claimed first).
fn rekey(s: &Slot, state: u32, to: [u64; 3]) -> bool {
    // Let go before a guest's `SIGKILL` ends this process
    // ([`crate::host::kill_waits_for`]): every wake waits for a held slot.
    let moved = crate::host::kill_waits_for(|| {
        if s.state.compare_exchange(state, with_state(state, MOVING), SeqCst, SeqCst).is_err() {
            return false;
        }
        traced("hold", s, state, with_state(state, MOVING));
        s.key[0].store(to[0], SeqCst);
        s.key[1].store(to[1], SeqCst);
        s.key[2].store(to[2], SeqCst);
        s.state.store(next(state, WAITING), SeqCst);
        traced("letgo", s, with_state(state, MOVING), next(state, WAITING));
        true
    });
    if !moved {
        return false;
    }
    // SAFETY: [shared] as in [`wake`]: the waiter goes back to sleep on the new
    // state.
    unsafe { __ulock_wake(UL_COMPARE_AND_WAIT_SHARED | ULF_NO_ERRNO, s.state.as_ptr().cast(), 0) };
    true
}

/// This process's private memory is group `g`'s from now on
/// ([`crate::mmgroup`]): its waiters on futexes there, keyed by the
/// process ([`key_of`]), are keyed by the group, as later ones are, so a
/// wake from any member finds them. A wake that meets one as it is moved
/// waits for it ([`settled`]).
pub fn group_formed(g: u64) {
    let Some(t) = table() else { return };
    let (pid, start) = me_proc();
    for s in in_use(t) {
        let state = s.state.load(SeqCst);
        if st(state) == WAITING
            && s.owner.load(SeqCst) == pid
            && s.owner_start.load(SeqCst) == start
            && s.key[0].load(SeqCst) == u64::from(pid)
            && s.key[2].load(SeqCst) == 0
        {
            let host = s.key[1].load(SeqCst);
            rekey(s, state, [g, host, 0]);
        }
    }
}

/// `FUTEX_CMP_REQUEUE` (and `FUTEX_REQUEUE`) of shared futexes: wake up
/// to `wake` waiters of the futex at guest `uaddr`, then move up to
/// `requeue` of the rest to the futex at `uaddr2`: the number woken and
/// moved.
pub fn requeue(uaddr: u64, wake_n: u32, requeue_n: u32, uaddr2: u64) -> i64 {
    let (Some(t), Some(from), Some(to)) = (table(), key_of(uaddr), key_of(uaddr2)) else {
        return wake(uaddr, wake_n, u32::MAX);
    };
    // The slots it holds let go before a guest's `SIGKILL` ends this
    // process ([`crate::host::kill_waits_for`]): every wake waits for a
    // held slot ([`settled`]).
    crate::host::kill_waits_for(|| requeue_held(t, wake_n, requeue_n, from, to))
}

/// [`requeue`]'s work, the table `t` and both keys known.
fn requeue_held(t: &[Slot], wake_n: u32, requeue_n: u32, from: [u64; 3], to: [u64; 3]) -> i64 {
    // As in [`wake`]: the waker's store to the word is seen before the
    // slots are looked at.
    std::sync::atomic::fence(SeqCst);
    crate::inject::point();
    // Linux wakes and moves holding both futexes' locks, so no wake of
    // `uaddr2` comes between: one a woken waiter makes (a lock it took,
    // let go) finds the waiters moved. Here every slot to be woken or
    // moved is held first ([`MOVING`]), which a wake that meets it waits
    // out ([`settled`]); then the oldest are woken, then the rest moved.
    // A waiter sleeps on its slot, not the word: moving it is changing its
    // key, in a new generation, so a wake that saw it on `from` does not
    // claim it after.
    let held = std::cell::RefCell::new(Vec::new());
    claim(t, from, u32::MAX, wake_n.saturating_add(requeue_n), |s, state| {
        if s.state.compare_exchange(state, with_state(state, MOVING), SeqCst, SeqCst).is_err() {
            return false;
        }
        traced("hold", s, state, with_state(state, MOVING));
        let i = (s as *const Slot as usize - t.as_ptr() as usize) / size_of::<Slot>();
        held.borrow_mut().push((i, state));
        true
    });
    let held = held.into_inner();
    let woken = held.len().min(wake_n as usize);
    for &(i, state) in &held[..woken] {
        let s = &t[i];
        s.state.store(with_state(state, WOKEN), SeqCst);
        traced("wakeheld", s, with_state(state, MOVING), with_state(state, WOKEN));
        // SAFETY: [shared] wakes whoever sleeps on the slot's word; reads
        // nothing.
        unsafe {
            __ulock_wake(UL_COMPARE_AND_WAIT_SHARED | ULF_NO_ERRNO, s.state.as_ptr().cast(), 0)
        };
    }
    for &(i, state) in &held[woken..] {
        let s = &t[i];
        s.key[0].store(to[0], SeqCst);
        s.key[1].store(to[1], SeqCst);
        s.key[2].store(to[2], SeqCst);
        s.state.store(next(state, WAITING), SeqCst);
        traced("letgo", s, with_state(state, MOVING), next(state, WAITING));
        // SAFETY: [shared] as in [`wake`]: the waiter goes back to sleep on the
        // new state.
        unsafe {
            __ulock_wake(UL_COMPARE_AND_WAIT_SHARED | ULF_NO_ERRNO, s.state.as_ptr().cast(), 0)
        };
    }
    held.len() as i64
}

/// Slot `s`'s state once no requeue is moving it ([`MOVING`]), which is
/// over at once unless its mover was stopped there.
fn settled(s: &Slot) -> u32 {
    let mut spins = 0u32;
    loop {
        let state = s.state.load(SeqCst);
        if st(state) != MOVING {
            return state;
        }
        spins += 1;
        if spins < 128 {
            std::hint::spin_loop();
        } else {
            std::thread::yield_now();
        }
    }
}

/// The other key of the word `key` names, if it has one: a word of this
/// process's private memory, once that is a group's, is keyed by the group
/// ([`group_formed`]), and until then by the process. Its waiters keyed by
/// the process are moved to the group's key as the group forms (and a
/// waiter that took its slot just before moves its own), while its other
/// threads wake and requeue: a slot still keyed the old way, or a waker
/// whose key was worked out before, is the same word's.
fn alias_of(key: [u64; 3]) -> Option<[u64; 3]> {
    let g = crate::mmgroup::group();
    let me = u64::from(me());
    if g == 0 || key[2] != 0 {
        None
    } else if key[0] == g {
        Some([me, key[1], 0])
    } else if key[0] == me {
        Some([g, key[1], 0])
    } else {
        None
    }
}

/// Act on up to `count` slots of `key` waiting for any of `bits`, oldest
/// first, with `act`, which reports whether it took the slot: the number
/// taken. A slot left by a process that has gone is freed on the way.
fn claim(
    t: &[Slot],
    key: [u64; 3],
    bits: u32,
    count: u32,
    act: impl Fn(&Slot, u32) -> bool,
) -> i64 {
    if count == 0 {
        return 0;
    }
    let alias = alias_of(key);
    let mut waiting: Vec<(u32, usize, u32)> = Vec::new();
    for (i, s) in in_use(t).iter().enumerate() {
        // One a requeue is moving is waited for: moved onto this key, it is
        // a waiter this claim is to find.
        let state = settled(s);
        let k = [s.key[0].load(SeqCst), s.key[1].load(SeqCst), s.key[2].load(SeqCst)];
        if st(state) != WAITING || k != key && Some(k) != alias || s.bits.load(SeqCst) & bits == 0 {
            continue;
        }
        if !owner_alive(s) {
            free(s, state, "reclaim");
            continue;
        }
        waiting.push((s.ticket.load(SeqCst), i, state));
    }
    // Oldest first.
    waiting.sort_by_key(|w| w.0);
    let mut taken = 0i64;
    for (_, i, state) in waiting {
        if taken >= count as i64 {
            break;
        }
        if act(&t[i], state) {
            taken += 1;
        }
    }
    taken
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use std::time::Duration;

    /// Two threads hand a word back and forth through it, each changing
    /// the word, then waking the other, then waiting for its turn: every
    /// wake finds the waiter that read the word before the change, or the
    /// waiter sees the change (a wait that runs to its deadline is a wake
    /// lost between them).
    #[test]
    fn a_wake_never_misses_a_waiter_that_read_the_old_word() {
        if !crate::alone::in_own_process(
            module_path!(),
            "a_wake_never_misses_a_waiter_that_read_the_old_word",
        ) {
            return;
        }
        // SAFETY: [shared] new shared anonymous memory, as a process-shared
        // lock's.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                16 << 10,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED);
        let at = p as u64;
        // Touched, so the page has its memory object, its identity.
        // SAFETY: [shared] the mapping above, aligned.
        unsafe { (*(p as *const AtomicU32)).store(0, SeqCst) };
        assert!(key_of(at).is_some_and(|k| k[0] >> 63 == 1), "the word's memory object is its key");
        let other = std::thread::spawn(move || turn(at, 1));
        let lost = turn(at, 0) + other.join().unwrap();
        assert_eq!(lost, 0, "waits that ran to their deadline");
    }

    /// Thread `me` (0 or 1) of [`a_wake_never_misses_a_waiter_that_read_the_old_word`]:
    /// its turns at the word at `at`, and the waits of it that ran to their
    /// deadline.
    fn turn(at: u64, me: u32) -> u32 {
        const ROUNDS: u32 = 20_000;
        // SAFETY: [shared] the test's shared mapping, aligned, alive while it
        // runs.
        let word = unsafe { &*(at as *const AtomicU32) };
        let mut lost = 0;
        for round in 0..ROUNDS {
            // Its turn: the word is `round * 2 + me`.
            let mine = round * 2 + me;
            loop {
                let seen = word.load(SeqCst);
                if seen == mine {
                    break;
                }
                let deadline = Instant::now() + Duration::from_secs(2);
                if wait(at, seen, Some(deadline), u32::MAX) == err(errno::ETIMEDOUT) {
                    lost += 1;
                }
            }
            word.store(mine + 1, SeqCst);
            wake(at, 1, u32::MAX);
        }
        lost
    }
}
