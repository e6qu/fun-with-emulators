//! A process moving into a fresh fwe: the kernel's half (the native
//! backend's `moving` does the move).
//!
//! macOS's libraries work in a process only once it has been exec'd: in a
//! host fork child, Metal's shader compiler is out of reach. A Linux
//! program that forks a process to use the GPU in (Chromium's GPU process,
//! forked from its zygote) would find no GPU. So the fork child's first
//! open of the GPU's device ([`crate::vulkan::device::check_open`]) moves
//! the process into a fresh fwe, exec'd with its pid kept: its memory,
//! threads and kernel state are carried over, and the open runs again
//! there, where it works. Forks that never open the GPU cost what any
//! fork costs.
//!
//! - **The request.** The open fails with [`MOVE`], an error no Linux call
//!   returns: the call is left to run again (its thread's `pc` on its
//!   `svc`, its arguments in place) and the thread takes the move on its
//!   way back to the program ([`take_request`], in
//!   [`crate::klock::KernelLock::deliver_pending`]), holding no lock.
//! - **The other threads** stop where the kernel delivers signals, with the
//!   program's registers ([`park_if_requested`]): the backend's wake signal
//!   brings one in guest code there, and ends a wait one is in, whose call
//!   then runs again as after a signal the program does not see. Each
//!   parks with its registers and its own state ([`save_thread`]).
//! - **What is not carried** makes the move fail, and the open with
//!   `ENODEV`, its reason in the trace ([`refusal`]): a traced process, one
//!   sharing its address space or descriptor table with another, a thread
//!   with its own namespaces or file-system view, POSIX timers, AIO
//!   contexts.

use crate::snapshot::{Dec, Enc};
use crate::thread::{self, SigInfo};
use crate::{FpRegs, Regs};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

/// The error the GPU's open returns in a fork child to ask for the move:
/// past every Linux errno, so it never reaches the program.
pub const MOVE: i32 = 4096 + 77;

/// A move is under way: threads park as they reach the kernel.
static REQUESTED: AtomicBool = AtomicBool::new(false);

/// A move failed: the GPU's opens fail with `ENODEV`, as in any fork
/// child.
static FAILED: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// This thread's call asked for the move ([`asked`]).
    static ASKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// What the backend does: move the process, from the thread whose call
/// asked, with its registers (its `pc` on the call); returns only if the
/// move failed, with the reason. And park a thread, with its registers,
/// until the process has moved (it never returns then) or the move failed.
pub struct Hooks {
    pub mover: fn(&Regs) -> String,
    pub park: fn(&Regs),
}

static HOOKS: OnceLock<Hooks> = OnceLock::new();

/// The backend that can move a process says how.
pub fn set_hooks(h: Hooks) {
    let _ = HOOKS.set(h);
}

/// Whether the GPU's open asks for the move now: a backend that can make
/// it, and no move that failed before.
pub fn may_ask() -> bool {
    HOOKS.get().is_some() && !FAILED.load(SeqCst)
}

/// The calling thread's call returned [`MOVE`]: it takes the move on its
/// way back to the program.
pub fn asked() {
    ASKED.with(|a| a.set(true));
}

/// Whether a move is under way.
pub fn requested() -> bool {
    REQUESTED.load(SeqCst)
}

/// The move did not happen: the threads parked go on, and the GPU's open
/// fails as in any fork child.
pub fn failed() {
    FAILED.store(true, SeqCst);
    REQUESTED.store(false, SeqCst);
}

/// Called with no lock held, on the way back to the program: the thread
/// whose call asked for the move makes it; another parks while one is
/// under way.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub(crate) fn take_request(regs: &Regs) {
    let Some(h) = HOOKS.get() else { return };
    // One thread makes the move: another whose call asked too parks, as
    // the others do, and its call runs again in the new image.
    if ASKED.with(|a| a.replace(false))
        && REQUESTED.compare_exchange(false, true, SeqCst, SeqCst).is_ok()
    {
        let why = (h.mover)(regs);
        crate::trace::note_to_file(&format!("the GPU in a fork child: not moved: {why}"));
        failed();
        return;
    }
    park_if_requested(regs);
}

/// Park the calling thread if a move is under way.
fn park_if_requested(regs: &Regs) {
    if REQUESTED.load(SeqCst)
        && let Some(h) = HOOKS.get()
    {
        (h.park)(regs);
    }
}

/// Why the process cannot move as it is, if it cannot (asked of the mover,
/// with the other threads parked).
pub fn refusal() -> Option<&'static str> {
    if crate::ptrace::traced() {
        return Some("it is traced");
    }
    if crate::mmgroup::group() != 0 {
        return Some("it shares its address space with another process");
    }
    if crate::fdgroup::active() {
        return Some("it shares its descriptor table with another process");
    }
    if crate::posixtimer::count() > 0 {
        return Some("it has POSIX timers");
    }
    if crate::aio::active() {
        return Some("it has AIO contexts");
    }
    None
}

/// Why the calling thread's own state cannot be carried, if it cannot.
pub fn thread_refusal() -> Option<&'static str> {
    if crate::threadfs::has_own() {
        return Some("a thread has a file-system view of its own");
    }
    if crate::netns::has_own() || crate::sysvipc::has_own() {
        return Some("a thread has namespaces of its own");
    }
    None
}

/// The calling thread's registers.
pub fn save_regs(e: &mut Enc, r: &Regs) {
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

/// Registers [`save_regs`] wrote.
pub fn read_regs(d: &mut Dec) -> Regs {
    let mut r = Regs::default();
    for x in &mut r.x {
        *x = d.u64();
    }
    r.sp = d.u64();
    r.pc = d.u64();
    r.pstate = d.u64();
    let mut fp = FpRegs::default();
    for v in &mut fp.v {
        *v = u128::from(d.u64()) | u128::from(d.u64()) << 64;
    }
    fp.fpsr = d.u32();
    fp.fpcr = d.u32();
    r.fp = fp;
    r
}

fn save_info(e: &mut Enc, i: &SigInfo) {
    e.i32(i.code);
    e.i32(i.pid);
    e.u32(i.uid);
    e.i32(i.status);
    e.u64(i.value);
    let (fd, band) = i.poll.unwrap_or((-1, 0));
    e.i32(fd);
    e.i64(band);
}

fn read_info(d: &mut Dec) -> SigInfo {
    let (code, pid, uid, status, value) = (d.i32(), d.i32(), d.u32(), d.i32(), d.u64());
    let (fd, band) = (d.i32(), d.i64());
    SigInfo { code, pid, uid, status, value, poll: (fd >= 0).then_some((fd, band)) }
}

fn save_signals(e: &mut Enc, list: &[(u64, SigInfo)]) {
    e.u64(list.len() as u64);
    for (sig, info) in list {
        e.u64(*sig);
        save_info(e, info);
    }
}

fn read_signals(d: &mut Dec) -> Vec<(u64, SigInfo)> {
    let n = d.count(40);
    (0..n).map(|_| (d.u64(), read_info(d))).collect()
}

/// The calling thread's own state, for a thread of the moved process to
/// take ([`load_thread`]): its numbers, its `set_tid_address` word and
/// robust list, its timer slack, mask (and the one `sigsuspend` put
/// aside), alternate stack and the signals pending for it alone (taken
/// from it: the thread does not run again here).
pub fn save_thread(e: &mut Enc) -> Vec<(u64, SigInfo)> {
    let s = thread::own_state();
    e.i32(s.tid);
    e.i32(s.id);
    e.u64(s.clear_child_tid);
    e.u64(s.robust.0);
    e.u64(s.robust.1);
    e.u64(s.slack.0);
    e.u64(s.slack.1);
    e.u64(s.mask);
    e.bool(s.saved_mask.is_some());
    e.u64(s.saved_mask.unwrap_or(0));
    e.u64(s.altstack.ss_sp);
    e.i32(s.altstack.ss_flags);
    e.u64(s.altstack.ss_size);
    let taken = thread::take_own_pending();
    save_signals(e, &taken);
    taken
}

/// The signals [`save_thread`] took, pending for the calling thread again:
/// the move failed.
pub fn put_back_thread(taken: &[(u64, SigInfo)]) {
    for &(sig, info) in taken {
        thread::post_own(sig, info);
    }
}

/// A thread's state [`save_thread`] wrote, taken by the calling thread
/// (a new host thread of the moved process, or its main thread), which
/// registers under it.
pub fn load_thread(d: &mut Dec) {
    let s = thread::OwnState {
        tid: d.i32(),
        id: d.i32(),
        clear_child_tid: d.u64(),
        robust: (d.u64(), d.u64()),
        slack: (d.u64(), d.u64()),
        mask: d.u64(),
        saved_mask: {
            let some = d.bool();
            let m = d.u64();
            some.then_some(m)
        },
        altstack: crate::Stack { ss_sp: d.u64(), ss_flags: d.i32(), _pad: 0, ss_size: d.u64() },
    };
    let pending = read_signals(d);
    thread::take_own_state(&s, &pending);
}

/// What the process carries besides [`crate::Kernel::save_for_fork`]'s
/// state, which a fork child starts without: the signals pending for the
/// whole process, whether it holds record locks, and which of its opens
/// of the GPU are its parent's.
pub fn save_process(e: &mut Enc) -> Vec<(u64, SigInfo)> {
    let taken = thread::take_process_pending();
    save_signals(e, &taken);
    e.bool(crate::reclocks::held());
    crate::vulkan::device::save_opens(e);
    taken
}

/// The signals [`save_process`] took, pending for the process again: the
/// move failed.
pub fn put_back_process(taken: &[(u64, SigInfo)]) {
    for &(sig, info) in taken {
        thread::post_process(sig, info);
    }
}

/// The pid of the process that started the keeper of the move and ended
/// (0: none): its `SIGCHLD`, which the host kept pending across the exec,
/// is fwe's own, not the program's.
static KEEPERS_PARENT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// In the new image: drop the `SIGCHLD` process `pid`'s end sent.
pub fn drop_child_signal(pid: i32) {
    KEEPERS_PARENT.store(pid, SeqCst);
}

/// Whether host `SIGCHLD` from `pid` is the one [`drop_child_signal`]
/// names (taken: once). Async-signal-safe.
pub fn is_dropped_child_signal(pid: i32) -> bool {
    pid != 0 && KEEPERS_PARENT.compare_exchange(pid, 0, SeqCst, SeqCst).is_ok()
}

/// The state [`save_process`] wrote.
pub fn load_process(d: &mut Dec) {
    for (sig, info) in read_signals(d) {
        thread::post_process(sig, info);
    }
    if d.bool() {
        crate::reclocks::taken();
    }
    crate::vulkan::device::load_opens(d);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_round_trip() {
        let mut r = Regs::default();
        for (i, x) in r.x.iter_mut().enumerate() {
            *x = 0x1000 + i as u64;
        }
        r.sp = 0x7fff_0000;
        r.pc = 0x4000_1234;
        r.pstate = 0x2000_0000;
        for (i, v) in r.fp.v.iter_mut().enumerate() {
            *v = (i as u128) << 70 | 0xabcd;
        }
        r.fp.fpsr = 0x10;
        r.fp.fpcr = 0x0300_0000;
        let mut e = Enc::new();
        save_regs(&mut e, &r);
        let bytes = e.into_bytes();
        let mut d = Dec::new(&bytes);
        let back = read_regs(&mut d);
        d.finish().unwrap();
        assert_eq!(back.x, r.x);
        assert_eq!((back.sp, back.pc, back.pstate), (r.sp, r.pc, r.pstate));
        assert_eq!(back.fp.v, r.fp.v);
        assert_eq!((back.fp.fpsr, back.fp.fpcr), (r.fp.fpsr, r.fp.fpcr));
    }

    #[test]
    fn signals_round_trip_with_their_information() {
        let list = vec![
            (10, SigInfo { code: -1, pid: 42, uid: 1000, value: 7, ..SigInfo::default() }),
            (29, SigInfo { poll: Some((5, 0x41)), ..SigInfo::default() }),
            (17, SigInfo { code: 1, pid: 9, status: 3, ..SigInfo::default() }),
        ];
        let mut e = Enc::new();
        save_signals(&mut e, &list);
        let bytes = e.into_bytes();
        let mut d = Dec::new(&bytes);
        assert_eq!(read_signals(&mut d), list);
        d.finish().unwrap();
    }
}
