//! Address spaces fwe's processes share ([`fwe_kernel::mmgroup`]), kept
//! alike through Mach.
//!
//! Each member holds a send right to every other member's task port and
//! helper port. A member's helper thread serves the others' messages: a
//! change of the address space ([`share`]), which it makes its own process's
//! with the memory mapped from the sender's task ([`Remote`]); a new member;
//! a member that left.
//!
//! A clone that makes a member ([`prepare`], [`admit`], [`joined`]) hands
//! the child a receive right of its maker's as its bootstrap port, as the
//! VM backend's fork does: the child sends its task and helper there, and
//! the answer carries the real bootstrap port and every member's ports. A
//! VM process's clone child, a new fwe the VM backend starts, is given
//! that right in its hand-off instead ([`join_spawned`]), and its changes
//! carry the VM's records, which the members make theirs themselves
//! (`crate::hv`'s groups).

use crate::mach::{
    Header, KERN_SUCCESS, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_MSGH_BITS_COMPLEX,
    MACH_PORT_RIGHT_RECEIVE, MACH_RCV_INVALID_NAME, MACH_RCV_MSG, MACH_RCV_PORT_CHANGED,
    MACH_RCV_PORT_DIED, MACH_RCV_TIMED_OUT, MACH_RCV_TIMEOUT, MACH_SEND_INVALID_DEST,
    MACH_SEND_MSG, MACH_SEND_TIMEOUT, Ool, Port, Received, TASK_BOOTSTRAP_PORT, VM_FLAGS_FIXED,
    VM_FLAGS_OVERWRITE, VM_INHERIT_COPY, bootstrap_port, fileport_makefd, fileport_makeport,
    mach_msg, mach_port_allocate, mach_port_deallocate, mach_port_insert_right, mach_port_mod_refs,
    mach_vm_protect, mach_vm_remap, task, task_get_special_port, task_set_special_port,
};
use fwe_kernel::mm::region::regions_of as regions;
use fwe_kernel::mmgroup::Change;
use std::sync::Mutex;

/// The `msgh_id`s of the messages: a change of the address space, a new
/// member, a member that left, an answer, and a clone child's first word
/// to its maker.
const CHANGE_ID: i32 = 0x6677_6d01;
const JOIN_ID: i32 = 0x6677_6d02;
const LEAVE_ID: i32 = 0x6677_6d03;
const ANSWER_ID: i32 = 0x6677_6d04;
const HELLO_ID: i32 = 0x6677_6d05;
const FLUSH_ID: i32 = 0x6677_6d06;
const VM_CHANGE_ID: i32 = 0x6677_6d07;

/// How long a clone's maker and child wait for each other's message, and
/// how often a member waiting for another's answer looks whether it ended.
const HANDOFF_MS: u32 = 10_000;
const LOOK_MS: u32 = 1_000;

/// Another member: its host pid, its task port and its helper's port
/// (send rights).
#[derive(Clone, Copy, Debug)]
struct Member {
    pid: i32,
    task: Port,
    helper: Port,
}

/// This process's part in its group: the other members, and its helper's
/// receive right.
struct Group {
    members: Vec<Member>,
    rx: Port,
}

static GROUP: Mutex<Option<Group>> = Mutex::new(None);

fn group() -> std::sync::MutexGuard<'static, Option<Group>> {
    GROUP.lock().unwrap_or_else(|e| e.into_inner())
}

/// A message between members: two descriptors (ports, bytes), then a pid
/// and a word.
#[repr(C, packed(4))]
#[derive(Clone, Copy, Default)]
struct Message {
    header: Header,
    descriptors: u32,
    ports: Ool,
    data: Ool,
    pid: i32,
    word: u64,
}
const _: () = assert!(size_of::<Message>() == 72 && std::mem::offset_of!(Message, word) == 64);

/// An answer: a result (0, or a Linux errno).
#[repr(C, packed(4))]
#[derive(Clone, Copy, Default)]
struct Answer {
    header: Header,
    result: i32,
}
const _: () = assert!(size_of::<Answer>() == 28);

/// A receive right of this task's, with a send right made from it.
fn new_port() -> Result<Port, i32> {
    let mut p: Port = 0;
    // SAFETY: [ffi] allocating a port of this task's and a send right to it.
    unsafe {
        if mach_port_allocate(task(), MACH_PORT_RIGHT_RECEIVE, &mut p) != KERN_SUCCESS {
            return Err(fwe_abi::errno::ENOMEM);
        }
        mach_port_insert_right(task(), p, p, MACH_MSG_TYPE_MAKE_SEND);
    }
    Ok(p)
}

/// Let go of receive right `p` and its send right.
fn drop_port(p: Port) {
    // SAFETY: [ffi] rights of this task's own, no longer used.
    unsafe {
        mach_port_deallocate(task(), p);
        mach_port_mod_refs(task(), p, MACH_PORT_RIGHT_RECEIVE, -1);
    }
}

/// Let go of send right `p`.
fn drop_send(p: Port) {
    // SAFETY: [ffi] a send right of this task's, no longer used.
    unsafe { mach_port_deallocate(task(), p) };
}

/// Send `to` a message `id` carrying `ports` and `data`, and wait for its
/// answer: its result, or `None` if `to`'s holder ended without one (or
/// before it could be sent, or left the group, its right gone). `pid` is
/// that member's, looked at while waiting. A member that cannot be told
/// otherwise is killed, and is `None` too: one that ran on without the
/// change would no longer have the group's address space.
fn call(to: Port, id: i32, ports: &[Port], data: &[u8], pid: i32) -> Option<i32> {
    let not_told = || {
        if !ended(pid)
            && let Some(p) = fwe_kernel::ids::HostPid::new(pid)
        {
            fwe_kernel::host::kill_process(p, libc::SIGKILL);
        }
        None
    };
    // (A port short a moment: tried again.)
    let Some(reply) = (0..100).find_map(|_| {
        new_port().ok().or_else(|| {
            fwe_kernel::procstore::Busy::new().sleep(std::time::Duration::from_millis(1));
            None
        })
    }) else {
        return not_told();
    };
    let mut m = Message {
        header: Header {
            bits: MACH_MSG_TYPE_COPY_SEND
                | MACH_MSG_TYPE_MAKE_SEND_ONCE << 8
                | MACH_MSGH_BITS_COMPLEX,
            size: size_of::<Message>() as u32,
            remote: to,
            local: reply,
            id,
            ..Header::default()
        },
        descriptors: 2,
        ports: Ool::ports(ports),
        data: Ool::bytes(data),
        pid: fwe_kernel::host::pid().get(),
        word: 0,
    };
    // SAFETY: [ffi] a complete message whose descriptors point at live buffers.
    let kr =
        unsafe { mach_msg(&mut m.header, MACH_SEND_MSG, size_of::<Message>() as u32, 0, 0, 0, 0) };
    if kr != KERN_SUCCESS {
        drop_port(reply);
        return if kr == MACH_SEND_INVALID_DEST { None } else { not_told() };
    }
    let result = loop {
        let mut a = Received::<Answer>::new();
        // SAFETY: [ffi] receiving into a buffer of the size given.
        let kr = unsafe {
            mach_msg(
                &mut a.message.header,
                MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                0,
                size_of::<Received<Answer>>() as u32,
                reply,
                LOOK_MS,
                0,
            )
        };
        if kr == MACH_RCV_TIMED_OUT {
            if ended(pid) {
                break None;
            }
            continue;
        }
        // (Anything else is the notice that the send-once right died
        // unused: its holder ended.)
        let id = a.message.header.id;
        break (kr == KERN_SUCCESS && id == ANSWER_ID).then_some(a.message.result);
    };
    drop_port(reply);
    result
}

/// Answer message `m` (by its send-once right) with `result`.
fn answer(m: &Message, result: i32) {
    let mut a = Answer {
        header: Header {
            bits: MACH_MSG_TYPE_MOVE_SEND_ONCE,
            size: size_of::<Answer>() as u32,
            remote: m.header.remote,
            id: ANSWER_ID,
            ..Header::default()
        },
        result,
    };
    // SAFETY: [ffi] a header and a word, to the send-once right the message
    // came with.
    unsafe {
        mach_msg(
            &mut a.header,
            MACH_SEND_MSG | MACH_SEND_TIMEOUT,
            size_of::<Answer>() as u32,
            0,
            0,
            HANDOFF_MS,
            0,
        )
    };
}

/// Whether host process `pid` has ended.
fn ended(pid: i32) -> bool {
    fwe_kernel::ids::HostPid::new(pid)
        .is_none_or(|p| fwe_kernel::host::probe(p) == fwe_kernel::host::Probe::Gone)
}

// --- Passing changes on ------------------------------------------------------

/// Pass `changes` to every other member, each of which makes them its own
/// before this returns; a member that ended is let go. An errno if one
/// could not.
pub fn share(changes: &[Change]) -> Result<(), i32> {
    let members = match group().as_ref() {
        Some(g) => g.members.clone(),
        None => return Ok(()),
    };
    if members.is_empty() {
        return Ok(());
    }
    let (bytes, held) = Change::encode(changes);
    // This task, which the memory is mapped from, then the files.
    let mut ports = vec![task()];
    for f in &held {
        let mut p: Port = 0;
        // SAFETY: [ffi] a send right naming the file of a descriptor of ours.
        if unsafe { fileport_makeport(std::os::fd::AsRawFd::as_raw_fd(&*f.0), &mut p) } == 0 {
            ports.push(p);
        } else {
            ports.push(0);
        }
    }
    let mut result = Ok(());
    let mut gone = Vec::new();
    for m in &members {
        match call(m.helper, CHANGE_ID, &ports, &bytes, m.pid) {
            Some(0) => {}
            Some(e) => result = Err(e),
            None => gone.push(m.pid),
        }
    }
    for &p in &ports[1..] {
        if p != 0 {
            drop_send(p);
        }
    }
    forget(&gone);
    result
}

/// Pass a VM process's change (its `ports` and `bytes`, which
/// `crate::hv`'s groups make) to every other member, each of which makes
/// it its own before this returns; a member that ended is let go. An
/// errno if one could not.
pub fn share_vm(ports: &[Port], bytes: &[u8]) -> Result<(), i32> {
    let members = match group().as_ref() {
        Some(g) => g.members.clone(),
        None => return Ok(()),
    };
    let mut result = Ok(());
    let mut gone = Vec::new();
    for m in &members {
        match call(m.helper, VM_CHANGE_ID, ports, bytes, m.pid) {
            Some(0) => {}
            Some(e) => result = Err(e),
            None => gone.push(m.pid),
        }
    }
    forget(&gone);
    result
}

/// The instruction cache was invalidated over `[addr, addr + len)`: every
/// other member drops what it translated from there before this returns.
pub fn flush(addr: u64, len: u64) {
    let members = match group().as_ref() {
        Some(g) => g.members.clone(),
        None => return,
    };
    let range = [addr.to_le_bytes(), len.to_le_bytes()].concat();
    let gone: Vec<i32> = members
        .iter()
        .filter(|m| call(m.helper, FLUSH_ID, &[], &range, m.pid).is_none())
        .map(|m| m.pid)
        .collect();
    forget(&gone);
}

/// Let go of the members `pids`, which ended.
fn forget(pids: &[i32]) {
    if pids.is_empty() {
        return;
    }
    if let Some(g) = group().as_mut() {
        g.members.retain(|m| {
            let keep = !pids.contains(&m.pid);
            if !keep {
                drop_send(m.task);
                drop_send(m.helper);
            }
            keep
        });
    }
}

/// Whether another member has memory in host range `[addr, addr + len)`
/// outside `guest` (the guest's, as `(start, end)` pieces): fwe's own.
pub fn others_hold(addr: u64, len: u64, guest: &[(u64, u64)]) -> bool {
    let members = match group().as_ref() {
        Some(g) => g.members.clone(),
        None => return false,
    };
    let outside = |s: u64, e: u64| {
        let mut at = s;
        for &(gs, ge) in guest {
            if ge <= at || gs >= e {
                continue;
            }
            if gs > at {
                return true;
            }
            at = at.max(ge);
        }
        at < e
    };
    // (Another member's room is no more its own than this one's is.)
    members.iter().any(|m| {
        fwe_kernel::mm::region::tags_of(m.task, addr, len)
            .iter()
            .any(|&(s, e, tag)| tag != fwe_kernel::room::TAG && outside(s, e))
    })
}

/// The memory of another member's task, which this process maps its
/// changed ranges from.
struct Remote(Port);

impl fwe_kernel::mm::Source for Remote {
    fn map(&self, host: u64, len: u64, mine: &[(u64, u64)]) -> Result<(), i32> {
        let mut at = host;
        let (mut cur, mut max) = (0, 0);
        // Over this process's guest memory and the room at once; where
        // anything else is (fwe's own), not over it: the remap fails.
        let over = fwe_kernel::mm::uncovered(host, host + len, mine)
            .into_iter()
            .all(|(s, e)| !fwe_kernel::room::taken(s, e - s));
        let flags = if over { VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE } else { VM_FLAGS_FIXED };
        // SAFETY: [guest] maps the source task's memory at the same address
        // here, shared, over this process's guest memory there, which the other
        // member replaced, and the room, which nothing uses.
        let kr = unsafe {
            mach_vm_remap(
                task(),
                &mut at,
                len,
                0,
                flags,
                self.0,
                host,
                0,
                &mut cur,
                &mut max,
                VM_INHERIT_COPY,
            )
        };
        if kr != KERN_SUCCESS || at != host {
            return Err(fwe_abi::errno::ENOMEM);
        }
        // Each piece with the source's protections, and shared with a fork
        // as the source's is (a `MAP_SHARED` mapping, which futexes are
        // keyed on by its memory, not by this process's address).
        for (s, e, prot, shared) in regions(self.0, host, len) {
            // SAFETY: [ffi] memory just mapped here, given the source's
            // protections.
            unsafe { mach_vm_protect(task(), s, e - s, 0, prot) };
            fwe_kernel::mm::region::set_shared_on_fork(s, e - s, shared);
        }
        Ok(())
    }

    fn protections(&self, host: u64, len: u64) -> Result<Vec<(u64, u64, libc::c_int)>, i32> {
        Ok(regions(self.0, host, len).into_iter().map(|(s, e, p, _)| (s, e, p)).collect())
    }
}

// --- The helper ------------------------------------------------------------------

/// Serve the other members' messages on `rx`, for the process's life.
fn serve(rx: Port) {
    loop {
        let mut r = Received::<Message>::new();
        // SAFETY: [ffi] receiving into a buffer of the size given.
        let kr = unsafe {
            mach_msg(
                &mut r.message.header,
                MACH_RCV_MSG,
                0,
                size_of::<Received<Message>>() as u32,
                rx,
                0,
                0,
            )
        };
        // Its receive right destroyed: this process left the group
        // ([`leave`]), and the helper ends.
        if matches!(kr, MACH_RCV_INVALID_NAME | MACH_RCV_PORT_DIED | MACH_RCV_PORT_CHANGED) {
            return;
        }
        if kr != KERN_SUCCESS {
            continue;
        }
        let m = r.message;
        let (bits, descriptors, id) = (m.header.bits, m.descriptors, m.header.id);
        if bits & MACH_MSGH_BITS_COMPLEX == 0 || descriptors != 2 {
            continue;
        }
        // SAFETY: [ffi] the descriptors of a message just received, read once.
        let (ports, data) = unsafe { (m.ports.take_ports(), m.data.take_bytes()) };
        match id {
            CHANGE_ID => {
                let result = adopt(&ports, &data);
                for &p in &ports {
                    if p != 0 {
                        drop_send(p);
                    }
                }
                answer(&m, result);
            }
            VM_CHANGE_ID => {
                let result = adopt_vm(&ports, &data);
                for &p in &ports {
                    if p != 0 {
                        drop_send(p);
                    }
                }
                answer(&m, result);
            }
            FLUSH_ID => {
                if let [a, l] = data.as_chunks::<8>().0 {
                    crate::jit::code_changed(u64::from_le_bytes(*a), u64::from_le_bytes(*l));
                }
                answer(&m, 0);
            }
            JOIN_ID => {
                // The new member's pid is in the bytes: the message's is its
                // maker's, which sends it.
                let joined = data.as_chunks::<4>().0.first().map(|p| i32::from_le_bytes(*p));
                match (&ports[..], joined, group().as_mut()) {
                    (&[t, h], Some(pid), Some(g)) => {
                        g.members.push(Member { pid, task: t, helper: h });
                    }
                    _ => {
                        for &p in &ports {
                            if p != 0 {
                                drop_send(p);
                            }
                        }
                    }
                }
                answer(&m, 0);
            }
            LEAVE_ID => {
                for &p in &ports {
                    drop_send(p);
                }
                forget(&[m.pid]);
                answer(&m, 0);
            }
            _ => {
                for &p in &ports {
                    drop_send(p);
                }
            }
        }
    }
}

/// Make the changes in `data` this process's, its memory from the task in
/// `ports[0]` and the mappings' files in the rest: 0, or a Linux errno.
fn adopt(ports: &[Port], data: &[u8]) -> i32 {
    let Some((&source, files)) = ports.split_first() else { return fwe_abi::errno::EINVAL };
    let files: Vec<Option<fwe_kernel::maps::HeldFile>> = files
        .iter()
        .map(|&p| {
            if p == 0 {
                return None;
            }
            // Out of the guest's range before a guest call can close or
            // replace its number.
            let fd = fwe_kernel::fdtable::made_aside(|| {
                // SAFETY: [ffi] a descriptor made from a file port we were
                // sent.
                unsafe { fileport_makefd(p) }
            })
            .ok()?;
            // SAFETY: [ffi] a fresh descriptor of ours, owned from here.
            let owned =
                unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
            Some(fwe_kernel::maps::HeldFile(std::sync::Arc::new(owned)))
        })
        .collect();
    let changes = match Change::decode(data, &files) {
        Ok(c) => c,
        Err(_) => return fwe_abi::errno::EINVAL,
    };
    // What was translated there goes first; the code that runs by
    // translation there is the sender's after.
    for c in &changes {
        if c.kind != fwe_kernel::mmgroup::Kind::Records {
            let host = fwe_kernel::uaccess::g2h(c.start);
            let _ = crate::jit::changed(host, c.end - c.start);
            if c.kind == fwe_kernel::mmgroup::Kind::Memory {
                crate::prepare::forget(host, c.end - c.start);
            }
        }
    }
    let r = fwe_kernel::mm::adopt(&changes, &Remote(source));
    for c in &changes {
        // A block another thread made meanwhile, of the words before the
        // change, goes too.
        if c.kind != fwe_kernel::mmgroup::Kind::Records {
            let _ = crate::jit::changed(fwe_kernel::uaccess::g2h(c.start), c.end - c.start);
        }
        for &(s, e) in &c.code {
            crate::jit::code(s, e - s);
        }
    }
    match r {
        Ok(()) => 0,
        // Its address space no longer the sender's, which goes on as if it
        // were (reusing what the change let go): the process ends, as a VM
        // member that cannot make a change does.
        Err(e) => {
            crate::trap::report(&format!(
                "fwe: a change of the shared address space failed here (errno {e}): this \
                 process ends\n"
            ));
            // SAFETY: [ffi] ends this process.
            unsafe { libc::raise(libc::SIGKILL) };
            e
        }
    }
}

/// Make a VM process's change this process's: 0, or a Linux errno.
fn adopt_vm(ports: &[Port], data: &[u8]) -> i32 {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    return crate::hv::adopt_change(ports, data);
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        let _ = (ports, data);
        fwe_abi::errno::EINVAL
    }
}

/// Start this process's helper, serving `rx`.
fn start_helper(rx: Port) -> bool {
    fwe_kernel::host::with_signals_blocked(|| {
        std::thread::Builder::new().name("fwe-mmgroup".into()).spawn(move || serve(rx)).is_ok()
    })
}

// --- Forming and leaving -------------------------------------------------

/// A clone that makes a new member, under way: the group's lock, held
/// from before the fork until the child has joined, and the port the
/// child's first word comes to (its bootstrap port meanwhile).
pub struct Joining {
    held: Option<fwe_kernel::mmgroup::Held>,
    hello: Port,
    real_bootstrap: Port,
    /// The bootstrap port a fork child inherits is `hello` meanwhile.
    swapped: bool,
}

impl Joining {
    /// The port the child's first word comes to: a send right to it, for a
    /// child that is handed it rather than inheriting it.
    pub fn hello(&self) -> Port {
        self.hello
    }
}

/// Before the fork of a clone that shares the address space: this process
/// in a group (one of its own, with its helper, if it was in none), the
/// code it prepared written whole, the group's lock taken, and the child's
/// bootstrap port made the port its first word comes to.
pub fn prepare() -> Result<Joining, i32> {
    prepare_as(true)
}

/// [`prepare`] for a child that is handed the port its first word comes
/// to ([`Joining::hello`]) rather than inheriting it as its bootstrap port:
/// the VM backend's, a new fwe it starts.
pub fn prepare_spawned() -> Result<Joining, i32> {
    prepare_as(false)
}

fn prepare_as(swap: bool) -> Result<Joining, i32> {
    if fwe_kernel::mmgroup::group() == 0 {
        // A group keeps no file views ([`fwe_kernel::mm::own_all_views`]).
        fwe_kernel::mm::own_all_views()?;
        let rx = new_port()?;
        if !start_helper(rx) {
            drop_port(rx);
            return Err(fwe_abi::errno::EAGAIN);
        }
        *group() = Some(Group { members: Vec::new(), rx });
        // (A VM process's threads changing its slab as one in no group
        // finish first.)
        crate::hv::forming(|| {
            let g = fwe_kernel::mmgroup::new_group();
            fwe_kernel::mmgroup::set_group(g);
            fwe_kernel::sharedfutex::group_formed(g);
        });
    }
    let held = fwe_kernel::mmgroup::lock();
    // No member owes another's pages writes: each writes its own stubs.
    fwe_kernel::lazycode::settle(0, u64::MAX);
    let hello = new_port()?;
    let mut real_bootstrap: Port = 0;
    // SAFETY: [ffi] reading this task's bootstrap port and setting the one a
    // fork child inherits, put back by `admit` once the fork is made.
    unsafe {
        task_get_special_port(task(), TASK_BOOTSTRAP_PORT, &mut real_bootstrap);
        if swap {
            task_set_special_port(task(), TASK_BOOTSTRAP_PORT, hello);
        }
    }
    Ok(Joining { held, hello, real_bootstrap, swapped: swap })
}

/// In the maker, after the fork (`child` the new process, or failed): the
/// bootstrap port put back, the child's first word taken, every member told
/// of it, and the child answered with the members.
pub fn admit(j: Joining, child: Option<i32>) {
    if j.swapped {
        // SAFETY: [ffi] putting back the bootstrap port `prepare` replaced.
        unsafe { task_set_special_port(task(), TASK_BOOTSTRAP_PORT, j.real_bootstrap) };
    }
    if let Some(pid) = child {
        welcome(&j, pid);
    }
    drop_port(j.hello);
    drop_send(j.real_bootstrap);
    drop(j.held);
}

fn welcome(j: &Joining, pid: i32) {
    // The child's first word: its task and helper.
    let mut waited = 0;
    let hello = loop {
        let mut r = Received::<Message>::new();
        // SAFETY: [ffi] receiving into a buffer of the size given.
        let kr = unsafe {
            mach_msg(
                &mut r.message.header,
                MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                0,
                size_of::<Received<Message>>() as u32,
                j.hello,
                LOOK_MS,
                0,
            )
        };
        if kr == KERN_SUCCESS && { r.message.header.id } == HELLO_ID {
            // Its descriptors read only if it has them.
            let m = r.message;
            if m.header.bits & MACH_MSGH_BITS_COMPLEX == 0 || { m.descriptors } != 2 {
                return;
            }
            break m;
        }
        waited += LOOK_MS;
        if kr != MACH_RCV_TIMED_OUT || ended(pid) || waited >= HANDOFF_MS {
            return;
        }
    };
    // SAFETY: [ffi] the descriptors of the message just received, read once.
    let (ports, _) = unsafe { (hello.ports.take_ports(), hello.data.take_bytes()) };
    let [child_task, child_helper] = ports[..] else { return };
    let members = group().as_ref().map(|g| g.members.clone()).unwrap_or_default();
    let mut gone = Vec::new();
    for m in &members {
        if call(m.helper, JOIN_ID, &[child_task, child_helper], &pid.to_le_bytes(), m.pid).is_none()
        {
            gone.push(m.pid);
        }
    }
    forget(&gone);
    // The answer: the real bootstrap port, then each member's task and
    // helper (this process's among them), their pids in the bytes.
    let members = group().as_ref().map(|g| g.members.clone()).unwrap_or_default();
    let rx = group().as_ref().map_or(0, |g| g.rx);
    let mut ports = vec![j.real_bootstrap, task(), rx];
    let mut pids = vec![fwe_kernel::host::pid().get()];
    for m in &members {
        ports.extend([m.task, m.helper]);
        pids.push(m.pid);
    }
    let bytes: Vec<u8> = pids.iter().flat_map(|p| p.to_le_bytes()).collect();
    let mut reply = Message {
        header: Header {
            bits: MACH_MSG_TYPE_MOVE_SEND_ONCE | MACH_MSGH_BITS_COMPLEX,
            size: size_of::<Message>() as u32,
            remote: hello.header.remote,
            id: HELLO_ID,
            ..Header::default()
        },
        descriptors: 2,
        ports: Ool::ports(&ports),
        data: Ool::bytes(&bytes),
        pid: fwe_kernel::host::pid().get(),
        word: fwe_kernel::mmgroup::group(),
    };
    // SAFETY: [ffi] a complete message whose descriptors point at live buffers.
    let kr = unsafe {
        mach_msg(
            &mut reply.header,
            MACH_SEND_MSG | MACH_SEND_TIMEOUT,
            size_of::<Message>() as u32,
            0,
            0,
            HANDOFF_MS,
            0,
        )
    };
    if kr == KERN_SUCCESS {
        if let Some(g) = group().as_mut() {
            g.members.push(Member { pid, task: child_task, helper: child_helper });
        }
    } else {
        drop_send(child_task);
        drop_send(child_helper);
    }
}

/// In the child of such a clone: the maker's group state forgotten (its
/// rights are the maker's), the lock left to the maker, its own helper
/// started, its task and helper sent to the maker, and the members and
/// real bootstrap port taken from the answer. Whether it joined.
pub fn joined(j: Joining) -> bool {
    if let Some(h) = j.held {
        h.forget_in_child();
    }
    let mut maker: Port = 0;
    // SAFETY: [ffi] reading the bootstrap port the maker gave this process.
    unsafe { task_get_special_port(task(), TASK_BOOTSTRAP_PORT, &mut maker) };
    join(maker, true)
}

/// In a new fwe a VM process started to share its address space: its
/// helper started, its task and helper sent to the maker through `maker`
/// (a send right the hand-off gave it, the maker's [`Joining::hello`]), and
/// the members taken from the answer (its bootstrap port the hand-off's
/// already). Whether it joined.
pub fn join_spawned(maker: Port) -> bool {
    join(maker, false)
}

fn join(maker: Port, take_bootstrap: bool) -> bool {
    let Ok(rx) = new_port() else { return false };
    let Ok(reply) = new_port() else {
        drop_port(rx);
        return false;
    };
    let mut hello = Message {
        header: Header {
            bits: MACH_MSG_TYPE_COPY_SEND
                | MACH_MSG_TYPE_MAKE_SEND_ONCE << 8
                | MACH_MSGH_BITS_COMPLEX,
            size: size_of::<Message>() as u32,
            remote: maker,
            local: reply,
            id: HELLO_ID,
            ..Header::default()
        },
        descriptors: 2,
        ports: Ool::ports(&[task(), rx]),
        data: Ool::bytes(&[]),
        pid: fwe_kernel::host::pid().get(),
        word: 0,
    };
    // SAFETY: [ffi] a complete message whose descriptors point at live buffers.
    let kr = unsafe {
        mach_msg(
            &mut hello.header,
            MACH_SEND_MSG | MACH_SEND_TIMEOUT,
            size_of::<Message>() as u32,
            0,
            0,
            HANDOFF_MS,
            0,
        )
    };
    drop_send(maker);
    if kr != KERN_SUCCESS {
        drop_port(reply);
        drop_port(rx);
        return false;
    }
    let mut r = Received::<Message>::new();
    // The maker's answer, however long a busy host keeps it: waited for
    // while the maker lives. One that gives up drops the reply's right,
    // and the host's notice of that ends the wait as well.
    let maker_pid = fwe_kernel::host::parent_pid().map_or(0, |p| p.get());
    let kr = loop {
        // SAFETY: [ffi] receiving into a buffer of the size given.
        let kr = unsafe {
            mach_msg(
                &mut r.message.header,
                MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                0,
                size_of::<Received<Message>>() as u32,
                reply,
                LOOK_MS,
                0,
            )
        };
        if kr != MACH_RCV_TIMED_OUT || maker_pid <= 1 || ended(maker_pid) {
            break kr;
        }
    };
    drop_port(reply);
    let m = r.message;
    let (bits, id) = (m.header.bits, m.header.id);
    if kr != KERN_SUCCESS
        || bits & MACH_MSGH_BITS_COMPLEX == 0
        || { m.descriptors } != 2
        || id != HELLO_ID
    {
        drop_port(rx);
        return false;
    }
    // SAFETY: [ffi] the descriptors of the message just received, read once.
    let (ports, bytes) = unsafe { (m.ports.take_ports(), m.data.take_bytes()) };
    let pids: Vec<i32> = bytes.as_chunks::<4>().0.iter().map(|&c| i32::from_le_bytes(c)).collect();
    let Some((&real_bootstrap, pairs)) = ports.split_first() else {
        drop_port(rx);
        return false;
    };
    if take_bootstrap {
        // SAFETY: [ffi] the real bootstrap port back, as this task's and the
        // runtime's.
        unsafe {
            task_set_special_port(task(), TASK_BOOTSTRAP_PORT, real_bootstrap);
            bootstrap_port = real_bootstrap;
        }
    } else {
        drop_send(real_bootstrap);
    }
    let members = pairs
        .as_chunks::<2>()
        .0
        .iter()
        .zip(pids)
        .map(|(&[task, helper], pid)| Member { pid, task, helper })
        .collect();
    *group() = Some(Group { members, rx });
    fwe_kernel::mmgroup::set_group(m.word);
    start_helper(rx)
}

/// The members, held across a fork: no other thread holds them as it is
/// made.
pub struct Hold(std::sync::MutexGuard<'static, Option<Group>>);

/// Hold the members for a fork ([`Hold::forked`] in the child).
pub fn hold() -> Hold {
    Hold(group())
}

impl Hold {
    /// In the fork child: no members (the rights are its parent's). A child
    /// that shares the address space learns them from its maker
    /// ([`joined`]).
    pub fn forked(mut self) {
        *self.0 = None;
    }
}

/// This process leaves its group (it execs or ends): every other member
/// told, under the group's lock.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn leave() {
    if fwe_kernel::mmgroup::group() != 0 {
        leave_group();
    }
}

/// [`leave`], for a member of a group.
#[inline(never)]
fn leave_group() {
    let held = fwe_kernel::mmgroup::lock();
    let Some(Group { members, rx }) = group().take() else {
        fwe_kernel::mmgroup::set_group(0);
        return;
    };
    for m in &members {
        let _ = call(m.helper, LEAVE_ID, &[], &[], m.pid);
        drop_send(m.task);
        drop_send(m.helper);
    }
    // The helper's right: its receive fails and it ends, adopting nothing
    // into what this process becomes (no member sends it a change: each
    // was told, under the lock, that it left).
    drop_port(rx);
    fwe_kernel::mmgroup::set_group(0);
    drop(held);
}
