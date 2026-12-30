//! The locks a host `fork` MUST NOT copy held.
//!
//! A child of a host `fork` has only the forking thread, and a copy of the
//! parent's memory: a lock another thread held at that instant stays held
//! in the child, which then waits on it for good. [`crate::fork_locked`]
//! holds the kernel lock and the registry locks across the fork for that;
//! the locks listed here are those threads also take outside the kernel
//! lock (a wait without it, as `epoll_pwait` and `read` are made, or an id
//! translated on another thread) that no module's own `hold` covers.
//!
//! They are taken all at once or not at all ([`hold`]): each is tried, and
//! with one busy, those taken are let go and all tried again. So the order
//! code elsewhere takes two of them in never matters.
//!
//! A `Mutex` the child lets go of only tells the host kernel, which knows
//! none of the parent's waiters. A `RwLock` on macOS queues its waiters
//! in their own threads' memory, which the child has a copy of but no
//! thread for, and letting it go walks that queue: so one shared with a
//! fork is a [`ForkRwLock`], which the child replaces with a new lock.

// The one module that holds a `RwLock`: the one a fork's child can let go
// of ([`ForkRwLock`]), which `clippy.toml` makes every other use.
#![allow(clippy::disallowed_types)]

use std::any::Any;
use std::cell::UnsafeCell;
use std::sync::{Mutex, RwLock, RwLockWriteGuard};

/// A lock [`hold`] can take without waiting.
pub trait ForkLock: Sync {
    /// The lock, held until the box is dropped, or `None` while another
    /// thread holds it.
    fn try_take(&'static self) -> Option<Box<dyn Any>>;

    /// Let go of the lock in the child of a fork, given what
    /// [`try_take`](ForkLock::try_take) returned.
    fn release_in_child(&'static self, taken: Box<dyn Any>) {
        drop(taken);
    }
}

impl<T: Send + 'static> ForkLock for Mutex<T> {
    fn try_take(&'static self) -> Option<Box<dyn Any>> {
        match self.try_lock() {
            Ok(g) => Some(Box::new(g)),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(Box::new(p.into_inner())),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }
}

impl<T: Send + 'static> ForkLock for crate::firstlock::Mutex<T> {
    fn try_take(&'static self) -> Option<Box<dyn Any>> {
        match self.try_lock() {
            Ok(g) => Some(Box::new(g)),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(Box::new(p.into_inner())),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }
}

/// A `RwLock` a fork's child can let go of: it gets a new lock with the
/// same data, the copy of the parent's left as it was.
pub(crate) struct ForkRwLock<T>(UnsafeCell<RwLock<T>>);

// SAFETY: [ptr] the inner lock is only ever replaced by the child of a fork,
// whose only thread holds it for writing (`hold`); otherwise it is shared
// as a `RwLock`, which is `Sync` for these `T`.
unsafe impl<T: Send + Sync> Sync for ForkRwLock<T> {}

impl<T> ForkRwLock<T> {
    pub(crate) const fn new(value: T) -> Self {
        ForkRwLock(UnsafeCell::new(RwLock::new(value)))
    }
}

impl<T> std::ops::Deref for ForkRwLock<T> {
    type Target = RwLock<T>;

    fn deref(&self) -> &RwLock<T> {
        // SAFETY: [ptr] replaced only as `release_in_child` says, with no other
        // reference to it alive.
        unsafe { &*self.0.get() }
    }
}

impl<T: Send + Sync + 'static> ForkLock for ForkRwLock<T> {
    fn try_take(&'static self) -> Option<Box<dyn Any>> {
        // For writing: no reader is mid-read in the child either.
        match self.try_write() {
            Ok(g) => Some(Box::new(g)),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(Box::new(p.into_inner())),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    fn release_in_child(&'static self, taken: Box<dyn Any>) {
        let Ok(guard) = taken.downcast::<RwLockWriteGuard<'static, T>>() else {
            return;
        };
        // SAFETY: [ptr] the guard is the write lock of this lock, held by the
        // child's only thread, so nothing else refers to the lock or its
        // data. The data is moved out and the guard forgotten (its unlock
        // would walk the parent's waiters), then the lock is overwritten
        // with a new one holding the data, the old one never dropped.
        unsafe {
            let value = std::ptr::read(&**guard);
            std::mem::forget(guard);
            std::ptr::write(self.0.get(), RwLock::new(value));
        }
    }
}

/// The locks, as [`hold`] takes them.
#[inline(never)]
fn locks() -> Vec<&'static dyn ForkLock> {
    use crate::*;
    let mut v: Vec<&'static dyn ForkLock> = Vec::with_capacity(60);
    // The host's kqueue behind `epoll` (macOS).
    #[cfg(not(target_os = "linux"))]
    v.extend([
        &epoll::INTEREST as &'static dyn ForkLock,
        &epoll::ALIASES,
        &epoll::BPF_WATCHED,
        &epoll::EDGES,
        &epoll::ALWAYS,
        &epoll::HELD,
        &epoll::WRITES,
        &epoll::KINDS,
        &epoll::SPECIAL,
        &scm::PENDING,
        &forward::LISTENERS,
    ]);
    // The room's claims and free ranges (a guest's `munmap` takes them).
    #[cfg(target_os = "macos")]
    v.push(&room::CLAIMS);
    // NT synchronization objects' descriptors and memory (their waits
    // and requests take it without the kernel lock).
    #[cfg(target_os = "macos")]
    v.push(&ntsync::REG);
    // The links one-call lookups go through ([`crate::fs::links`]).
    #[cfg(target_os = "macos")]
    v.push(&fs::links::LINKS);
    // The low ranges given memory (a guest's `mmap` below 4 GiB takes it).
    v.push(&lowmem::GRANTED);
    v.extend([
        &fdstate::STATES as &'static dyn ForkLock,
        &fdstate::PIPES,
        &fdstate::WRITE_ENDS,
        &fdstate::BUFFERS,
        &fdmarks::RECORDS,
        &pidfd::EXITS,
        &uaccess::TABLE,
        &userns::CURRENT,
        &netns::CURRENT,
        &pidns::CURRENT,
        &pidns::RECENT,
        &pidns::THREAD_NUMS,
        &sysvipc::ATTACHED,
        &sysvipc::CURRENT,
        &sysvipc::INITIAL,
        &inotify::INSTANCES,
        &rlimits::LIMITS,
        &seccomp::STATE,
        &creds::ACCESS,
        &creds::IDENTITY,
        &netns::SUNK,
        &net::CORKED,
        &sockstate::TABLE,
        &net::NAMES,
        &net::SOCKETS,
        &netlink::SOCKS,
        &nsfd::FDS,
        &mqueue::DESCRIPTORS,
        &mqueue::HELD,
        &crate::filestore::desc::DESCS,
        &crate::filestore::desc::HELD,
        &crate::filestore::desc::PLACES,
        &crate::filestore::desc::SYNCING,
        &atime::NOATIME_FDS,
        &modes::SETID_FILES,
        &modes::CAPS_FILES,
        &modes::READ,
        &tmpfile::NAMES,
        &aio::CTXS,
        &landlock::DOMAIN,
        &landlock::RULESETS,
        &mountapi::CONTEXTS,
        &mountapi::TREES,
        &mountwatch::WATCHES,
        &posixtimer::NOTIFY,
        &ptrace::PENDING,
        &ptrace::THREADS,
        &procreg::OWN_AFFINITY,
        &fdtable::LIMIT,
        &keys::INHERIT,
        &fs::PREOPENED,
        &maps::OUTBOX,
        &thread::ROBUST,
        &thread::TID_BLOCK_LEFT,
        &crate::vulkan::objects::OBJECTS,
        &crate::vulkan::device::FILES,
        &crate::vulkan::null::DEVICES,
        &crate::vulkan::null::TEMPLATES,
        &crate::vulkan::hostcopy::HELPERS,
        &crate::vulkan::transient::IMAGES,
        &crate::vulkan::transient::LAZY,
    ]);
    // Locks threads take outside the kernel lock, each module's.
    for locks in [
        ns::fork_locks(),
        fdmarks::fork_locks(),
        fdgroup::fork_locks(),
        inotify::fork_locks(),
        layercache::fork_locks(),
        thread::fork_locks(),
        net::fork_locks(),
        fsshare::fork_locks(),
        x11::fork_locks(),
        userns::fork_locks(),
        cgroupfs::fork_locks(),
        lazycode::fork_locks(),
        crate::filestore::fs::fork_locks(),
        crate::filestore::data::fork_locks(),
    ] {
        v.extend(locks);
    }
    v.extend(BACKEND.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().copied());
    v
}

/// The backend's locks of the same kind ([`register`]).
// fork: filled at start-up, before a second thread; read by the forking thread.
static BACKEND: Mutex<Vec<&'static dyn ForkLock>> = Mutex::new(Vec::new());

/// Add the backend's lock `lock` to those [`hold`] takes all at once: one
/// its threads take outside the kernel lock, which a fork child that takes
/// it would otherwise find held for good by a thread it lacks (a guest
/// memory copy's, under a futex table's lock; the spare stacks of threads
/// that end). It MUST be registered before a second thread can take it:
/// a fork reads the list as it begins.
pub fn register<L: ForkLock>(lock: &'static L) {
    let mut b = BACKEND.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !b.iter().any(|l| std::ptr::addr_eq(*l as *const dyn ForkLock, lock as *const L)) {
        b.push(lock);
    }
}

/// Run `fork` holding every lock of [`locks`], taken all at once.
pub(crate) fn hold<R>(fork: impl FnOnce() -> R) -> R {
    let all = locks();
    loop {
        let mut held: Vec<Box<dyn Any>> = Vec::with_capacity(all.len());
        for &l in &all {
            match l.try_take() {
                Some(g) => held.push(g),
                None => break,
            }
        }
        if held.len() == all.len() {
            let parent = crate::host::pid();
            let r = fork();
            // SAFETY: as above.
            if crate::host::pid() != parent {
                for (&l, g) in all.iter().zip(held) {
                    l.release_in_child(g);
                }
            } else {
                drop(held);
                // The descriptor numbers among them: answers a wake handler
                // put off meanwhile ([`crate::fdtable::numbers_held`]).
                crate::signote::numbers_let_go();
            }
            return r;
        }
        drop(held);
        std::thread::yield_now();
    }
}

#[cfg(test)]
mod tests {
    /// Every static lock of the kernel's sources is held across a fork (in
    /// [`super::locks`], or its module's `fork_locks`), or says why it need
    /// not be: a `// fork:` line above it. One added with neither is a lock
    /// a fork child can find held for good.
    #[test]
    fn every_static_lock_is_held_across_a_fork_or_says_why_not() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let forklock = std::fs::read_to_string(src.join("forklock.rs")).unwrap();
        let mut files = vec![src.clone()];
        let mut missing = Vec::new();
        while let Some(at) = files.pop() {
            if at.is_dir() {
                files.extend(std::fs::read_dir(&at).unwrap().map(|e| e.unwrap().path()));
                continue;
            }
            if at.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let rel = at.strip_prefix(&src).unwrap().with_extension("");
            let module = rel.to_string_lossy().trim_end_matches("/mod").replace('/', "::");
            if at.file_name().is_some_and(|n| n == "tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&at).unwrap();
            let own = text[text.find("fn fork_locks").unwrap_or(text.len())..].to_string();
            let lines: Vec<&str> = text.lines().collect();
            // The module's own code, not its tests: a top-level item under
            // a `cfg` naming `test` is skipped to its closing brace.
            let mut in_test = false;
            for (i, line) in lines.iter().enumerate() {
                if line.starts_with("#[cfg(") && line.contains("test") && !line.contains("not(test")
                {
                    in_test = true;
                }
                if in_test {
                    // Its end: a closing brace, or a one-line item.
                    let top = !line.starts_with([' ', '#', '/']);
                    if *line == "}" || top && line.ends_with(';') {
                        in_test = false;
                    }
                    continue;
                }
                let l = line.trim_start();
                let l =
                    l.strip_prefix("pub(crate) ").or_else(|| l.strip_prefix("pub ")).unwrap_or(l);
                let Some(decl) = l.strip_prefix("static ") else { continue };
                let Some((name, ty)) = decl.split_once(':') else { continue };
                if !(ty.contains("Mutex<") || ty.contains("RwLock<")) {
                    continue;
                }
                let held = forklock.contains(&format!("{module}::{name}"))
                    || own.contains(&format!("&{name}"));
                let says = lines[i.saturating_sub(3)..i].iter().any(|l| l.contains("// fork:"));
                if !held && !says {
                    missing.push(format!("{module}::{name}"));
                }
            }
        }
        assert!(
            missing.is_empty(),
            "static locks neither held across a fork nor saying why: {missing:?}"
        );
    }
}
