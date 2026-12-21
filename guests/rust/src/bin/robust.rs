//! Robust mutexes held by a child that ends with `_exit` (a waiter
//! blocked on it wakes), or is killed by a signal; by a child killed by
//! `SIGKILL` while it waits in a call, while it runs its own code, and
//! while another of its threads holds the mutex, and by one that dies of
//! a fault (a thread of this process waiting for the mutex each time,
//! woken); and by a thread that ends with the raw `exit` call (a waiter
//! blocked on it wakes), each locked next with `EOWNERDEAD`, made
//! consistent and locked again. musl
//! leaves these to the kernel's walk of the robust list, which it keeps
//! for process-shared mutexes only. It prints what it observed.
//!
//! The C library calls go straight to the statically linked musl, declared
//! here, so the guest needs no crates.
use std::ffi::{c_int, c_long, c_void};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

const PTHREAD_MUTEX_ROBUST: c_int = 1;
const PTHREAD_PROCESS_SHARED: c_int = 1;
const EOWNERDEAD: c_int = 130;
const SYS_EXIT: c_long = 93;
const SIGTERM: c_int = 15;
const SIGKILL: c_int = 9;
const SYS_GETTID: c_long = 178;
const PROT_RW: c_int = 3;
const MAP_SHARED_ANON: c_int = 0x01 | 0x20;

/// Room for musl's `pthread_mutex_t` (40 bytes) and its attributes.
#[repr(C, align(8))]
struct Mutex([u8; 48]);
#[repr(C, align(8))]
struct Attr([u8; 8]);

unsafe extern "C" {
    fn pthread_mutexattr_init(a: *mut Attr) -> c_int;
    fn pthread_mutexattr_setrobust(a: *mut Attr, robust: c_int) -> c_int;
    fn pthread_mutexattr_setpshared(a: *mut Attr, shared: c_int) -> c_int;
    fn pthread_mutex_init(m: *mut Mutex, a: *const Attr) -> c_int;
    fn pthread_mutex_lock(m: *mut Mutex) -> c_int;
    fn pthread_mutex_unlock(m: *mut Mutex) -> c_int;
    fn pthread_mutex_consistent(m: *mut Mutex) -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn fork() -> c_int;
    fn pipe(fds: *mut c_int) -> c_int;
    fn read(fd: c_int, buf: *mut std::ffi::c_void, n: usize) -> isize;
    fn write(fd: c_int, buf: *const std::ffi::c_void, n: usize) -> isize;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn getpid() -> c_int;
    fn close(fd: c_int) -> c_int;
    fn _exit(code: c_int) -> !;
    fn syscall(nr: c_long, ...) -> c_long;
    fn pthread_create(
        t: *mut usize,
        attr: *const c_void,
        start: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    fn pthread_join(t: usize, ret: *mut *mut c_void) -> c_int;
}

/// The thread id of [`wait_for_lock`], once it runs.
static WAITER: AtomicI32 = AtomicI32::new(0);
/// What [`wait_for_lock`] saw: its owner dead, and the mutex recovered.
static WAITER_SAW: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];
/// In a child of [`ended_holding`]: where it says it holds the mutex, and
/// where it is told to go on.
static HELD_FD: AtomicI32 = AtomicI32::new(-1);
static GO_FD: AtomicI32 = AtomicI32::new(-1);

/// A thread of this process waiting for the mutex at `m`, which a child
/// holds, until it learns its owner died.
extern "C" fn wait_for_lock(m: *mut c_void) -> *mut c_void {
    // SAFETY: a plain call.
    WAITER.store(unsafe { syscall(SYS_GETTID) } as i32, Ordering::SeqCst);
    let (dead, ok) = recover(m.cast());
    WAITER_SAW[0].store(dead, Ordering::SeqCst);
    WAITER_SAW[1].store(ok, Ordering::SeqCst);
    std::ptr::null_mut()
}

/// Wait in a call for good (a read of a pipe this process never writes).
fn block() -> ! {
    let mut p = [0 as c_int; 2];
    let mut b = [0u8; 1];
    // SAFETY: a valid out-array; reads of one byte into a buffer of one.
    unsafe {
        pipe(p.as_mut_ptr());
        loop {
            read(p[0], b.as_mut_ptr().cast(), 1);
        }
    }
}

/// In a child: lock `m`, say so, and wait to be told to go on.
fn lock_and_say(m: *mut Mutex) {
    let mut b = [0u8; 1];
    // SAFETY: the mutex `main` made; buffers of one byte.
    unsafe {
        pthread_mutex_lock(m);
        write(HELD_FD.load(Ordering::SeqCst), b"x".as_ptr().cast(), 1);
        read(GO_FD.load(Ordering::SeqCst), b.as_mut_ptr().cast(), 1);
    }
}

/// A child's thread that holds `m` and waits in a call.
extern "C" fn hold_on_thread(m: *mut c_void) -> *mut c_void {
    lock_and_say(m.cast());
    block()
}

/// How a child of [`ended_holding`] holds the mutex until it ends.
#[derive(Clone, Copy, PartialEq)]
enum Hold {
    /// Waiting in a call.
    InCall,
    /// Running its own code, making no call.
    Spinning,
    /// Another thread of its holds it, waiting in a call, and so does its
    /// main thread.
    OnThread,
    /// It reads memory that is not there.
    Faulting,
}

/// A child that holds `m` as `hold` says, ended by `SIGKILL` (or by its
/// own fault) once a thread of this process waits for the mutex: the
/// signal it ended of, and whether the waiter saw its owner dead and
/// recovered the mutex.
fn ended_holding(m: *mut Mutex, hold: Hold) -> (c_int, bool, bool) {
    let (mut held, mut go) = ([0 as c_int; 2], [0 as c_int; 2]);
    // SAFETY: valid out-arrays and out-pointers; plain calls; buffers of one
    // byte; the threads get the mutex.
    unsafe {
        pipe(held.as_mut_ptr());
        pipe(go.as_mut_ptr());
        let c = fork();
        if c == 0 {
            HELD_FD.store(held[1], Ordering::SeqCst);
            GO_FD.store(go[0], Ordering::SeqCst);
            match hold {
                Hold::OnThread => {
                    let mut t = 0usize;
                    pthread_create(&mut t, std::ptr::null(), hold_on_thread, m.cast());
                    block();
                }
                _ => lock_and_say(m),
            }
            match hold {
                Hold::Spinning => loop {
                    std::hint::spin_loop();
                },
                Hold::Faulting => {
                    let _ = std::ptr::read_volatile(0x10 as *const u64);
                }
                _ => block(),
            }
            _exit(1);
        }
        let mut b = [0u8; 1];
        read(held[0], b.as_mut_ptr().cast(), 1);
        WAITER.store(0, Ordering::SeqCst);
        let mut t = 0usize;
        pthread_create(&mut t, std::ptr::null(), wait_for_lock, m.cast());
        while WAITER.load(Ordering::SeqCst) == 0 {
            std::thread::yield_now();
        }
        asleep(&format!("/proc/self/task/{}/stat", WAITER.load(Ordering::SeqCst)));
        write(go[1], b"g".as_ptr().cast(), 1);
        match hold {
            // Its threads wait in calls by then.
            Hold::InCall | Hold::OnThread => asleep(&format!("/proc/{c}/stat")),
            // It runs its own code by then.
            Hold::Spinning => std::thread::sleep(std::time::Duration::from_millis(100)),
            Hold::Faulting => {}
        }
        if hold != Hold::Faulting {
            kill(c, SIGKILL);
        }
        let mut st = 0;
        waitpid(c, &mut st, 0);
        pthread_join(t, std::ptr::null_mut());
        for fd in held.into_iter().chain(go) {
            close(fd);
        }
        (st & 0x7f, WAITER_SAW[0].load(Ordering::SeqCst), WAITER_SAW[1].load(Ordering::SeqCst))
    }
}

/// Whether the thread [`lock_and_exit`] holds its mutex.
static LOCKED: AtomicBool = AtomicBool::new(false);
/// Whether the main thread, having seen [`LOCKED`], goes on to lock.
static LOCKING: AtomicBool = AtomicBool::new(false);

/// Wait until the thread or process whose `stat` is at `at` sleeps in a
/// blocking call (state `S`), for up to 10 s; past that, say so and go on.
fn asleep(at: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let stat = std::fs::read_to_string(at).unwrap_or_else(|e| e.to_string());
        // The state follows the name, in parentheses.
        if stat.rsplit_once(") ").and_then(|(_, rest)| rest.get(..1)) == Some("S") {
            return;
        }
        if std::time::Instant::now() > deadline {
            eprintln!("{at} never shows a wait: {stat:?}");
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// A thread that locks the mutex at `m`, says so, and once the main thread
/// waits for it ends with the raw `exit` call (so it is never joined:
/// musl's join waits for its own `pthread_exit`).
extern "C" fn lock_and_exit(m: *mut c_void) -> *mut c_void {
    // SAFETY: the mutex `main` made.
    unsafe { pthread_mutex_lock(m.cast()) };
    LOCKED.store(true, Ordering::SeqCst);
    while !LOCKING.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    // SAFETY: a plain call.
    let main = unsafe { getpid() };
    asleep(&format!("/proc/self/task/{main}/stat"));
    // SAFETY: ending only this thread.
    unsafe { syscall(SYS_EXIT, 0 as c_long) };
    std::ptr::null_mut()
}

/// A robust, process-shared mutex in shared memory.
fn robust_mutex() -> *mut Mutex {
    // SAFETY: a fresh shared mapping holds the mutex; the attribute calls
    // get valid pointers.
    unsafe {
        let m = mmap(std::ptr::null_mut(), 4096, PROT_RW, MAP_SHARED_ANON, -1, 0).cast::<Mutex>();
        let mut a = Attr([0; 8]);
        pthread_mutexattr_init(&mut a);
        pthread_mutexattr_setrobust(&mut a, PTHREAD_MUTEX_ROBUST);
        pthread_mutexattr_setpshared(&mut a, PTHREAD_PROCESS_SHARED);
        pthread_mutex_init(m, &a);
        m
    }
}

/// Lock `m`, expecting its owner dead: whether the lock said so, and
/// whether it could be made consistent, unlocked and locked again.
fn recover(m: *mut Mutex) -> (bool, bool) {
    // SAFETY: a mutex `robust_mutex` made.
    unsafe {
        let dead = pthread_mutex_lock(m) == EOWNERDEAD;
        let ok = pthread_mutex_consistent(m) == 0
            && pthread_mutex_unlock(m) == 0
            && pthread_mutex_lock(m) == 0
            && pthread_mutex_unlock(m) == 0;
        (dead, ok)
    }
}

/// A child that locks `m`, says so, and ends by `end` while holding it,
/// once this process, told to go on, waits (for the mutex or the child).
fn child_holding(m: *mut Mutex, end: fn()) -> c_int {
    let (mut held, mut go) = ([0 as c_int; 2], [0 as c_int; 2]);
    // SAFETY: valid out-arrays; plain calls; buffers of one byte.
    unsafe {
        pipe(held.as_mut_ptr());
        pipe(go.as_mut_ptr());
        let parent = getpid();
        let c = fork();
        if c == 0 {
            pthread_mutex_lock(m);
            write(held[1], b"x".as_ptr().cast(), 1);
            let mut b = [0u8; 1];
            read(go[0], b.as_mut_ptr().cast(), 1);
            asleep(&format!("/proc/{parent}/stat"));
            end();
            _exit(1);
        }
        let mut b = [0u8; 1];
        read(held[0], b.as_mut_ptr().cast(), 1);
        // From here to its wait, this process makes no blocking call.
        write(go[1], b"g".as_ptr().cast(), 1);
        for fd in held.into_iter().chain(go) {
            close(fd);
        }
        c
    }
}

fn main() {
    // A process-shared mutex whose holder exits; this process is waiting
    // for it by then.
    let m = robust_mutex();
    // SAFETY: ending the child.
    let c = child_holding(m, || unsafe { _exit(0) });
    let (dead, ok) = recover(m);
    // SAFETY: reaping the child.
    unsafe { waitpid(c, &mut 0, 0) };
    println!("exited holder: owner dead {dead}, recovered {ok}");

    // One whose holder a signal kills.
    let m = robust_mutex();
    // SAFETY: the child signals itself.
    let c = child_holding(m, || unsafe {
        kill(getpid(), SIGTERM);
    });
    let mut st = 0;
    // SAFETY: reaping the child.
    unsafe { waitpid(c, &mut st, 0) };
    let (dead, ok) = recover(m);
    println!("killed holder: signal {}, owner dead {dead}, recovered {ok}", st & 0x7f);

    // Ended by SIGKILL in a call, running its own code and holding it on
    // another thread, and by a fault, a thread of this process waiting.
    for (what, hold) in [
        ("SIGKILL in a call", Hold::InCall),
        ("SIGKILL running", Hold::Spinning),
        ("SIGKILL, another thread holding", Hold::OnThread),
        ("a fault", Hold::Faulting),
    ] {
        let (sig, dead, ok) = ended_holding(robust_mutex(), hold);
        println!("ended by {what}: signal {sig}, owner dead {dead}, recovered {ok}");
    }

    // A thread's, the thread ending without the C library's help.
    let m = robust_mutex();
    let mut t = 0usize;
    // SAFETY: a valid out-pointer; the thread gets the mutex.
    let started = unsafe { pthread_create(&mut t, std::ptr::null(), lock_and_exit, m.cast()) == 0 };
    while started && !LOCKED.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    LOCKING.store(true, Ordering::SeqCst);
    let (dead, ok) = recover(m);
    println!("thread holder: started {started}, owner dead {dead}, recovered {ok}");
}
