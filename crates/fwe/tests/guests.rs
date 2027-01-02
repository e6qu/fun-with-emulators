//! End-to-end tests: build Linux arm64 programs from `guests/` and run them
//! under `fwe`.
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in these tests' documentation and comments are to be
//! interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only
//! when, they appear in all capitals, as shown here.
//!
//! Assembly guests are assembled with `clang` and linked with the toolchain's
//! `rust-lld` three ways: as static executables above 4 GiB, as static
//! position-independent executables, and (`-low`) at the default low link
//! address, which the native backend rejects cleanly. Rust guests are
//! built for `aarch64-unknown-linux-musl`.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]
// The tests signal the fwe processes they start, and their groups.
#![allow(clippy::disallowed_methods)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Processes are spawned one at a time. The host has no `pipe2`: a pipe the
/// standard library makes for a child is close-on-exec only a moment after
/// it is made, and a child another test spawns in that moment inherits it,
/// holding that guest's output open past its exit.
static SPAWNING: std::sync::Mutex<()> = std::sync::Mutex::new(());

trait Alone {
    fn spawn_alone(&mut self) -> std::io::Result<std::process::Child>;
    /// `output`: standard input empty, output and errors captured.
    fn output_alone(&mut self) -> std::io::Result<Output>;
    fn status_alone(&mut self) -> std::io::Result<std::process::ExitStatus>;
}

impl Alone for Command {
    fn spawn_alone(&mut self) -> std::io::Result<std::process::Child> {
        let _alone = SPAWNING.lock().unwrap_or_else(|e| e.into_inner());
        self.spawn()
    }

    fn output_alone(&mut self) -> std::io::Result<Output> {
        self.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        self.spawn_alone()?.wait_with_output()
    }

    fn status_alone(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.spawn_alone()?.wait()
    }
}

/// How long a guest can run before the harness kills it. A guest
/// finishes in well under a second; a hang (e.g. a thread that never wakes)
/// becomes a fast, visible failure instead of hanging CI.
const GUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// The same for a guest on the hypervisor stand-in, which emulates every
/// instruction (and checks for a stop at every block, the only safe way to
/// stop a Unicorn engine): a guest doing about a second of work natively
/// (`x18spin`) takes about 5 s there alone and over 20 s on a loaded CI
/// runner. Still a fast failure for a hang.
const STANDIN_TIMEOUT: Duration = Duration::from_secs(120);

/// Run a command, killing it if it exceeds [`GUEST_TIMEOUT`]. The returned
/// `Output` has a non-success status on timeout, and its captured output is
/// preserved for the failure message.
///
/// stdout and stderr are drained on their own threads, so a guest that writes
/// a lot (e.g. many `--strace` lines) never blocks on a full pipe.
fn run_bounded(mut cmd: Command) -> Output {
    cmd.stdin(Stdio::null());
    run_bounded_with_stdin(cmd, &[])
}

/// [`run_bounded`] for a command that runs VM processes (the hypervisor
/// backend). A VM process MUST NOT be killed with its VM alive, so the
/// command runs in a process group of its own; on timeout the group gets
/// `SIGTERM`, which every VM process catches to tear its VM down first,
/// and only a leader still alive 5 s later gets `SIGKILL`. Afterwards no
/// process of the group is left (a fork child outliving its test would
/// keep a VM running alongside the next one): the test fails if one is.
fn run_vm_bounded(cmd: Command) -> Output {
    run_vm_bounded_for(cmd, GUEST_TIMEOUT)
}

/// [`run_vm_bounded`] with a time limit of `limit`.
fn run_vm_bounded_for(mut cmd: Command, limit: Duration) -> Output {
    use std::os::unix::process::CommandExt;
    cmd.stdin(Stdio::null()).process_group(0);
    let out = run_bounded_inner(cmd, &[], limit, true);
    // The leader is reaped; anything still in its group outlived it.
    let pgid = out.1;
    let lingering = || {
        // SAFETY: [ffi] signal 0 only checks whether the group has members.
        unsafe { libc::killpg(pgid, 0) == 0 }
    };
    if lingering() {
        // SAFETY: [ffi] asking the leftover processes to end (and tear down).
        unsafe { libc::killpg(pgid, libc::SIGTERM) };
        let start = Instant::now();
        while lingering() && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        // What the guest wrote before, which the failure is to be read by.
        eprintln!(
            "--- the guest's output ({}):\n{}\n--- its standard error:\n{}",
            out.0.status,
            String::from_utf8_lossy(&out.0.stdout),
            String::from_utf8_lossy(&out.0.stderr)
        );
        panic!("a process of the guest outlived it (process group {pgid})");
    }
    out.0
}

/// Like [`run_bounded`], but feeds `input` to the guest's standard input
/// (written on its own thread so a guest that does not read it cannot wedge
/// the test).
fn run_bounded_with_stdin(cmd: Command, input: &[u8]) -> Output {
    run_bounded_for(cmd, input, GUEST_TIMEOUT)
}

/// Like [`run_bounded_with_stdin`], with a time limit of `limit` (for a real
/// program's workload that starts many processes).
fn run_bounded_for(cmd: Command, input: &[u8], limit: Duration) -> Output {
    run_bounded_inner(cmd, input, limit, false).0
}

/// At a timeout, or once processes outlive the guest holding its output:
/// the processes of the guest's process group `pgid` (a VM's fork
/// children among them), and those running under the guest's root that
/// left it (a daemon's double fork, as podman's conmon), each sampled
/// ([`sample_process`]). They are left running (a daemon the test
/// goes on using among them).
fn sample_strays(cmd: &Command, pgid: u32) {
    sample_group(root_of(cmd).as_deref(), pgid);
}

/// The root `cmd` (an fwe command) names with `--root`, if any.
fn root_of(cmd: &Command) -> Option<String> {
    let args: Vec<_> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
    let root = args.iter().position(|a| a == "--root");
    root.and_then(|i| args.get(i + 1)).cloned()
}

/// [`sample_strays`] of process group `pgid`, whose guests run under
/// `root` where it is known.
fn sample_group(root: Option<&str>, pgid: u32) {
    let Ok(ps) = Command::new("ps").args(["-A", "-o", "pid=,ppid=,pgid=,command="]).output_alone()
    else {
        return;
    };
    let listing = String::from_utf8_lossy(&ps.stdout);
    let procs: Vec<(i32, i32, i32, String)> = listing
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let pid = f.next()?.parse().ok()?;
            let ppid = f.next()?.parse().ok()?;
            let group = f.next()?.parse().ok()?;
            Some((pid, ppid, group, f.collect::<Vec<_>>().join(" ")))
        })
        .collect();
    // The guest's first process's descendants: a VM's fork children name
    // no root, and one that made a session of its own (runsc's sandbox,
    // and the stubs it makes) has left the group.
    let mut descendants = std::collections::BTreeSet::from([pgid as i32]);
    loop {
        let more: Vec<i32> = procs
            .iter()
            .filter(|p| descendants.contains(&p.1) && !descendants.contains(&p.0))
            .map(|p| p.0)
            .collect();
        if more.is_empty() {
            break;
        }
        descendants.extend(more);
    }
    for (pid, _, group, command) in &procs {
        // The guest's group and descendants, and any process of its root
        // that left both (one reparented as its parent ended).
        let ours = *group == pgid as i32
            || descendants.contains(pid)
            || root.is_some_and(|r| command.contains(r));
        if !ours || !command.contains("fwe") {
            continue;
        }
        let (pid, command) = (*pid, command.as_str());
        sample_process(pid, command, "fwe_");
        // Its Unix sockets as the host has them: each one's address and
        // its peer's (`->0x…`), or none where the peer has gone.
        if let Ok(out) =
            Command::new("lsof").args(["-a", "-U", "-p", &pid.to_string()]).output_alone()
        {
            eprintln!("    host Unix sockets:\n{}", String::from_utf8_lossy(&out.stdout));
        }
    }
    // Each process's signal masks and pending signals, threads and
    // descriptors: the viewer runs in the guest's root, or in one holding
    // the libc it needs alone.
    match root {
        Some(root) => print_guest_view(root),
        None => {
            static VIEWS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = VIEWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let libc_root = libc_rootfs(Libc::Musl, &format!("view{n}"));
            print_guest_view(&libc_root.to_string_lossy());
            let _ = std::fs::remove_dir_all(&libc_root);
        }
    }
    print_records();
}

/// fwe's process store as it stands (`fwe --probe records`): each
/// process's record and entries, a write under way, the locks held.
fn print_records() {
    if let Ok(out) =
        Command::new(env!("CARGO_BIN_EXE_fwe")).args(["--probe", "records"]).output_alone()
    {
        eprintln!(
            "--- fwe's process store:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// What the guest's processes are as the guest sees them, read from fwe's
/// `/proc` in root `root` (`guests/c/procview.c`, built for the root's
/// libc, which runs in any root): each one's command line, state, pending
/// and blocked signals, descriptors and threads (each with the call it is
/// in), and the Unix sockets. Bounded at 60 s, the viewer killed past it.
fn print_guest_view(root: &str) {
    let libc = if Path::new(root).join("lib/ld-musl-aarch64.so.1").exists() {
        Libc::Musl
    } else {
        Libc::Glibc
    };
    let viewer = build_c_dynamic("procview", libc, true);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.args(["--root", root]).arg(&viewer);
    // Into a file, which never fills as a pipe would.
    let file = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("guest-view-{}.txt", std::process::id()));
    let Ok(out) = std::fs::File::create(&file) else { return };
    let Ok(err) = out.try_clone() else { return };
    cmd.stdin(Stdio::null()).stdout(out).stderr(err);
    let Ok(mut child) = cmd.spawn_alone() else { return };
    let start = Instant::now();
    while child.try_wait().ok().flatten().is_none() {
        if start.elapsed() > Duration::from_secs(60) {
            let _ = child.kill();
            eprintln!("--- the guest's view took over 60 s; killed");
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.wait();
    let view = std::fs::read(&file).unwrap_or_default();
    let _ = std::fs::remove_file(&file);
    eprintln!(
        "--- the guest's processes as the guest sees them:\n{}",
        String::from_utf8_lossy(&view)
    );
}

/// Process `pid` (`command`) sampled: its host threads' stacks, kept in
/// `target/tmp/samples` for CI to keep, and printed: each thread, with the
/// innermost frame of its heaviest stack whose line holds `frames` (fwe's
/// `fwe_`, or a library's prefix for a host program), and that stack's
/// innermost frame of all where it is another (the lock or host call the
/// thread waits in, called from code inlined into that frame).
fn sample_process(pid: i32, command: &str, frames: &str) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("samples");
    let _ = std::fs::create_dir_all(&dir);
    let file = dir.join(format!("sample-{pid}.txt"));
    let _ = Command::new("sample")
        .arg(pid.to_string())
        .arg("1")
        .arg("-file")
        .arg(&file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status_alone();
    eprintln!("--- {pid} {command}");
    let text = std::fs::read_to_string(&file).unwrap_or_default();
    let short = |l: &str| l.trim_start_matches([' ', '+', '!', ':', '|']).trim().to_string();
    // A frame's depth: the tree's marks before its count. `sample` lists a
    // thread's heaviest stack first, a frame below its caller; the first
    // frame no deeper than the one before begins another stack.
    let depth = |l: &str| l.len() - l.trim_start_matches([' ', '+', '!', ':', '|']).len();
    // The thread's innermost `frames` frame not printed yet, the last one
    // printed, and the innermost frame of all.
    #[derive(Default)]
    struct Seen<'a> {
        inner: Option<&'a str>,
        shown: Option<&'a str>,
        leaf: Option<&'a str>,
    }
    let flush = |seen: &mut Seen| {
        if let Some(l) = seen.inner.take() {
            eprintln!("      {}", short(l));
            seen.shown = Some(l);
        }
        if let Some(l) = seen.leaf.take()
            && seen.shown != Some(l)
        {
            eprintln!("      in {}", short(l));
        }
        *seen = Seen::default();
    };
    // The main thread's whole chain of such frames (the call it is in,
    // through which path), each other thread's innermost.
    let mut threads = 0;
    let mut seen = Seen::default();
    let mut deepest = 0;
    let mut heaviest_done = false;
    for l in text.lines().take_while(|l| !l.starts_with("Total number in stack")) {
        if l.contains("Thread_") {
            flush(&mut seen);
            threads += 1;
            deepest = depth(l);
            heaviest_done = false;
            eprintln!("    {}", l.trim());
            continue;
        }
        if threads == 0 || heaviest_done || l.trim().is_empty() {
            continue;
        }
        if depth(l) <= deepest {
            heaviest_done = true;
            continue;
        }
        deepest = depth(l);
        seen.leaf = Some(l);
        if l.contains(frames) {
            if threads == 1 {
                eprintln!("      {}", short(l));
                seen.shown = Some(l);
            } else {
                seen.inner = Some(l);
            }
        }
    }
    flush(&mut seen);
    signal_state(pid);
}

/// Each host thread of process `pid` with its blocked and pending host
/// signals (macOS's `sigset_t`, bit `n - 1` for signal `n`), which neither
/// `sample` nor `ps` shows: a wake that never lands shows pending. Read by
/// attaching `lldb` and calling `pthread_sigmask` and `sigpending` on each
/// thread, each call bounded at 2 s and run on its thread alone; after the
/// sample, as a call interrupts the thread's wait. Only on CI (`CI` set),
/// whose runners let their user attach a debugger to its own processes
/// with no prompt (bounded at 60 s, and lldb's error said if it cannot),
/// and never where VMs run on the real framework (`FWE_HV_TESTS`): a
/// debugger stopping a process with a VM alive is not done.
fn signal_state(pid: i32) {
    if std::env::var_os("CI").is_none() || std::env::var_os("FWE_HV_TESTS").is_some() {
        return;
    }
    let each = "script [print('      thread %d %s: blocked %#x, pending %#x' % (t.GetIndexID(), \
        t.GetName() or '', t.GetFrameAtIndex(0).EvaluateExpression('unsigned int m = 0; \
        (void)pthread_sigmask(1, (void *)0, &m); m', o).GetValueAsUnsigned(), \
        t.GetFrameAtIndex(0).EvaluateExpression('unsigned int s = 0; (void)sigpending(&s); s', \
        o).GetValueAsUnsigned())) for t in lldb.process]";
    let attach = format!("process attach -p {pid}");
    let mut lldb = Command::new("lldb");
    lldb.args(["--batch", "-o", attach.as_str()]);
    lldb.args(["-o", "script o = lldb.SBExpressionOptions()"]);
    lldb.args(["-o", "script o.SetTimeoutInMicroSeconds(2000000)"]);
    lldb.args(["-o", "script o.SetTryAllThreads(False)"]);
    lldb.args(["-o", each, "-o", "process detach"]);
    let out = run_bounded_for(lldb, &[], Duration::from_secs(60));
    eprintln!("    host signals, blocked and pending, by thread:");
    let text = String::from_utf8_lossy(&out.stdout);
    let threads: Vec<&str> = text.lines().filter(|l| l.starts_with("      thread ")).collect();
    for line in &threads {
        eprintln!("{line}");
    }
    if threads.is_empty() {
        eprintln!("      (none read: {})", String::from_utf8_lossy(&out.stderr).trim());
    }
}

/// Below this share of the host's memory available (macOS's
/// `kern.memorystatus_level`, in percent), no guest starts and a running
/// one is ended: a Mac out of memory can panic (its compressor), taking
/// the machine with it.
const MEMORY_FLOOR: i64 = 20;

/// Above this share of the host's memory wired (percent), likewise: wired
/// memory is never compressed or paged out, and a host with this much
/// wired can panic.
const WIRED_CEILING: i64 = 50;

/// Why the host is too short of memory to run a guest, if it is.
fn host_short_of_memory() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let number = |name: &std::ffi::CStr| -> i64 {
            let mut v = 0u64;
            let mut len = std::mem::size_of::<u64>();
            // SAFETY: [ffi] a NUL-terminated name and an out-buffer of `len`
            // bytes, which the call fills with as many as the value has.
            let r = unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    (&mut v as *mut u64).cast(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            assert_eq!(r, 0, "sysctl {name:?}");
            // (Little-endian: a 4-byte value fills the low bytes.)
            v as i64
        };
        let level = number(c"kern.memorystatus_level");
        let total = number(c"hw.memsize");
        let mut stats: libc::vm_statistics64 = fwe_kernel::host::sys::zeroed();
        let mut n = libc::HOST_VM_INFO64_COUNT;
        // SAFETY: [ffi] zeroed bytes are a valid `vm_statistics64`, which the
        // call fills with `n` words at most, for this host.
        let r = unsafe {
            #[allow(deprecated)]
            libc::host_statistics64(
                libc::mach_host_self(),
                libc::HOST_VM_INFO64,
                (&mut stats as *mut libc::vm_statistics64).cast(),
                &mut n,
            )
        };
        assert_eq!(r, 0, "host_statistics64");
        let wired = i64::from(stats.wire_count) * number(c"hw.pagesize");
        let wired_share = wired * 100 / total;
        if level < MEMORY_FLOOR || wired_share > WIRED_CEILING {
            return Some(format!(
                "the host is short of memory: {level}% available (floor {MEMORY_FLOOR}%), \
                 {wired_share}% wired (ceiling {WIRED_CEILING}%)"
            ));
        }
    }
    None
}

/// The guest's output and its pid, killing it after `limit`. With `vm`, the
/// command leads its own process group, and a timeout ends the group gently
/// (see [`run_vm_bounded`]).
fn run_bounded_inner(mut cmd: Command, input: &[u8], limit: Duration, vm: bool) -> (Output, i32) {
    use std::io::{Read, Write};
    use std::os::unix::process::CommandExt;
    // Longer where CI's stress job runs the tests on loaded CPUs
    // (`FWE_TIMEOUT_SCALE`): it looks for races, not for speed.
    let scale = std::env::var("FWE_TIMEOUT_SCALE").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let limit = limit * scale;
    if let Some(why) = host_short_of_memory() {
        panic!("{why}: not starting {cmd:?}");
    }
    // Its own process group, so a timeout reaches the processes it starts.
    cmd.process_group(0);
    let feed = !input.is_empty();
    if feed {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn_alone().unwrap();
    if feed {
        let mut stdin = child.stdin.take().unwrap();
        let data = input.to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&data);
            // Dropping `stdin` closes it, signalling EOF to the guest.
        });
    }
    // Each pipe read to its end, what came so far kept where the test can
    // take it if a process outliving the guest holds the pipe.
    let reader = |mut from: Box<dyn Read + Send>| {
        let got = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let into = got.clone();
        let thread = std::thread::spawn(move || {
            let mut chunk = vec![0u8; 1 << 16];
            loop {
                match from.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => into.lock().unwrap().extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });
        (thread, got)
    };
    let out_reader = reader(Box::new(child.stdout.take().unwrap()));
    let err_reader = reader(Box::new(child.stderr.take().unwrap()));

    let start = Instant::now();
    let mut timed_out = false;
    let mut short = None;
    let mut looked = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if looked.elapsed() > Duration::from_millis(500) {
            looked = Instant::now();
            short = host_short_of_memory();
        }
        if start.elapsed() > limit || short.is_some() {
            timed_out = short.is_none();
            // What is left of the guest's processes, and what each waits in.
            if let Ok(ps) = Command::new("ps")
                .args(["-o", "pid,ppid,stat,wchan,command", "-g"])
                .arg(child.id().to_string())
                .output_alone()
            {
                eprintln!(
                    "--- the guest's processes at the timeout:\n{}",
                    String::from_utf8_lossy(&ps.stdout)
                );
            }
            sample_strays(&cmd, child.id());
            if vm {
                let pgid = child.id() as i32;
                // SAFETY: [ffi] SIGTERM to the guest's own process group; VM
                // processes catch it and tear their VM down.
                unsafe { libc::killpg(pgid, libc::SIGTERM) };
                let grace = Instant::now();
                while grace.elapsed() < Duration::from_secs(5) {
                    if child.try_wait().unwrap().is_some() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                if child.try_wait().unwrap().is_none() {
                    eprintln!("--- VM guest ignored SIGTERM for 5 s; killing it");
                    let _ = child.kill();
                }
            } else {
                // SAFETY: [ffi] SIGKILL to the guest's own process group.
                unsafe { libc::killpg(child.id() as i32, libc::SIGKILL) };
            }
            break child.wait().unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    if timed_out {
        eprintln!("--- guest timed out after {limit:?} (killed)");
    }
    if let Some(why) = short {
        panic!("{why}: the guest was ended");
    }
    // Readers finish once the pipes close: at the exit of the last process
    // holding them, which might have left the group. One still holding them
    // a while later is reported, with what each such process does, and
    // what came through the pipe so far is the output.
    let mut sampled = false;
    let mut joined = |(reader, got): (
        std::thread::JoinHandle<()>,
        std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    ),
                      which: &str| {
        let start = Instant::now();
        while !reader.is_finished() {
            if start.elapsed() > Duration::from_secs(10) {
                eprintln!("--- a process outlived the guest holding its {which}");
                // Which: every fwe process still running, with its group.
                if let Ok(ps) = Command::new("ps")
                    .args(["-A", "-o", "pid,ppid,pgid,stat,etime,command"])
                    .output_alone()
                {
                    let all = String::from_utf8_lossy(&ps.stdout);
                    let fwe: Vec<&str> = all.lines().filter(|l| l.contains("fwe")).collect();
                    eprintln!("--- fwe processes now:\n{}", fwe.join("\n"));
                }
                if !sampled {
                    sampled = true;
                    sample_strays(&cmd, child.id());
                }
                return std::mem::take(&mut *got.lock().unwrap());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        reader.join().unwrap();
        std::mem::take(&mut *got.lock().unwrap())
    };
    let stdout = joined(out_reader, "standard output");
    let stderr = joined(err_reader, "standard error");
    (Output { status, stdout, stderr }, child.id() as i32)
}

const ASM_GUESTS: &[&str] = &[
    "pacbti",
    "mapfixed",
    "mapfixedmt",
    "hello",
    "exit42",
    "enosys",
    "regs",
    "tpidr",
    "x18",
    "x18spin",
    "x18mem",
    "x18dp",
    "x18ldst",
    "x18pair",
    "x18fault",
    "x18br",
    "x18jump",
    "x18fp",
    "x18pc",
    "x18sig",
    "x18rare",
    "x18spsig",
    "x18spalign",
    "spalign",
    "x18partial",
    "svcimm",
    "fpsig",
    "efault",
    "sigmap",
    "hvsys",
    "pipethread",
    "fileio",
    "sigtest",
    "threadtest",
    "clone3test",
    "execer",
    "execee",
    "forktest",
    "procread",
    "epolltest",
    "eventfdtest",
    "timerfdtest",
    "socketpairtest",
    "jobctl",
    "credtest",
    "signalfdtest",
    "procdir",
];

/// Link address of the fixed-address (ET_EXEC) guests, above macOS's
/// reserved low 4 GiB.
const IMAGE_BASE: &str = "--image-base=0x10000000000";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn out_dir() -> PathBuf {
    repo().join("target/guests")
}

fn run_checked(cmd: &mut Command) {
    let out = cmd.output_alone().unwrap_or_else(|e| panic!("running {cmd:?}: {e}"));
    assert!(
        out.status.success(),
        "{cmd:?} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `out` made by `make`, which writes the path it is given: a name of this
/// process's own beside `out`, which takes `out`'s place once whole. Test
/// processes run side by side (the stress job runs sixteen at once) and
/// build the same guests into `target/guests`: written in place, a linker
/// read an object another process's compiler was still writing, and a
/// program another process's lld was linking anew was gone (lld removes
/// its output before it writes it). A rename leaves a reader the whole old
/// file or the whole new one.
fn made_whole(out: &Path, make: impl FnOnce(&Path)) {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = out.file_name().expect("a file's path").to_string_lossy();
    let part = out.with_file_name(format!(".{name}.{}-{n}.part", std::process::id()));
    make(&part);
    std::fs::rename(&part, out)
        .unwrap_or_else(|e| panic!("{} to {}: {e}", part.display(), out.display()));
}

/// `cmd`, a compiler or linker, run to write `out` (its `-o`), as
/// [`made_whole`] makes it.
fn run_to(cmd: &mut Command, out: &Path) {
    made_whole(out, |part| run_checked(cmd.arg("-o").arg(part)));
}

/// `contents` written to `path`, as [`made_whole`] makes it.
fn write_whole(path: &Path, contents: impl AsRef<[u8]>) {
    made_whole(path, |part| std::fs::write(part, contents).unwrap());
}

fn rust_lld() -> PathBuf {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let sysroot = Command::new(&rustc).args(["--print", "sysroot"]).output_alone().unwrap();
    let sysroot = String::from_utf8(sysroot.stdout).unwrap();
    let host = Command::new(&rustc).args(["--print", "host-tuple"]).output_alone().unwrap();
    let host = String::from_utf8(host.stdout).unwrap();
    Path::new(sysroot.trim()).join("lib/rustlib").join(host.trim()).join("bin/rust-lld")
}

fn build_guests() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let out = out_dir();
        let asm = out.join("asm");
        std::fs::create_dir_all(&asm).unwrap();
        let lld = rust_lld();
        for name in ASM_GUESTS {
            let src = repo().join("guests/asm").join(format!("{name}.S"));
            let obj = asm.join(format!("{name}.o"));
            run_to(
                Command::new("clang").args(["--target=aarch64-linux-gnu", "-c"]).arg(&src),
                &obj,
            );
            run_to(
                Command::new(&lld).args(["-flavor", "gnu", "-static", IMAGE_BASE]).arg(&obj),
                &asm.join(name),
            );
            run_to(
                Command::new(&lld).args(["-flavor", "gnu", "-static"]).arg(&obj),
                &asm.join(format!("{name}-low")),
            );
            run_to(
                Command::new(&lld)
                    .args(["-flavor", "gnu", "-pie", "--no-dynamic-linker"])
                    .arg(&obj),
                &asm.join(format!("{name}-pie")),
            );
        }
        cargo_guests(&out.join("rust"), None);
        out
    })
}

/// Build the Rust guests into target directory `dir` (with `rustflags`
/// for the config's flags, if given), and give the directory their
/// programs are run from: one beside `dir` that only this writes, each
/// program in it taking its place whole ([`made_whole`]). Cargo writes
/// `release/` anew even where nothing changed (it removes a program and
/// links it again), so a test process running a guest from there found
/// it gone as another process's build ran. Builds and the copies they
/// make are one at a time, under a lock on a file beside `dir`.
fn cargo_guests(dir: &Path, rustflags: Option<&str>) -> PathBuf {
    use std::os::fd::AsRawFd;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.with_extension("lock"))
        .unwrap();
    // SAFETY: [ffi] a lock on a file this process holds open, let go as it
    // closes.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut build = Command::new(cargo);
    build
        .args(["build", "--release", "--manifest-path"])
        .arg(repo().join("guests/rust/Cargo.toml"))
        .arg("--target-dir")
        .arg(dir)
        // Cargo reads guests/rust/.cargo/config.toml from the working
        // directory.
        .current_dir(repo().join("guests/rust"));
    // Without the outer build's flags or target settings.
    for (key, _) in std::env::vars() {
        if key.starts_with("CARGO_") || key == "RUSTFLAGS" || key == "RUSTC_WRAPPER" {
            build.env_remove(key);
        }
    }
    if let Some(flags) = rustflags {
        build.env("RUSTFLAGS", flags);
    }
    run_checked(&mut build);
    let built = dir.join("aarch64-unknown-linux-musl/release");
    let bin = dir.with_extension("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for src in std::fs::read_dir(repo().join("guests/rust/src/bin")).unwrap() {
        let src = src.unwrap().path();
        let name = src.file_stem().expect("a guest's source").to_owned();
        let program = std::fs::read(built.join(&name)).unwrap();
        let to = bin.join(&name);
        if std::fs::read(&to).ok().as_ref() != Some(&program) {
            made_whole(&to, |part| {
                std::fs::write(part, &program).unwrap();
                std::fs::set_permissions(part, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                    .unwrap();
            });
        }
    }
    drop(lock);
    bin
}

fn asm_guest(name: &str) -> PathBuf {
    build_guests().join("asm").join(name)
}

fn rust_guest(name: &str) -> PathBuf {
    build_guests().join("rust.bin").join(name)
}

fn fwe(program: &Path, args: &[&str]) -> Output {
    fwe_within(program, args, GUEST_TIMEOUT)
}

/// [`fwe`] with a time limit of `limit`.
fn fwe_within(program: &Path, args: &[&str], limit: Duration) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace").arg(program).args(args).env("FWE_GUEST_VAR", "from-host");
    let out = run_vm_bounded_for(cmd, limit);
    // Shown when a test fails.
    eprintln!("--- {} stderr:\n{}", program.display(), String::from_utf8_lossy(&out.stderr));
    out
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The root filesystem: an assembly guest writes `/probe` under a `--root`
/// directory, which lands in the host directory and nowhere else.
#[test]
fn root_filesystem_confines_writes() {
    for name in ["fileio", "fileio-pie"] {
        let root = std::env::temp_dir().join(format!("fwe-root-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--strace").arg("--root").arg(&root).arg(asm_guest(name));
        let out = run_bounded(cmd);
        eprintln!("--- {name} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(0), "{name}");
        assert_eq!(std::fs::read(root.join("probe")).unwrap(), b"ok\n", "{name}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// A program named by a host path inside the root that is a symbolic link
/// to an absolute path (Alpine's `/bin/sh` to `/bin/busybox`): the link
/// resolves in the root, not on the host.
#[test]
fn root_programs_behind_absolute_links_run() {
    let root = std::env::temp_dir().join(format!("fwe-root-link-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::copy(asm_guest("hello"), root.join("bin/hello")).unwrap();
    std::os::unix::fs::symlink("/bin/hello", root.join("bin/sh")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(root.join("bin/sh"));
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(stdout(&out), "hello from linux\n", "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// A program run through an `O_PATH` descriptor of it
/// (`execveat(fd, "", AT_EMPTY_PATH)`), as crun runs a container's.
#[test]
fn programs_run_through_an_o_path_descriptor() {
    let out = fwe(&rust_guest("args"), &["opath-exec"]);
    assert!(stdout(&out).starts_with("arg[0]=args\narg[1]=after-opath\n"), "{}", stdout(&out));
    assert_eq!(out.status.code(), Some(0));
}

/// A script run by `execve` with no shell between (as `apk` runs its
/// packages' scripts, from a memfd through `fexecve`), or given to fwe
/// itself: its `#!` line's interpreter runs with the line's argument, the
/// script's path (`/dev/fd/N` for a descriptor), then the rest of the
/// arguments.
#[test]
fn scripts_run_their_interpreter() {
    let dir = std::env::temp_dir().join(format!("fwe-script-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let dir = std::fs::canonicalize(&dir).unwrap();
    let me = rust_guest("args");
    let out = fwe(&me, &["script", dir.to_str().unwrap()]);
    let text = stdout(&out);
    let want = format!(
        "arg[0]={}\narg[1]=-a\narg[2]={}/script.sh\narg[3]=one\n",
        me.display(),
        dir.display()
    );
    assert!(text.starts_with(&want), "{text}");
    // The same script given to fwe, with its arguments.
    let out = fwe(&dir.join("script.sh"), &["one"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(stdout(&out).starts_with(&want), "{}", stdout(&out));
    let out = fwe(&me, &["memfd-script"]);
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().take(4).collect();
    assert_eq!(lines[..2], [format!("arg[0]={}", me.display()), "arg[1]=-a".to_string()], "{text}");
    assert!(lines[2].starts_with("arg[2]=/dev/fd/"), "{text}");
    assert_eq!(lines[3], "arg[3]=one", "{text}");
}

/// Build one assembly guest object and link it with the given extra flags.
fn build_asm(name: &str, link_args: &[&str]) -> PathBuf {
    build_asm_as(name, name, link_args)
}

/// [`build_asm`], the program named `bin_name`: one source linked more
/// than one way.
fn build_asm_as(name: &str, bin_name: &str, link_args: &[&str]) -> PathBuf {
    let out = out_dir().join("asm");
    std::fs::create_dir_all(&out).unwrap();
    let obj = out.join(format!("{bin_name}.o"));
    run_to(
        Command::new("clang")
            .args(["--target=aarch64-linux-gnu", "-c"])
            .arg(repo().join("guests/asm").join(format!("{name}.S"))),
        &obj,
    );
    let bin = out.join(bin_name);
    run_to(Command::new(rust_lld()).args(["-flavor", "gnu"]).args(link_args).arg(&obj), &bin);
    bin
}

/// A vendored real libc the dynamic C guests are built and run against.
#[derive(Clone, Copy, Debug)]
enum Libc {
    /// musl: the dynamic linker is itself the shared libc, one self-contained
    /// file (`guests/musl`).
    Musl,
    /// glibc: a separate dynamic linker and shared libc, so the linker maps
    /// `libc.so.6` itself at run time (`guests/glibc`).
    Glibc,
}

impl Libc {
    fn lib_dir(self) -> PathBuf {
        repo().join(match self {
            Libc::Musl => "guests/musl/lib",
            Libc::Glibc => "guests/glibc/lib",
        })
    }

    /// The interpreter path the guest names via PT_INTERP.
    fn interp(self) -> &'static str {
        match self {
            Libc::Musl => "/lib/ld-musl-aarch64.so.1",
            Libc::Glibc => "/lib/ld-linux-aarch64.so.1",
        }
    }

    /// The shared libc object to link the guests against.
    fn libc_so(self) -> PathBuf {
        self.lib_dir().join(match self {
            Libc::Musl => "ld-musl-aarch64.so.1",
            Libc::Glibc => "libc.so.6",
        })
    }
}

/// Build one C guest and link it as a dynamic PIE against the given real libc.
/// With `crt`, the libc's C-runtime startup objects are linked in (for a guest
/// with a normal `main`); without them the guest provides its own `_start`.
/// The guest is compiled freestanding with no host headers, like the assembly
/// guests, so only a bare cross `clang` is needed.
fn build_c_dynamic(name: &str, libc: Libc, crt: bool) -> PathBuf {
    build_c(name, libc, crt, true)
}

/// Like [`build_c_dynamic`], but a non-PIE `ET_EXEC` at the linker's default
/// low address, as distributions build some programs (Debian's `python3`):
/// only the hypervisor backend can run it.
fn build_c(name: &str, libc: Libc, crt: bool, pie: bool) -> PathBuf {
    build_c_as(name, libc, crt, pie, false)
}

/// [`build_c`] for a debugger: unoptimized, with debug information
/// (`-O0 -g`).
fn build_c_debug(name: &str, libc: Libc) -> PathBuf {
    build_c_as(name, libc, true, true, true)
}

/// [`build_c`] as asked, once per test run: tests of one guest run side by
/// side, and one would run the program while another links it anew.
fn build_c_as(name: &str, libc: Libc, crt: bool, pie: bool, debug: bool) -> PathBuf {
    type Built = std::collections::HashMap<(String, u8, bool, bool, bool), PathBuf>;
    static BUILT: std::sync::Mutex<Option<Built>> = std::sync::Mutex::new(None);
    let mut built = BUILT.lock().unwrap_or_else(|e| e.into_inner());
    let key = (name.to_string(), libc as u8, crt, pie, debug);
    if let Some(p) = built.get_or_insert_with(Default::default).get(&key) {
        return p.clone();
    }
    let p = build_c_now(name, libc, crt, pie, debug);
    built.get_or_insert_with(Default::default).insert(key, p.clone());
    p
}

fn build_c_now(name: &str, libc: Libc, crt: bool, pie: bool, debug: bool) -> PathBuf {
    let out = out_dir().join("c");
    std::fs::create_dir_all(&out).unwrap();
    let mut tag =
        if pie { name_suffix(libc).to_string() } else { format!("{}-nopie", name_suffix(libc)) };
    if debug {
        tag.push_str("-g");
    }
    let obj = out.join(format!("{name}-{tag}.o"));
    run_to(
        Command::new("clang")
            .args(if debug { &["-O0", "-g"][..] } else { &["-O2"][..] })
            .args([
                "--target=aarch64-linux-gnu",
                "-fno-stack-protector",
                if pie { "-fPIC" } else { "-fno-pic" },
                "-ffreestanding",
                "-c",
            ])
            .arg(repo().join("guests/c").join(format!("{name}.c"))),
        &obj,
    );
    let bin = out.join(format!("{name}-{tag}"));
    link_c(&obj, &bin, libc, crt, pie);
    bin
}

/// Link object `obj` into `bin`, a dynamic executable against `libc`
/// (with its C runtime's start files where `crt`), a PIE where `pie`.
fn link_c(obj: &Path, bin: &Path, libc: Libc, crt: bool, pie: bool) {
    link_c_with(obj, bin, libc, crt, pie, &[]);
}

/// [`link_c`] with the linker's options `options` besides.
fn link_c_with(obj: &Path, bin: &Path, libc: Libc, crt: bool, pie: bool, options: &[&str]) {
    let lib = libc.lib_dir();
    let interp = format!("--dynamic-linker={}", libc.interp());
    let mut cmd = Command::new(rust_lld());
    cmd.args(["-flavor", "gnu"]).args(options);
    if pie {
        cmd.arg("-pie");
    }
    cmd.arg(&interp);
    // A run-time search path so the glibc linker finds libc.so.6 in the
    // rootfs's /lib; harmless for musl, whose interpreter is the libc itself.
    cmd.arg("-rpath=/lib");
    if crt {
        cmd.arg(lib.join("Scrt1.o")).arg(lib.join("crti.o"));
    }
    // Linking against the shared libc records a NEEDED of its soname, which
    // the interpreter satisfies (musl from itself, glibc by mapping libc.so.6).
    cmd.arg(obj).arg(libc.libc_so());
    if crt {
        if matches!(libc, Libc::Glibc) {
            // glibc links a small static companion beside the shared libc.
            cmd.arg(lib.join("libc_nonshared.a"));
        }
        cmd.arg(lib.join("crtn.o"));
    }
    run_to(&mut cmd, bin);
}

/// `guests/c/smallpages.c`, linked for 4 KiB pages (its segments aligned
/// to 4 KiB, `-z max-page-size=4096`), against musl.
fn build_small_pages() -> PathBuf {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BUILT
        .get_or_init(|| {
            let out = out_dir().join("c");
            std::fs::create_dir_all(&out).unwrap();
            let obj = out.join("smallpages.o");
            run_to(
                Command::new("clang")
                    .args(["-O2", "--target=aarch64-linux-gnu", "-fno-stack-protector", "-fPIC"])
                    .args(["-ffreestanding", "-c"])
                    .arg(repo().join("guests/c/smallpages.c")),
                &obj,
            );
            let bin = out.join("smallpages");
            let options = ["-z", "max-page-size=4096", "-z", "common-page-size=4096"];
            link_c_with(&obj, &bin, Libc::Musl, true, true, &options);
            bin
        })
        .clone()
}

/// `guests/c/lowlinked.c`, a static executable linked at lld's default
/// address below 4 GiB (code built with `-mcmodel=large`, so it holds
/// addresses in `movz`/`movk` too), with its relocations kept
/// (`--emit-relocs`) or not.
fn build_lowlinked(relocs: bool) -> PathBuf {
    static BUILT: std::sync::Mutex<Vec<(bool, PathBuf)>> = std::sync::Mutex::new(Vec::new());
    let mut built = BUILT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, p)) = built.iter().find(|(r, _)| *r == relocs) {
        return p.clone();
    }
    let out = out_dir().join("c");
    std::fs::create_dir_all(&out).unwrap();
    let obj = out.join("lowlinked.o");
    run_to(
        Command::new("clang")
            .args([
                "-O2",
                "--target=aarch64-linux-gnu",
                "-fno-stack-protector",
                "-fno-pic",
                "-ffreestanding",
                "-mcmodel=large",
                "-c",
            ])
            .arg(repo().join("guests/c/lowlinked.c")),
        &obj,
    );
    let bin = out.join(if relocs { "lowlinked-relocs" } else { "lowlinked" });
    let mut cmd = Command::new(rust_lld());
    cmd.args(["-flavor", "gnu", "-static"]);
    if relocs {
        cmd.arg("--emit-relocs");
    }
    run_to(cmd.arg(&obj), &bin);
    built.push((relocs, bin.clone()));
    bin
}

/// An executable linked below 4 GiB whose link kept its relocations runs
/// natively, moved above 4 GiB: its pointers in data, its constructor
/// table and the addresses its code builds all follow it. (Run with the
/// stand-in first, so a program that went to the VM after all would find
/// no real one.)
#[test]
fn a_low_linked_executable_with_its_relocations_runs_moved() {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--hv-standin").arg("--strace").arg(build_lowlinked(true));
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "one two alpha beta target ctor ran above\n", "{err}");
    assert!(!err.contains("runs in the VM"), "{err}");
}

fn name_suffix(libc: Libc) -> &'static str {
    match libc {
        Libc::Musl => "musl",
        Libc::Glibc => "glibc",
    }
}

/// A temporary root filesystem holding the libc's dynamic linker (and, for
/// glibc, the shared libc) at the paths the guests expect.
fn libc_rootfs(libc: Libc, tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("fwe-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("lib")).unwrap();
    let lib = libc.lib_dir();
    match libc {
        Libc::Musl => {
            std::fs::copy(lib.join("ld-musl-aarch64.so.1"), root.join("lib/ld-musl-aarch64.so.1"))
                .unwrap();
        }
        Libc::Glibc => {
            std::fs::copy(
                lib.join("ld-linux-aarch64.so.1"),
                root.join("lib/ld-linux-aarch64.so.1"),
            )
            .unwrap();
            std::fs::copy(lib.join("libc.so.6"), root.join("lib/libc.so.6")).unwrap();
            std::fs::copy(lib.join("libm.so.6"), root.join("lib/libm.so.6")).unwrap();
        }
    }
    root
}

/// A shared glibc root filesystem for running the vendored Debian programs:
/// the dynamic linker and shared libc under `/lib`, plus the extra shared
/// libraries the programs need (e.g. `ls` → `libselinux` → `libpcre2`), built
/// once.
fn debian_root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let root = libc_rootfs(Libc::Glibc, "debian");
        for entry in std::fs::read_dir(repo().join("guests/debian/lib")).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), root.join("lib").join(entry.file_name())).unwrap();
        }
        root
    })
}

/// A vendored Debian coreutils program (see `guests/debian/README.md`).
fn debian_bin(name: &str) -> PathBuf {
    repo().join("guests/debian/bin").join(name)
}

/// Run a vendored Debian program under `fwe` against the glibc root
/// filesystem, feeding `input` to its standard input. `LD_LIBRARY_PATH` points
/// the dynamic linker at the shared libc in the rootfs's `/lib`.
fn run_debian(name: &str, args: &[&str], input: &[u8]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace")
        .arg("--root")
        .arg(debian_root())
        .arg(debian_bin(name))
        .args(args)
        .env_clear()
        .env("LD_LIBRARY_PATH", "/lib")
        .env("HOME", "/")
        .env("PATH", "/bin")
        .env("FOO", "bar");
    let out = run_bounded_with_stdin(cmd, input);
    eprintln!("--- debian {name} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// Synthetic /proc: a guest reads /proc/sys/kernel/ostype and gets "Linux".
#[test]
fn reads_synthetic_proc() {
    for name in ["procread", "procread-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// epoll: a guest registers a pipe's read end for EPOLLIN, writes a byte, and
/// `epoll_pwait` returns exactly one event carrying EPOLLIN and the registered
/// data word (the kqueue translation).
#[test]
fn epoll_round_trip() {
    for name in ["epolltest", "epolltest-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// eventfd: a guest registers a non-blocking eventfd in epoll, confirms it is
/// not ready at count 0, writes 5, sees epoll report it readable with the
/// registered data, and reads the counter back as 5 (the pipe-backed
/// counter).
#[test]
fn eventfd_through_epoll() {
    for name in ["eventfdtest", "eventfdtest-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// timerfd: a guest arms a one-shot timer, blocks in `read`, and gets at least
/// one expiration (the kqueue timer).
#[test]
fn timerfd_fires() {
    for name in ["timerfdtest", "timerfdtest-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// sockets: a guest creates a connected AF_UNIX stream pair with `socketpair`
/// and passes a message through it (fwe applies the type flags and
/// translates the family).
#[test]
fn socketpair_message() {
    for name in ["socketpairtest", "socketpairtest-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// synthetic directory listing: a guest opens `/proc` and finds the `cpuinfo`
/// entry via `getdents64`.
#[test]
fn lists_proc_directory() {
    for name in ["procdir", "procdir-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// credentials: starting as virtual root, a guest drops to uid 1000, confirms
/// `getuid`/`geteuid` report it, and confirms it can no longer regain root.
#[test]
fn virtual_credentials() {
    for name in ["credtest", "credtest-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// signalfd: a guest blocks SIGUSR1, creates a signalfd for it, raises it, and
/// reads the queued `signalfd_siginfo` back.
#[test]
fn signalfd_delivers() {
    for name in ["signalfdtest", "signalfdtest-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// job control: a forked child starts a new session with `setsid` and confirms
/// `getsid(0)` and `getpgid(0)` agree.
#[test]
fn session_and_process_groups() {
    for name in ["jobctl", "jobctl-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// A pty master whose slave's last holder went (guests/c/ptyhup.c): what
/// the slave wrote is still there, through an execve, `poll` reports it
/// and the hang-up, and `read` hands it out, then fails with `EIO` (a
/// duplicate's too), as on Linux (macOS throws it away and reads 0).
#[test]
fn pty_master_reads_what_a_hung_up_slave_left() {
    let prog = build_c("ptyhup", Libc::Musl, true, true);
    // Itself in /bin, with /proc and /dev, to run itself again.
    let root = libc_rootfs(Libc::Musl, "ptyhup");
    for dir in ["bin", "proc", "dev"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::copy(&prog, root.join("bin/ptyhup")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(root.join("bin/ptyhup"));
    let out = run_bounded(cmd);
    assert_eq!(
        stdout(&out),
        "no slave yet: poll 0 revents 0\n\
         child: 0\n\
         after hang-up: poll 1 revents 0x11\n\
         first read: 7\n\
         all read: poll 1 revents 0x10\n\
         next read: -1 errno 5\n\
         a duplicate's read: -1 errno 5\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// fork and wait: a guest forks, the child exits 7, and the parent reaps it
/// and exits with the child's decoded `WEXITSTATUS` (7), which takes the
/// Linux status encoding.
#[test]
fn fork_and_wait() {
    for name in ["forktest", "forktest-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(7), "{name}");
    }
}

/// execve: a guest replaces its image with a second program (from the rootfs)
/// and the new program runs, finding the descriptor its predecessor left open
/// and not the one it marked close-on-exec.
#[test]
fn execve_replaces_program() {
    let root = std::env::temp_dir().join(format!("fwe-exec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::copy(asm_guest("execee-pie"), root.join("execee")).unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace").arg("--root").arg(&root).arg(asm_guest("execer-pie"));
    let out = run_bounded(cmd);
    eprintln!("--- execer stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(stdout(&out), "exec target ran\n");
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// Threads: a guest clones a child that writes a shared counter and exits;
/// the parent joins via the CLONE_CHILD_CLEARTID futex and checks the counter.
/// `clone3`: a thread made from a `struct clone_args` gets the stack, TLS
/// and tid words it names; a too-small structure is `EINVAL` and a pidfd
/// request `ENOSYS`.
#[test]
fn clone3_makes_a_thread() {
    for name in ["clone3test", "clone3test-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

#[test]
fn clone_thread_runs_and_joins() {
    for name in ["threadtest", "threadtest-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// Signal delivery: a guest installs a SIGUSR1 handler, raises it, and the
/// handler (returning through fwe's rt_sigreturn trampoline) sets a flag the
/// program checks before exiting 0.
#[test]
fn signal_handler_runs() {
    for name in ["sigtest", "sigtest-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// The dynamic loader: a PIE executable names an interpreter via PT_INTERP;
/// fwe loads the interpreter (from the rootfs) and hands control to it
/// with AT_ENTRY pointing at the executable, which the interpreter jumps to.
#[test]
fn dynamic_loader_hands_off_to_interpreter() {
    let interp = build_asm("interp", &["-pie", "--no-dynamic-linker"]);
    let dynprog = build_asm("dynprog", &["-pie", "--dynamic-linker=/interp"]);

    let root = std::env::temp_dir().join(format!("fwe-dyn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::copy(&interp, root.join("interp")).unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace").arg("--root").arg(&root).arg(&dynprog);
    let out = run_bounded(cmd);
    eprintln!("--- dynprog stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(stdout(&out), "dynamic handoff ok\n");
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// What a JIT does with the code it writes (guests/c/jitlab.c): calls,
/// returns and indirect calls into static code and back, PC-relative
/// loads with data among the code, x18 kept across system calls, a system
/// call, a blocking call interrupted by a handler with `SA_RESTART`, a signal
/// landing in the code, a tracer's view of a call made from it, a null
/// check's fault seen at its instruction and resumed at a continuation, a
/// `brk` seen at its instruction and stepped past, code patched and run,
/// code copied and run, return addresses that are the code's own, threads
/// running code another thread patches, threads writing data in a page of
/// code they run, W^X toggling, a fork child running and changing code;
/// and the program's memory reads back as it wrote it.
#[test]
fn jit_code_runs_as_the_program_wrote_it() {
    let prog = build_c("jitlab", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitlab");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace").arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    eprintln!("--- jitlab stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        stdout(&out),
        "calls: 90\nindirect: 21\ncall through x30: 9900\npcrel: 30583\nx18: kept\ngetpid: matches\n\
         restart: 1 j, the handler saw the call\n\
         signal: seen in the code\n\
         tracer: pc in the code\n\
         fault: seen at the load, 77\nzero load: the literal read\nbrk: at its instruction 1000 of 1000, 500500\npatch: 1000 of 1000\ncopy: 90 30583\n\
         x16 and x17 across a call: changed in 0 of 1000\n\
         return address: the code's own\nthreads: ok\nwriters: ok\nw^x: 90 2\nread into code's page: 5 6 hello, then 5\ntwo views: 1 2 3\nfile code: getpid matches, memory as written\nbl out: 1001000\nx16 and x17 into the code: 1000 of 1000\nexecute only: 4\ndiscarded: 7, then 0, then 9\nmemory: as written\n\
         fork: child ok, parent 1\n"
    );
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// Every instruction naming `x18` that real binaries hold (Alpine's
/// OpenJDK 25 libjvm.so and Debian 13's git, listed in tools/x18forms; the
/// guest generated from them by tools/x18forms/gen.py), rewritten as fwe
/// rewrites those binaries and run by translation as fwe runs code made at
/// run time, ends as the same instruction does with another register in
/// `x18`'s place.
#[test]
fn x18_instructions_of_a_real_binary_compute_as_with_another_register() {
    let out = out_dir().join("x18forms");
    std::fs::create_dir_all(&out).unwrap();
    let src = out.join("x18forms.c");
    made_whole(&src, |part| {
        run_checked(Command::new("python3").arg(repo().join("tools/x18forms/gen.py")).arg(part))
    });
    let prog = build_old_c(&src, "x18forms", &["-std=gnu11"]);
    let root = libc_rootfs(Libc::Musl, "x18forms");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded_for(cmd, &[], Duration::from_secs(120));
    eprintln!("--- x18forms stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    let text = stdout(&out);
    // Each pass's line: "<what>: <n> of <n> alike", all alike.
    let alike = |what: &str| {
        text.lines().any(|l| {
            let n: Vec<&str> = l.strip_prefix(what).unwrap_or_default().split(' ').collect();
            n.len() >= 3 && n[0] == n[2] && n[0] != "0"
        })
    };
    assert!(alike("x18 instructions: "), "{text}");
    assert!(alike("x18 instructions made at run time: "), "{text}");
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// Calls into JIT code from many call sites of the program's own code at
/// once (guests/c/jitcalls.c): each site, linked to the code's translation
/// after its first call, still reaches its own target.
#[test]
fn jit_code_called_from_many_sites_at_once() {
    let prog = build_c("jitcalls", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitcalls");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    eprintln!("--- jitcalls stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(stdout(&out), "wrong calls: 0\n");
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// Calls into JIT code from the program's own code with `x16` and `x17`
/// set, signalled over and over by another thread, the handler calling
/// JIT code that sets them to its own values (guests/c/jitstubsig.c): a
/// signal landing in the call (in its linked site's stub, or the
/// translation) leaves every call the `x16` and `x17` its caller set, in
/// each of six rounds, each a program started afresh.
#[test]
fn jit_calls_keep_x16_x17_through_signals() {
    let prog = build_c("jitstubsig", Libc::Musl, true, true);
    // Itself in /bin, with /proc, to run itself again.
    let root = libc_rootfs(Libc::Musl, "jitstubsig");
    for dir in ["bin", "proc"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::copy(&prog, root.join("bin/jitstubsig")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(root.join("bin/jitstubsig"));
    let out = run_bounded(cmd);
    eprintln!("--- jitstubsig stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    let rounds: String = (1..=6).map(|r| format!("round {r}: wrong calls: 0\n")).collect();
    assert_eq!(stdout(&out), rounds);
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// Tail calls through a register into JIT code from the program's own
/// code, from a function a loop calls (guests/c/jittail.c): each reaches
/// the code, and only the first is a fault into fwe (the call that led to
/// the branch is linked from then on, the branch translated and a lookup),
/// not one for each of the 100000. Any other is a call whose stub's lookup
/// lost `x18` to the host (which zeroes it as the thread enters the
/// kernel, a preemption say), which fwe counts apart: the call then goes
/// on natively, as the program wrote it.
#[test]
fn jit_code_branched_into_faults_once() {
    let prog = build_c("jittail", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jittail");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).env("FWE_TIMING", "1");
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "sum: 5000050000\n", "{err}");
    assert_eq!(out.status.code(), Some(0));
    // "..., N entries by fetch (..., L of them through a site linked
    // already whose lookup lost `x18`, ...": N less L, for the one process.
    let count = |after: &str| -> Vec<u64> {
        err.lines()
            .filter(|l| l.contains(after))
            .filter_map(|l| l.split(after).next()?.rsplit([' ', '(', ',']).next()?.parse().ok())
            .collect()
    };
    let fetched = count(" entries by fetch (");
    let lost = count(" of them through a site linked already whose lookup lost `x18`");
    assert!(fetched.len() == 1 && lost.len() == 1, "{err}");
    assert_eq!(fetched[0] - lost[0], 1, "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// Functions made at run time, each called once through one call site of
/// the program's own (guests/c/jitmade.c): each runs, the site faults into
/// fwe once and is linked, and every later call to a function not
/// translated yet goes into fwe from the site's stub rather than faulting.
#[test]
fn jit_functions_made_and_run_go_in_from_the_call_stub() {
    let prog = build_c("jitmade", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitmade");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).env("FWE_TIMING", "1");
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "sum: 7998000\n", "{err}");
    assert_eq!(out.status.code(), Some(0));
    // "..., N entries by fetch (..." and "... exits through fwe (S from
    // call stubs; ...": for the one process.
    let count = |after: &str| -> Vec<u64> {
        err.lines()
            .filter(|l| l.contains(after))
            .filter_map(|l| l.split(after).next()?.rsplit([' ', '(']).next()?.parse().ok())
            .collect()
    };
    assert_eq!(count(" entries by fetch ("), [1], "{err}");
    let stubs = count(" from call stubs");
    assert!(stubs.len() == 1 && stubs[0] >= 3999, "{stubs:?}: {err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// JIT code calling, in turn, functions 4 MiB apart (guests/c/jitpair.c),
/// whose addresses pick the same entry of fwe's table of translations:
/// each call reaches its own function, and two of them share the entry's
/// pair without going into fwe at every call (100000 rounds of two calls
/// each would make 200000 ways out).
#[test]
fn jit_calls_to_targets_of_one_table_entry() {
    let prog = build_c("jitpair", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitpair");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).env("FWE_TIMING", "1");
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "two: 1100000\nthree: 7000\n", "{err}");
    assert_eq!(out.status.code(), Some(0));
    let exits = *jit_counts(&err, " blocks translated, ")
        .first()
        .unwrap_or_else(|| panic!("no count of ways out: {err}"));
    assert!(exits < 20000, "{exits} ways out through fwe: {err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// JIT code looping within itself (guests/c/jitloop.c), its way back and
/// a skip in its body conditional branches to its own instructions: one
/// block, each branch going on in it, none a way out into a block of its
/// own.
#[test]
fn jit_branches_within_a_block_stay_in_it() {
    let prog = build_c("jitloop", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitloop");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).env("FWE_TIMING", "1");
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "loop: summed\n", "{err}");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(jit_counts(&err, "JIT code: "), [1], "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// The translator's counts (guests/c/jitloop.c): its one block made from
/// generated code, made again by a second and a third process that see
/// the earlier ones' blocks (`FWE_JIT_SEEN`; the third's made by two of
/// them, if at its address each time), and, with every block counting its
/// runs (`FWE_JIT_COUNT`), counted as run, the program's output as ever.
#[test]
fn jit_counts_say_what_ran_and_what_was_made_before() {
    let prog = build_c("jitloop", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitcounts");
    let seen = std::env::temp_dir().join(format!("fwe-jitseen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&seen);
    std::fs::create_dir_all(&seen).unwrap();
    let mut at: Vec<u64> = Vec::new();
    for round in 0..3u64 {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root).arg(&prog);
        cmd.env("FWE_TIMING", "1").env("FWE_JIT_SEEN", &seen).env("FWE_JIT_COUNT", "1");
        let out = run_bounded(cmd);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stdout(&out), "loop: summed\n", "{err}");
        assert_eq!(out.status.code(), Some(0));
        assert!(err.contains("blocks made from files 0 (0 ms), generated 1 ("), "{err}");
        // An earlier process's block: at the same address, or elsewhere
        // (where the program's mapping landed).
        // "generated R (T), M": at the same address (by two or more), and
        // elsewhere.
        let before = err.split("made before by another process: ").nth(1).unwrap_or_default();
        let seen: Vec<u64> = before
            .split(';')
            .nth(1)
            .unwrap_or_default()
            .trim()
            .trim_start_matches("generated ")
            .split([' ', ',', '(', ')'])
            .filter(|n| !n.is_empty())
            .take(3)
            .map(|n| n.parse().unwrap_or(9))
            .collect();
        let [same, twice, elsewhere] = seen[..] else { panic!("{err}") };
        assert!(
            before.starts_with("from files 0 at the same address (0 by two or more), 0 elsewhere"),
            "{err}"
        );
        assert_eq!(same + elsewhere, round.min(1), "{err}");
        // (Made at one address by the first two and the third: by two.)
        let both = round == 2 && same == 1 && at == [1];
        assert_eq!(twice, u64::from(both), "{err}");
        if round == 1 {
            at.push(same);
        }
        assert!(err.contains("blocks run from files 0 of 0, generated 1 of 1"), "{err}");
    }
    let _ = std::fs::remove_dir_all(&seen);
    let _ = std::fs::remove_dir_all(&root);
}

/// Translations kept (guests/c/jitkept.c: generated code calling a
/// function of the program's file, which then runs by translation too, a
/// system call's stub with it): a second run makes no block of the file's
/// code, but takes each from those the first kept, all brought in with
/// their page at its first way out; a block of the code it generated is
/// kept once a run makes it again at the same address from the same
/// words, so a third makes none of those either. Each block taken has its
/// stub calling the gate where this process has it, and the output is as
/// ever.
#[test]
fn jit_translations_are_kept_for_the_next_run() {
    let prog = build_c("jitkept", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitkept");
    let mut counts = Vec::new();
    for _ in 0..3 {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root).arg(&prog).env("FWE_TIMING", "1");
        let out = run_bounded(cmd);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stdout(&out), "calls into the file: summed\n", "{err}");
        assert_eq!(out.status.code(), Some(0), "{err}");
        // "blocks made from files F (.. ms), generated G (.. ms)" and
        // "taken from those kept from files F, generated G (.. ms)".
        let pairs = |before: &str, between: &str| -> Vec<(u64, u64)> {
            err.lines()
                .filter_map(|l| {
                    let rest = l.split(before).nth(1)?;
                    let file = rest.split([' ', ',']).next()?.parse().ok()?;
                    let generated = rest.split(between).nth(1)?.split(' ').next()?.parse().ok()?;
                    Some((file, generated))
                })
                .collect()
        };
        let made = pairs("blocks made from files ", "), generated ");
        let taken = pairs("taken from those kept from files ", ", generated ");
        // "B of them brought in with their page (P pages)".
        let brought: Vec<(u64, u64)> = err
            .lines()
            .filter_map(|l| {
                let (before, after) = l.split_once(" of them brought in with their page (")?;
                let b = before.rsplit(' ').next()?.parse().ok()?;
                Some((b, after.split(' ').next()?.parse().ok()?))
            })
            .collect();
        assert_eq!((made.len(), taken.len(), brought.len()), (1, 1, 1), "{err}");
        let ((mf, mg), (tf, tg), (bb, bp)) = (made[0], taken[0], brought[0]);
        assert!(mf + tf > 0 && mg + tg > 0, "no block of the file's code or of generated: {err}");
        if !counts.is_empty() {
            assert!(bp > 0 && bb >= tf, "the file's blocks not brought in with their page: {err}");
        }
        counts.push((mf, tf, mg, tg));
    }
    // (The first run can take some, kept by an earlier one.)
    let (mf, tf, mg, tg) = counts[0];
    assert_eq!((counts[1].0, counts[1].1), (0, mf + tf), "{counts:?}");
    assert_eq!(counts[1].2 + counts[1].3, mg + tg, "{counts:?}");
    assert_eq!(counts[2], (0, mf + tf, 0, mg + tg), "{counts:?}");
    let _ = std::fs::remove_dir_all(&root);
}

/// JIT code each of whose blocks expands to many times its size
/// (guests/c/jitroom.c: functions of back-to-back calls through x16), in a
/// code cache small enough that such blocks land at every place in a chunk,
/// its end too: each is given the room it takes.
#[test]
fn jit_blocks_of_any_size_fit_in_the_code_cache() {
    let prog = build_c("jitroom", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitroom");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).env("FWE_JIT_CHUNK", "65536");
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "calls: every one made\n", "{err}");
    assert_eq!(out.status.code(), Some(0), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// JIT code whose call site the program repoints each round
/// (guests/c/jitrepatch.c), its loop's head in an earlier cache line than
/// the call: each round's calls reach the new target, and once the call's
/// translation is dropped the loop's way into it is linked again rather
/// than going through fwe at every call (40 rounds of 2000 calls).
#[test]
fn jit_calls_through_a_repointed_call_site() {
    let prog = build_c("jitrepatch", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitrepatch");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).env("FWE_TIMING", "1");
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "sum: 120000\n", "{err}");
    assert_eq!(out.status.code(), Some(0));
    let exits = *jit_counts(&err, " blocks translated, ")
        .first()
        .unwrap_or_else(|| panic!("no count of ways out: {err}"));
    assert!(exits < 5000, "{exits} ways out through fwe: {err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// JIT code calling JIT code through a `bl` (guests/c/jitcallee.c), the
/// callee rewritten before each of 8 rounds of 50000 calls, signalled all
/// along by another thread: every call reaches that round's callee with
/// its return address in `x30` and the caller's `x16`, a signal in the
/// callee's words sees that `x30`, and the call goes into fwe once a round
/// (its `bl` linked to the callee's translation again), not at each call.
#[test]
fn jit_calls_into_jit_code_keep_x30_through_signals_and_rewrites() {
    let prog = build_c("jitcallee", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitcallee");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).env("FWE_TIMING", "1");
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stdout(&out),
        "wrong calls: 0 of 400000\nsignals in the callee with another x30: 0, signals landed\n",
        "{err}"
    );
    assert_eq!(out.status.code(), Some(0));
    let exits = *jit_counts(&err, " blocks translated, ")
        .first()
        .unwrap_or_else(|| panic!("no count of ways out: {err}"));
    assert!(exits < 100, "{exits} ways out through fwe: {err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// JIT code keeping values in `x16` and `x17` across direct branches into
/// blocks whose first words name neither (guests/c/jitunsaved.c): it
/// computes what the same steps compute in C; each such block has an
/// entry for the program's own `x16` and `x17`, entered there (one made
/// first without, as a block made ahead, is made again with it as that
/// branch first comes to it), and the branches are linked there (the
/// loop's rounds do not go through fwe). Run three times (a copy of its
/// own, whose generated code no other test's runs keep): the third makes
/// no block, taking each as the second kept it, with that entry too (none
/// then made again for it).
#[test]
fn jit_branches_holding_x16_x17_enter_blocks_made_again_for_them() {
    let built = build_c("jitunsaved", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitunsaved");
    let prog = root.join(format!("jitunsaved-{}", std::process::id()));
    std::fs::copy(&built, &prog).unwrap();
    for round in 0..3 {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root).arg(&prog).env("FWE_TIMING", "1");
        let out = run_bounded(cmd);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stdout(&out), "computed as in C: yes\n", "{err}");
        assert_eq!(out.status.code(), Some(0));
        let remade = *jit_counts(&err, " entered there, ")
            .first()
            .unwrap_or_else(|| panic!("no count of blocks made again: {err}"));
        if round == 0 {
            assert!(remade >= 1, "blocks made again for the program's x16 and x17: {err}");
            assert!(err.contains("; 2 with a second pass ("), "{err}");
            assert!(err.contains(" words), 2 of them entered there, "), "{err}");
            let exits = *jit_counts(&err, " blocks translated, ")
                .first()
                .unwrap_or_else(|| panic!("no count of ways out: {err}"));
            assert!(exits < 20, "{exits} ways out through fwe: {err}");
        }
        if round == 2 {
            assert!(err.contains("blocks made from files 0 (0 ms), generated 0 ("), "{err}");
            assert_eq!(remade, 0, "{err}");
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// JIT code reading a word of data in its own cache line, which the
/// program changes and flushes before each of 2000 calls
/// (guests/c/jitguard.c): each call reads the new word, and the
/// translation, whose words never change, stays through the flushes
/// rather than being dropped and made again at each call.
#[test]
fn jit_code_stays_translated_through_flushes_of_its_data() {
    let prog = build_c("jitguard", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitguard");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).env("FWE_TIMING", "1");
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "sum: 1999000\n", "{err}");
    assert_eq!(out.status.code(), Some(0));
    let dropped = *jit_counts(&err, " blocks kept unchanged, ")
        .first()
        .unwrap_or_else(|| panic!("no count of blocks dropped: {err}"));
    assert_eq!(dropped, 0, "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// JIT code whose moves' immediates the program rewrites and flushes
/// before each of 2000 calls (guests/c/jitmove.c): each call returns the
/// value just written, through `x0` and through `x16`, and the translation
/// loading it into `x0` is changed in place at each flush rather than
/// dropped and made again.
#[test]
fn jit_code_moves_changed_in_place() {
    let prog = build_c("jitmove", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitmove");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).env("FWE_TIMING", "1");
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "get: each value as written\nget16: each value as written\n", "{err}");
    assert_eq!(out.status.code(), Some(0));
    let moved = *jit_counts(&err, " made again, ")
        .first()
        .unwrap_or_else(|| panic!("no count of blocks changed in place: {err}"));
    assert!(moved >= 1999, "{moved} blocks changed in place: {err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// Memory a position-independent program asks for near its own code with
/// a hint (guests/c/nearcode.c), as LuaJIT asks for room for its machine
/// code within a branch's reach: it goes at the hint, below the program,
/// and probing finds room within reach.
#[test]
fn a_mapping_hinted_near_the_program_s_code_goes_there() {
    let prog = build_c("nearcode", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "nearcode");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    eprintln!("--- nearcode stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(stdout(&out), "below its code: at the hint\nprobing within reach: found\n");
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// `x18` in JIT code (guests/c/jitx18.c): one sequence of instructions
/// working in `x18`, and the same in `x9`, compute the same, quietly and
/// with signals landing anywhere in them.
#[test]
fn jit_code_using_x18_computes_as_with_another_register() {
    let prog = build_c("jitx18", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitx18");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    eprintln!("--- jitx18 stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        stdout(&out),
        "x18 forms: same in 1000 of 1000\n\
         x18 forms with signals: same in 100000 of 100000, signals landed\n\
         casp on x18 with signals: 2000000 of 2000000\n"
    );
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// The program's own code made executable again (with `PROT_BTI` where
/// the CPU has BTI), as glibc's dynamic linker does to every object built
/// for BTI (Debian 13's), runs as it did, prepared, not by translation
/// (guests/c/textprotect.c).
#[test]
fn code_made_executable_again_with_bti_runs_as_prepared() {
    let prog = build_c("textprotect", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "textprotect-bti");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).arg("bti").env("FWE_TIMING", "1");
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "before: 41\nmprotect: 0\nafter: 41 1000000\n", "{stderr}");
    assert!(!stderr.contains("blocks translated"), "{stderr}");
    assert_eq!(out.status.code(), Some(0));
}

/// The program's own code made writable, then executable again, runs by
/// translation, which reads it as the program wrote it: an instruction
/// writing `x18` there is the program's, not fwe's branch to its stub, so
/// `x16`, live across it, keeps its value (guests/c/textprotect.c).
#[test]
fn code_made_writable_then_executable_runs_as_written() {
    let prog = build_c("textprotect", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "textprotect-rewritten");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).arg("rewritten");
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        stdout(&out),
        "before: 41\nmprotect: 0\nafter: 41 1000000\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// A real program's SHA-1 compression (git's sha1dc, from the vendored
/// Debian 13 git: GCC 14's code, computing in `x18` among other
/// registers) copied into memory made executable at run time and run by
/// translation computes what SHA-1 does (guests/c/jitsha1.c).
#[test]
fn jit_code_of_a_real_program_computes_sha1() {
    let prog = build_c_dynamic("jitsha1", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "jitsha1");
    std::fs::copy(debian_bin("git"), root.join("git")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    // `sha1_compression_states`: its offset in the file and its length.
    cmd.arg("--root").arg(&root).arg(&prog).args(["/git", "0x2b7c80", "0x11a8"]);
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        stdout(&out),
        "sha1 blocks compressed by translation: 2000 of 2000 alike\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// Self-modifying code (guests/c/selfmod.c): an instruction overwritten by
/// the code just before it, a loop rewriting an instruction of its own
/// body on every pass, and a function of the program's own text made
/// writable and overwritten, each running the new instruction after the
/// cache maintenance and `isb` the architecture asks for.
#[test]
fn self_modifying_code_runs_what_it_wrote() {
    let prog = build_c("selfmod", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "selfmod");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    eprintln!("--- selfmod stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        stdout(&out),
        "ahead: 42\nahead again: 42\nloop: 4950\nloop again: 499500\n\
         own text: 1, then 7 (mprotect 0)\n"
    );
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// A quine (guests/c/quine.c) prints its own source.
#[test]
fn a_quine_prints_its_own_source() {
    let prog = build_c("quine", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "quine");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    assert_eq!(stdout(&out), std::fs::read_to_string(repo().join("guests/c/quine.c")).unwrap());
    let _ = std::fs::remove_dir_all(&root);
}

/// Programs treating themselves as data (guests/c/perverse.c): code
/// written on the stack and called, a copy of its own executable changed
/// and run, and itself run again fifty deep through `/proc/self/exe`.
#[test]
fn programs_run_themselves_changed_and_from_their_stack() {
    let prog = build_c("perverse", Libc::Musl, true, true);
    // A system the program is part of: itself in /bin, /proc and /tmp.
    let root = libc_rootfs(Libc::Musl, "perverse");
    for dir in ["bin", "proc", "tmp"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::copy(&prog, root.join("bin/perverse")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(root.join("bin/perverse"));
    let out = run_bounded(cmd);
    eprintln!("--- perverse stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        stdout(&out),
        "code on the stack: 77 (mprotect 0)\nchanged its copy: yes\n\
         the copy says: as built: UPPERCASE\nran itself again: 50 deep\n"
    );
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// The IOCCC repository's commit the entries are fetched at
/// (`guests/ioccc/fetch/winners.txt`).
const IOCCC_COMMIT: &str = "7bb90076e5c794edb64417e4b47274efd6131acb";

/// An IOCCC entry's file (a path of `guests/ioccc/fetch/winners.txt`).
fn ioccc_source(path: &str) -> PathBuf {
    let (_, files) = manifest_in("ioccc", "winners");
    let (_, sha) = files.iter().find(|(p, _)| p == path).expect("an entry in the manifest");
    let url = format!("https://raw.githubusercontent.com/ioccc-src/winner/{IOCCC_COMMIT}/{path}");
    fetch_pinned(&format!("ioccc-{}", path.replace('/', "-")), &[url], sha, "ioccc")
}

/// C source `src` built into `name`, a dynamic musl executable for arm64
/// Linux, as the contest's entries are written: old C (implicit `int`,
/// functions used undeclared) allowed, with `flags`, and a `<stdio.h>` of
/// declarations alone (the guests are built with no C library headers).
fn build_old_c(src: &Path, name: &str, flags: &[&str]) -> PathBuf {
    let out = out_dir().join("ioccc");
    std::fs::create_dir_all(out.join("include")).unwrap();
    write_whole(
        &out.join("include/stdio.h"),
        "typedef unsigned long size_t;\ntypedef struct _IO_FILE FILE;\n\
         extern FILE *const stdin, *const stdout, *const stderr;\n#define EOF (-1)\n\
         #define NULL ((void *)0)\nint printf(const char *, ...);\n\
         int fprintf(FILE *, const char *, ...);\nint sprintf(char *, const char *, ...);\n\
         int puts(const char *);\nint putchar(int);\nint getchar(void);\n\
         int fputs(const char *, FILE *);\nint fputc(int, FILE *);\nint fflush(FILE *);\n",
    );
    let obj = out.join(format!("{name}.o"));
    run_to(
        Command::new("clang")
            .args(["-O2", "--target=aarch64-linux-gnu", "-fno-stack-protector", "-fPIC", "-w"])
            .args([
                "-Wno-error=implicit-function-declaration",
                "-Wno-error=implicit-int",
                "-Wno-error=int-conversion",
                "-Wno-error=incompatible-pointer-types",
                "-Wno-error=return-type",
                "-nostdlibinc",
            ])
            .arg("-I")
            .arg(out.join("include"))
            .args(flags)
            .arg("-c")
            .arg(src),
        &obj,
    );
    let bin = out.join(name);
    link_c(&obj, &bin, Libc::Musl, true, true);
    bin
}

/// `bin` run under fwe in `root`: what it printed.
fn old_c_runs(root: &Path, bin: &Path, name: &str) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(root).arg(bin);
    let out = run_bounded(cmd);
    assert_eq!(out.status.code(), Some(0), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    stdout(&out)
}

/// Winners of the International Obfuscated C Code Contest, fetched from
/// the contest's repository and run as their authors say: 1984's
/// anonymous entry ("hello, world!" by way of `read`), 1987's korn (one
/// line, "unix"), and two that print programs closing a cycle, every
/// program of it built and run in turn: 2000's dhyang (three programs,
/// each printing the next) and 2018's endoh2 (ten frames of a parrot, each
/// printing the next, the tenth printing the first).
#[test]
fn ioccc_winners_run_as_their_authors_say() {
    let root = libc_rootfs(Libc::Musl, "ioccc");
    let classic = ["-std=gnu89"];
    let anonymous = build_old_c(&ioccc_source("1984/anonymous/anonymous.c"), "anonymous", &classic);
    assert_eq!(old_c_runs(&root, &anonymous, "anonymous"), "hello, world!\n");
    let korn = build_old_c(&ioccc_source("1987/korn/korn.c"), "korn", &["-std=gnu89", "-Dunix=1"]);
    assert_eq!(old_c_runs(&root, &korn, "korn"), "unix\n");
    let out = out_dir().join("ioccc");
    // A program printing a program, built and run until it prints `first`
    // again: within `most` programs.
    let cycle = |src: PathBuf, name: &str, flags: &[&str], most: usize| -> usize {
        let first = std::fs::read_to_string(&src).unwrap();
        let mut src = src;
        for n in 1..=most {
            let bin = build_old_c(&src, &format!("{name}-{n}"), flags);
            let printed = old_c_runs(&root, &bin, name);
            if printed == first {
                return n;
            }
            src = out.join(format!("{name}-{n}.c"));
            write_whole(&src, printed);
        }
        panic!("{name}: no program of {most} printed the first again");
    };
    // dhyang prints aku, which prints soku, which prints zan, which prints
    // aku again: the cycle is aku's.
    let aku = out.join("dhyang-aku.c");
    let dhyang = build_old_c(&ioccc_source("2000/dhyang/dhyang.c"), "dhyang", &["-std=gnu99"]);
    write_whole(&aku, old_c_runs(&root, &dhyang, "dhyang"));
    assert_eq!(cycle(aku, "aku", &["-std=gnu99"], 4), 3, "dhyang's cycle");
    // endoh2 (an "undead parrot") prints the first of ten parrots, each
    // printing the next, the tenth printing the first.
    let first = out.join("endoh2-parrot.c");
    let endoh2 = build_old_c(&ioccc_source("2018/endoh2/prog.c"), "endoh2", &["-std=gnu17"]);
    write_whole(&first, old_c_runs(&root, &endoh2, "endoh2"));
    assert_eq!(cycle(first, "parrot", &["-std=gnu17"], 12), 10, "endoh2's cycle");
    let _ = std::fs::remove_dir_all(&root);
}

/// The number right after `before` in each of `err`'s `FWE_TIMING` lines that
/// has it: one for each process that ran code by translation.
fn jit_counts(err: &str, before: &str) -> Vec<u64> {
    err.lines().filter_map(|l| l.split(before).nth(1)?.split(' ').next()?.parse().ok()).collect()
}

/// JIT code interrupted everywhere (guests/c/jitstorm.c): signals, faults
/// and writes to its page landing while worker threads run every kind of
/// instruction a translation expands leave each round's result as a quiet
/// run's, blocks the writes left alone kept and those whose words came back
/// taken back; and again with a code cache small enough to be emptied while
/// they run.
#[test]
fn jit_code_survives_signals_faults_and_writes() {
    let prog = build_c("jitstorm", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "jitstorm");
    for chunk in [None, Some("65536")] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root).arg(&prog).env("FWE_TIMING", "1");
        if let Some(c) = chunk {
            cmd.env("FWE_JIT_CHUNK", c);
        }
        let out = run_bounded(cmd);
        let err = String::from_utf8_lossy(&out.stderr);
        let counts = err.lines().filter(|l| l.contains("JIT code:")).collect::<Vec<_>>();
        eprintln!("--- chunk {chunk:?}: {counts:?}");
        assert_eq!(
            stdout(&out),
            "storm: every round right\nstorm: signals landed, faults landed\n\
             storm: every write kept\n",
            "chunk {chunk:?}, stderr:\n{err}"
        );
        assert_eq!(out.status.code(), Some(0));
        if chunk.is_some() {
            assert!(
                counts.iter().any(|l| !l.contains("emptied 0 times")),
                "the code cache was never emptied: {counts:?}"
            );
        } else {
            // The flushes of lines the writes left alone keep their blocks;
            // a block whose words came back as they were is taken back.
            assert!(
                jit_counts(&err, " cache lines flushed (").iter().any(|&n| n > 0),
                "no block kept through a flush: {counts:?}"
            );
            assert!(
                jit_counts(&err, " dropped, ").iter().any(|&n| n > 0),
                "no block taken back: {counts:?}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Real dynamic linking, minimal case: a PIE with its own `_start` that calls
/// `write` and `_exit` resolved from a genuine musl shared libc: musl's
/// dynamic linker maps and relocates itself, applies this program's
/// jump-slot relocations against libc, sets up the thread pointer and
/// transfers control, with no C runtime in the way.
#[test]
fn dynamic_min_resolves_libc_symbols() {
    let prog = build_c_dynamic("dynmin", Libc::Musl, false);
    let root = libc_rootfs(Libc::Musl, "musl-min");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace").arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    eprintln!("--- dynmin stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(stdout(&out), "dynamic-min: hello from musl\n");
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// A library whose code is longer than a branch reaches (128 MiB) gets
/// room for its stubs on both sides: its first sites reach only room below
/// it, here taken by a library loaded before it (guests/asm/bigcode.S,
/// bigfill.S, guests/c/bigcode.c; LLVM's library in clang is such).
#[test]
fn a_library_longer_than_a_branch_gets_its_stubs() {
    let out = out_dir().join("c");
    std::fs::create_dir_all(&out).unwrap();
    let obj = out.join("bigcode-lib.o");
    run_to(
        Command::new("clang")
            .args(["--target=aarch64-linux-gnu", "-c"])
            .arg(repo().join("guests/asm/bigcode.S")),
        &obj,
    );
    let root = libc_rootfs(Libc::Musl, "bigcode");
    // Loaded first, below it: 140 MiB taken.
    let fill_obj = out.join("bigfill.o");
    run_to(
        Command::new("clang")
            .args(["--target=aarch64-linux-gnu", "-c"])
            .arg(repo().join("guests/asm/bigfill.S")),
        &fill_obj,
    );
    let fill = root.join("lib/libbigfill.so");
    run_checked(
        Command::new(rust_lld())
            .args(["-flavor", "gnu", "-shared", "-soname", "libbigfill.so", "-o"])
            .arg(&fill)
            .arg(&fill_obj),
    );
    let lib = root.join("lib/libbigcode.so");
    run_checked(
        Command::new(rust_lld())
            .args(["-flavor", "gnu", "-shared", "-soname", "libbigcode.so", "-o"])
            .arg(&lib)
            .arg(&obj),
    );
    let main = out.join("bigcode-main.o");
    run_to(
        Command::new("clang")
            .args(["--target=aarch64-linux-gnu", "-O2", "-fPIC", "-ffreestanding", "-c"])
            .arg(repo().join("guests/c/bigcode.c")),
        &main,
    );
    let musl = Libc::Musl.lib_dir();
    let prog = out.join("bigcode");
    run_to(
        Command::new(rust_lld())
            .args(["-flavor", "gnu", "-pie", "-rpath=/lib"])
            .arg(format!("--dynamic-linker={}", Libc::Musl.interp()))
            .arg(musl.join("Scrt1.o"))
            .arg(musl.join("crti.o"))
            .arg(&main)
            .arg(&fill)
            .arg(&lib)
            .arg(Libc::Musl.libc_so())
            .arg(musl.join("crtn.o")),
        &prog,
    );
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace").arg("--root").arg(&root).arg(&prog);
    let run = run_bounded(cmd);
    eprintln!("--- bigcode stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    if std::env::var_os("KEEP_BIGCODE").is_none() {
        let _ = std::fs::remove_dir_all(&root);
    }
    assert_eq!(run.status.code(), Some(0));
}

/// What `semopen` prints: a named semaphore made, made again (`EEXIST`),
/// posted by a fork child, unlinked, then not found (`ENOENT`).
const SEMOPEN: &str = "made; made again: errno 17; posts of a child taken, left 0; unlinked 0; \
                       opened after: errno 2\n";

/// Named POSIX semaphores, as Python's `multiprocessing` makes its locks,
/// through each C library's `sem_open`: a file of `/dev/shm` made under a
/// temporary name, mapped and linked to its name.
#[test]
fn named_semaphores_live_in_dev_shm() {
    for libc in [Libc::Musl, Libc::Glibc] {
        let prog = build_c_dynamic("semopen", libc, true);
        let root = libc_rootfs(libc, "semopen");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root).arg(&prog);
        let out = run_bounded(cmd);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stdout(&out), SEMOPEN, "{libc:?}: {err}");
        assert_eq!(out.status.code(), Some(0), "{libc:?}: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// A process stopped while busy with state every process shares (the files
/// of `/dev/shm`, its threads making and removing them) stops holding none
/// of it, as Linux stops a task only on its way back to user mode: its
/// parent uses `/dev/shm` while it is stopped.
#[test]
fn a_stopped_process_holds_no_shared_state() {
    let prog = build_c_dynamic("stoplock", Libc::Musl, true);
    let root = libc_rootfs(Libc::Musl, "stoplock");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "ok\n", "{err}");
    assert_eq!(out.status.code(), Some(0), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// A program linked for 4 KiB pages runs natively with them: `AT_PAGESZ`
/// 4096, its data placed on host pages of its own, one 4 KiB page of a 16 KiB host page replaced, unmapped or given
/// other protections apart from its neighbours, their accesses (plain,
/// atomic, exclusive, a `read`'s) as Linux makes them, a file mapped at a
/// 4 KiB offset, code beside a page of other protections, a fork child's
/// copy, shared mappings fwe places, a read-only file mapped shared, a
/// private file mapping grown, and a vfork child's write
/// (`guests/c/smallpages.c`); and a static PIE linked so, whose segments
/// share 16 KiB host pages with one another or with nothing (no access on
/// the host), its code run from there.
#[test]
fn four_kib_pages_natively() {
    let hello = build_asm_as(
        "hello",
        "hello-4k",
        &["-pie", "--no-dynamic-linker", "-z", "max-page-size=4096"],
    );
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg(&hello);
    let out = run_bounded(cmd);
    assert_eq!(stdout(&out), "hello from linux\n", "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
    let prog = build_small_pages();
    let root = libc_rootfs(Libc::Musl, "smallpages");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(stdout(&out).ends_with("18 of 18 cases ok\n"), "{}{err}", stdout(&out));
    assert_eq!(out.status.code(), Some(0), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// Threads that first run the same pages of the shared libc at once, with
/// the libc's preparation kept from the run before: each page's code is
/// written as it first runs, and a thread that runs it meanwhile runs on.
#[test]
fn threads_first_run_shared_code_together() {
    let prog = build_c_dynamic("lazyrace", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "lazyrace");
    // The first run keeps the libc's preparation; the next ones use it.
    for run in 0..3 {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root).arg(&prog);
        let out = run_bounded(cmd);
        assert_eq!(stdout(&out), "ok\n", "run {run}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(0), "run {run}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// A signal sent to a child the instant it exists ends it, even one fwe
/// leaves deliverable across the host's `fork` (which reaches the child
/// before it is set up).
#[test]
fn a_signal_sent_as_a_child_starts_ends_it() {
    let prog = build_c_dynamic("forkkill", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "forkkill");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    assert_eq!(
        stdout(&out),
        "signal 7: killed\nsignal 11: killed\nsignal 31: killed\nsignal 15: killed\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// A child that asks for its parent often (fwe keeps the answer while the
/// parent lives) sees it change once the parent ends.
#[test]
fn getppid_follows_the_parents_end() {
    let prog = build_c_dynamic("ppidwatch", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "ppidwatch");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    assert_eq!(
        stdout(&out),
        "same while it lived: 1, changed once it ended: 1\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A process that stops itself, continued by its parent the moment the
/// parent sees it stopped, again and again while its other threads run:
/// every stop and continue is reported, and each SIGCONT is taken once by
/// its handler, as on Linux (macOS on its own can leave such a process
/// suspended though shown as running).
#[test]
fn a_process_that_stops_itself_is_always_continued() {
    for libc in [Libc::Musl, Libc::Glibc] {
        let prog = build_c_dynamic("stopself", libc, true);
        let root = libc_rootfs(libc, "stopself");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root).arg(&prog);
        let out = run_bounded(cmd);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stdout(&out), "ok\n", "{libc:?}: {err}");
        assert_eq!(out.status.code(), Some(0), "{libc:?}: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// Job-control stops of a child with threads, as Linux makes them: every
/// thread stands still, `/proc` shows `T`, each stop and continue is
/// reported once to `wait` and told with `SIGCHLD` (none with
/// `SA_NOCLDSTOP`), a storm of them is all reported, and `SIGKILL` ends a
/// stopped child at once; a tracer's attach to each thread of a stopped
/// child but its main one stops it for the tracer, the others still, and
/// one resumed runs while the others stay stopped (verify/tla/GroupStop.tla).
/// fwe's notes (its failed calls, each wait and its wakes, each signal
/// posted and delivered) are shown should it fail.
#[test]
fn a_stop_halts_every_thread_and_is_told_to_the_parent() {
    for libc in [Libc::Musl, Libc::Glibc] {
        let prog = build_c_dynamic("jobstop", libc, true);
        let root = libc_rootfs(libc, "jobstop");
        let trace = root.with_extension("trace");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--strace=failures").arg(format!("--strace-file={}", trace.display()));
        cmd.arg("--root").arg(&root).arg(&prog);
        let out = run_bounded(cmd);
        let notes = std::fs::read_to_string(&trace).unwrap_or_default();
        let _ = std::fs::remove_file(&trace);
        let err = format!("{}\n--- fwe's notes:\n{notes}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(
            stdout(&out),
            "stop: reported 1, threads still 1, state T; continue: reported 1, threads on 1\n\
             SIGCHLD: stopped 1 (status 19), continued 1 (status 18), from the child 1\n\
             SIGTSTP: 1\nstorm: 300 of 300\nSA_NOCLDSTOP: reported 1, SIGCHLDs 0\n\
             killed while stopped: 1\n\
             attached in a stop: 2 of 2, threads still 1; one resumed runs 1, the others still 1\n",
            "{libc:?}: {err}"
        );
        assert_eq!(out.status.code(), Some(0), "{libc:?}: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// The threads of host process `pid`, each with its stack, as lldb reads
/// them (as the runner's own user, to whom CI's runners let a debugger
/// attach), for a failure's report.
fn host_stacks(pid: u32) -> String {
    let mut cmd = Command::new("lldb");
    cmd.args(["--batch", "-p", &pid.to_string()]).args([
        "-o",
        "thread backtrace all",
        "-o",
        "detach",
    ]);
    let out = run_bounded_for(cmd, &[], Duration::from_secs(60));
    format!("{}{}", stdout(&out), String::from_utf8_lossy(&out.stderr))
}

/// Wait (up to 30 s) until process `pid` of fwe's, running program
/// `name`, sleeps in a blocking call, as its `/proc/<pid>/stat` says (state
/// `S`), read by the vendored Debian `cat`.
fn waits_in_a_call(pid: u32, name: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(debian_root()).arg(debian_bin("cat"));
        cmd.arg(format!("/proc/{pid}/stat")).env_clear().env("LD_LIBRARY_PATH", "/lib");
        let out = run_bounded(cmd);
        let stat = stdout(&out);
        // The state follows the name, in parentheses.
        let (named, state) = match stat.rsplit_once(") ") {
            Some((before, rest)) => (before.ends_with(&format!("({name}")), rest.get(..1)),
            None => (false, None),
        };
        if named && state == Some("S") {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "process {pid} never waits: {stat:?} ({})",
            String::from_utf8_lossy(&out.stderr)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A program run on a pty of the test's, as a terminal runs it: in a
/// session of its own with the pty as its controlling terminal. What it
/// writes is read as it comes, and keys are typed into it.
struct OnAPty {
    master: std::fs::File,
    child: std::process::Child,
    seen: String,
    /// How far [`OnAPty::expect`] has matched in `seen`.
    at: usize,
}

impl OnAPty {
    fn start(mut cmd: Command) -> OnAPty {
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::os::unix::process::CommandExt;
        let (mut m, mut sl) = (0, 0);
        // SAFETY: [ffi] openpty writes the two descriptors it makes; the other
        // arguments may be null.
        let r = unsafe {
            libc::openpty(
                &mut m,
                &mut sl,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(r, 0, "openpty: {}", std::io::Error::last_os_error());
        // SAFETY: [ffi] both descriptors were just made and are owned here.
        let (master, slave) = unsafe { (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(sl)) };
        cmd.stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        // SAFETY: [ffi] only async-signal-safe calls between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY.into(), 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().expect("spawn on a pty");
        OnAPty { master: std::fs::File::from(master), child, seen: String::new(), at: 0 }
    }

    /// Read until `text` has been written since what was last expected,
    /// within 30 s; what follows it is what the next looks in.
    fn expect(&mut self, text: &str) {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(i) = self.seen[self.at..].find(text) {
                self.at += i + text.len();
                return;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "no {text:?} on the pty; it showed:\n{}\n--- its threads:\n{}",
                self.seen,
                host_stacks(self.child.id())
            );
            let mut p =
                libc::pollfd { fd: self.master.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            let n = fwe_kernel::host::sys::poll(
                std::slice::from_mut(&mut p),
                left.as_millis().min(1000) as i32,
            );
            if n <= 0 {
                continue;
            }
            let mut buf = [0u8; 4096];
            match self.master.read(&mut buf) {
                Ok(0) | Err(_) => {
                    assert!(
                        self.seen[self.at..].contains(text),
                        "the pty closed before {text:?}:\n{}",
                        self.seen
                    );
                }
                Ok(k) => self.seen.push_str(&String::from_utf8_lossy(&buf[..k])),
            }
        }
    }

    fn type_keys(&mut self, keys: &[u8]) {
        use std::io::Write;
        self.master.write_all(keys).unwrap();
    }

    /// Wait (up to 30 s) until a process group other than the program's
    /// own is the terminal's foreground, as the master tells it: that
    /// group's id, its leader's pid (a job's, given the terminal).
    fn job_in_front(&self) -> u32 {
        use std::os::fd::AsRawFd;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            // SAFETY: [ffi] plain host call on the master, which this owns.
            let pg = unsafe { libc::tcgetpgrp(self.master.as_raw_fd()) };
            assert!(pg >= 0, "the pty's foreground: {}", std::io::Error::last_os_error());
            if pg > 0 && pg as u32 != self.child.id() {
                return pg as u32;
            }
            assert!(
                Instant::now() < deadline,
                "no job in front of the program; the pty showed:\n{}",
                self.seen
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// How the program ended, within 30 s; what it writes meanwhile is
    /// read, as a terminal does (macOS's last close of a pty's slave waits
    /// until its output has been read, so a process that leaves output
    /// unread ends only once it is).
    fn ended(&mut self) -> std::process::ExitStatus {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut open = true;
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                return st;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                panic!("still running; the pty showed:\n{}", self.seen);
            }
            let mut p =
                libc::pollfd { fd: self.master.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            let n = if open {
                fwe_kernel::host::sys::poll(std::slice::from_mut(&mut p), 20)
            } else {
                0
            };
            if n > 0 {
                let mut buf = [0u8; 4096];
                match self.master.read(&mut buf) {
                    Ok(0) | Err(_) => open = false,
                    Ok(k) => self.seen.push_str(&String::from_utf8_lossy(&buf[..k])),
                }
            } else {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Ctrl-C typed on the terminal ends the foreground job, as on Linux: a
/// shell's job (a fork child, and one that called `execve`) dies of
/// `SIGINT`, and the shell, which catches it, takes the terminal back
/// (its `SIGTTOU` ignored, as bash's, or blocked, as `sudo` has it) and
/// goes on, its read at the prompt interrupted; a program run by fwe
/// directly dies of it too (guests/c/ctrlc.c).
#[test]
fn ctrl_c_ends_the_foreground_job() {
    for lc in [Libc::Glibc, Libc::Musl] {
        let prog = build_c_dynamic("ctrlc", lc, true);
        let root = libc_rootfs(lc, "ctrlc");
        // In the root, so the job's `execve` of `argv[0]` finds it.
        std::fs::copy(&prog, root.join("ctrlc")).unwrap();
        let prog = root.join("ctrlc");
        for how in ["ignores", "blocks"] {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
            cmd.arg("--root").arg(&root).arg(&prog).args(["shell", how]);
            let mut pty = OnAPty::start(cmd);
            for job in ["fork", "exec"] {
                pty.expect(&format!("ready {job}"));
                // The job sleeps in its pause, SIGINT at its default.
                waits_in_a_call(pty.job_in_front(), "ctrlc");
                pty.type_keys(b"\x03");
                pty.expect(&format!("{job}: "));
                pty.expect("\n");
            }
            pty.expect("prompt\r\n");
            // The shell sleeps in its read at the prompt.
            waits_in_a_call(pty.child.id(), "ctrlc");
            pty.type_keys(b"\x03");
            pty.expect("prompt: ");
            let st = pty.ended();
            pty.expect("ours ");
            pty.expect("\n");
            // The terminal echoes each Ctrl-C as `^C`.
            let seen = pty.seen.replace("\r\n", "\n").replace("^C", "");
            let lines: Vec<&str> = seen.lines().filter(|l| l.contains(": ")).collect();
            assert_eq!(
                lines,
                [
                    "fork: signal 2",
                    "exec: signal 2",
                    "prompt: read interrupted, SIGINT caught 1, foreground ours 1"
                ],
                "{lc:?} {how}:\n{}",
                pty.seen
            );
            assert_eq!(st.code(), Some(0), "{lc:?}:\n{}", pty.seen);
        }

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root).arg(&prog).arg("wait");
        let mut pty = OnAPty::start(cmd);
        // It sleeps in its pause.
        waits_in_a_call(pty.child.id(), "ctrlc");
        pty.type_keys(b"\x03");
        let st = pty.ended();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&st),
            Some(libc::SIGINT),
            "{lc:?}: {st:?}\n{}",
            pty.seen
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// A thread made after another ended starts as a new one, whatever host
/// thread runs it: no signal stack, and its creator's name, signal mask
/// and floating-point rounding mode, round after round.
#[test]
fn a_thread_after_another_ended_starts_afresh() {
    let prog = build_c_dynamic("threadreuse", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "threadreuse");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    let line = "signal stack disabled: 1, name: maker, SIGUSR1 blocked: 0, rounding: 3\n";
    assert_eq!(stdout(&out), line.repeat(4), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// Run C guest `name` (built against glibc) under `fwe` with `args`, in a
/// glibc root filesystem of its own, and check it exits 0 having printed
/// `want`.
fn c_guest_prints(name: &str, args: &[&str], want: &str) {
    c_guest_prints_on(Libc::Glibc, name, args, want);
}

/// [`c_guest_prints`], with fwe's notes (`--strace=failures`) kept and
/// shown when the output is not `want`.
fn c_guest_prints_traced(name: &str, args: &[&str], want: &str) {
    c_guest_prints_traced_on(Libc::Glibc, name, args, want);
}

/// [`c_guest_prints_traced`] on the C library `libc`.
fn c_guest_prints_traced_on(libc: Libc, name: &str, args: &[&str], want: &str) {
    let prog = build_c_dynamic(name, libc, true);
    let tag = [name_suffix(libc), name, "traced"]
        .iter()
        .chain(args)
        .copied()
        .collect::<Vec<_>>()
        .join("-");
    let root = libc_rootfs(libc, &tag);
    let trace = root.with_extension("trace");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace=failures").arg(format!("--strace-file={}", trace.display()));
    cmd.arg("--root").arg(&root).arg(&prog).args(args);
    let out = run_bounded(cmd);
    let report = std::fs::read_to_string(&trace).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_file(&trace);
    assert_eq!(
        stdout(&out),
        want,
        "{}\n--- fwe's notes:\n{report}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// [`c_guest_prints`] on the C library `libc`.
fn c_guest_prints_on(libc: Libc, name: &str, args: &[&str], want: &str) {
    let prog = build_c_dynamic(name, libc, true);
    // A root of the case's own: tests of one guest run side by side.
    let tag = [name_suffix(libc), name].iter().chain(args).copied().collect::<Vec<_>>().join("-");
    let root = libc_rootfs(libc, &tag);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).args(args);
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(stdout(&out), want, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// A userland's session (`fwe -r`, `guests/c/session.c`): its program is
/// found in Linux's `PATH` in its root and named as typed; it starts in
/// the home of the root's `root` user, with that account's `HOME`, `SHELL`
/// and names, Linux's `PATH`, `LANG` `C.UTF-8`, the Mac's `TERM`,
/// fwe.toml's `[env]` and `-e`'s, and none of fwe's own environment. One
/// argument with a space is a command line for `/bin/sh -c`; none is a
/// login shell. fwe.toml's `cwd` is where it starts.
#[test]
fn a_userlands_session_is_a_linux_login() {
    let prog = build_c_dynamic("session", Libc::Musl, true);
    let land = std::env::temp_dir().join(format!("fwe-userland-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&land);
    std::fs::create_dir_all(&land).unwrap();
    let root = land.join("linux");
    std::fs::rename(libc_rootfs(Libc::Musl, "userland-root"), &root).unwrap();
    for d in ["usr/bin", "bin", "etc", "root", "work"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::copy(&prog, root.join("usr/bin/session")).unwrap();
    std::fs::copy(&prog, root.join("bin/sh")).unwrap();
    std::fs::write(root.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
    let config = |extra: &str| {
        let text = format!("root = \"linux\"\n{extra}[env]\nEDITOR = \"vi\"\n");
        std::fs::write(land.join("fwe.toml"), text).unwrap();
    };
    config("");
    let run = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("-r").arg(&land).args(["-e", "FROM_E=given"]).args(args);
        cmd.env("TERM", "xterm-fwe").env("FWE_LEAK", "1").env("HOME", "/Users/nobody");
        let out = run_bounded(cmd);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        stdout(&out)
    };
    let session = "HOME=/root\nUSER=root\nLOGNAME=root\nSHELL=/bin/sh\n\
                   PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
                   LANG=C.UTF-8\nTERM=xterm-fwe\nEDITOR=vi\nFROM_E=given\n";
    assert_eq!(
        run(&["session", "a", "b c"]),
        format!("argv[0] session\nargv[1] a\nargv[2] b c\ncwd /root\n{session}")
    );
    assert_eq!(
        run(&["session one two"]),
        format!("argv[0] sh\nargv[1] -c\nargv[2] session one two\ncwd /root\n{session}")
    );
    assert_eq!(run(&[]), format!("argv[0] -sh\ncwd /root\n{session}"));
    config("cwd = \"/work\"\n");
    assert_eq!(
        run(&["/usr/bin/session"]),
        format!("argv[0] /usr/bin/session\ncwd /work\n{session}")
    );

    // A program the PATH has not, and a key fwe.toml does not take.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("-r").arg(&land).arg("nope");
    let out = run_bounded(cmd);
    assert_eq!(out.status.code(), Some(127));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no nope in the userland's PATH"));
    config("user = \"me\"\n");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("-r").arg(&land).arg("session");
    let out = run_bounded(cmd);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no key user"), "{out:?}");
    let _ = std::fs::remove_dir_all(&land);
}

/// A process's signal sets in its `status`, and a thread's in its own, as
/// Linux lists them: what is pending against the main thread and against
/// the process, each thread's mask, and what the process ignores and
/// catches; read by the process itself, and by its parent from the
/// child's `/proc/<pid>` (`guests/c/statussigs.c`).
#[test]
fn status_lists_each_threads_signal_sets() {
    // Linux's sets: SIGUSR1 (bit 9) raised at the main thread, SIGTERM
    // (bit 14) sent to the process, both blocked by both threads, the
    // thread blocking SIGHUP (bit 0) too; SIGPIPE (bit 12) ignored and
    // SIGUSR2 (bit 11) caught. The two pending count against the
    // process's `RLIMIT_SIGPENDING` (`SigQ`), whichever thread's status.
    let process = "SigQ: 2/63432 SigPnd: 0000000000000200 ShdPnd: 0000000000004000 \
                   SigBlk: 0000000000004200 SigIgn: 0000000000001000 SigCgt: 0000000000000800";
    let thread = "SigQ: 2/63432 SigPnd: 0000000000000000 ShdPnd: 0000000000004000 \
                  SigBlk: 0000000000004201 SigIgn: 0000000000001000 SigCgt: 0000000000000800";
    c_guest_prints_on(
        Libc::Musl,
        "statussigs",
        &[],
        &format!(
            "another process: {process}\nits thread: {thread}\n\
             process: {process}\nthread: {thread}\n"
        ),
    );
}

/// The viewer a timed-out run's processes are shown with
/// ([`print_guest_view`], `guests/c/procview.c`) runs in a root that holds
/// only its libc, each libc's, and shows itself: its command line, state
/// and descriptors, a thread, and the Unix sockets' table.
#[test]
fn the_process_viewer_shows_itself_in_a_root_without_a_shell() {
    for libc in [Libc::Glibc, Libc::Musl] {
        let prog = build_c_dynamic("procview", libc, true);
        let root = libc_rootfs(libc, &format!("{}-procview", name_suffix(libc)));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root).arg(&prog);
        let out = run_bounded(cmd);
        let _ = std::fs::remove_dir_all(&root);
        let text = stdout(&out);
        let own = text
            .split("\n== ")
            .find(|p| p.lines().next().is_some_and(|l| l.contains("procview")))
            .unwrap_or_else(|| panic!("{libc:?}: no entry of its own: {text}"));
        assert!(own.contains("State: R (running)"), "{libc:?}: {own}");
        assert!(own.contains("  fd 1 -> "), "{libc:?}: {own}");
        assert!(own.contains("  task "), "{libc:?}: {own}");
        assert!(text.contains("== /proc/net/unix\nNum "), "{libc:?}: {text}");
        assert_eq!(out.status.code(), Some(0), "{libc:?}");
    }
}

/// Every memory call in the page size the guest is shown, the Mac's 16 KiB,
/// as a Linux kernel built with it takes it, and every object loaded at its
/// segments' largest alignment, as Linux places it: the program and the
/// dynamic linker, built for 64 KiB pages, on 64 KiB (`guests/c/pagemode.c`).
#[test]
fn memory_calls_are_in_the_guests_pages() {
    c_guest_prints_on(
        Libc::Musl,
        "pagemode",
        &[],
        "page 16384, sysconf 16384\nHugepagesize:      32768 kB\n\
         placed on pages: 1 1\n\
         the dynamic linker on a page: 1, every object at its alignment: 1\n\
         a small mapping is a page: 1\n\
         munmap off a page: errno 22\nmprotect off a page: errno 22\n\
         fixed mmap off a page: errno 22\nmadvise off a page: errno 22\n\
         shmat off a page: errno 22\nmprotect of a byte: 1\nmunmap of a byte: 1 1\n\
         moved on a page: 1\nfile: x, its page past the end 0 0\n\
         past its page: signal 7\nbreak on a page: 1\n",
    );
}

/// The ID registers read with `mrs`, emulated as Linux emulates them
/// (`HWCAP_CPUID`): fields as the hwcaps say, hidden ones at Linux's safe
/// values, `MIDR_EL1` Apple's, `MPIDR_EL1` Linux's safe value, an
/// untracked register 0, and one outside the space `SIGILL`
/// (`guests/c/idregs.c`).
#[test]
fn id_registers_read_as_linux_shows_them() {
    c_guest_prints_on(
        Libc::Musl,
        "idregs",
        &[],
        "HWCAP_CPUID: 1\n\
         ISAR0 as the hwcaps: AES 1, PMULL 1, SHA2 1, SHA512 1, atomics 1\n\
         PFR0: FP 1, half precision 1, EL0 1, EL1 1, EL2 0\n\
         MMFR0: ASID bits field 0\n\
         MIDR implementer 0x61, architecture 0xf; MPIDR 0x80000000\n\
         ID_AA64AFR0_EL1: 0\n\
         ID_PFR0_EL1: signal 4\n",
    );
}

/// Processes made with `CLONE_VM` and without `CLONE_THREAD` share one
/// address space as Linux shares it: a mapping either makes after the
/// clone, its unmapping and protection, the break and private futexes are
/// both's, a fork child's memory is its own, code one writes the other
/// runs, a third member's mapping outlives it, and a member's exec leaves
/// the others' memory as it was (`guests/c/sharedvm.c`).
#[test]
fn processes_share_an_address_space_made_after_their_clone() {
    c_guest_prints_on(
        Libc::Musl,
        "sharedvm",
        &[],
        "mapped by the child: made by the child\n\
         the child read the parent's write: 1\n\
         in the child: write to read-only 11, read of unmapped 11, read 0\n\
         the break moved for both: 1\n\
         private futex woken across: 1, fork child's write its own: 1\n\
         code the parent wrote, run by the child: 42\n\
         mapped by a third, which ended\n\
         child exit 7\n\
         mapped alone: 1\n",
    );
}

/// What [`a_vfork_child_of_an_address_space_partner_shares_its_changes`]
/// and its VM run print.
const GROUP_VFORK: &str = "the vfork child saw memory mapped after it started: 1, its write seen \
    there: 1, it exited 0\na reader beside 300 protection changes: exited 0\n";

/// A vfork child of a process that shares its address space with another
/// runs in that address space as the other changes it: memory the other
/// maps after the vfork is the child's, and the child's write there the
/// other's; and a member reading memory never faults while another
/// changes the protections around it without taking its access away
/// (`guests/c/groupvfork.c`).
#[test]
fn a_vfork_child_of_an_address_space_partner_shares_its_changes() {
    c_guest_prints_on(Libc::Musl, "groupvfork", &[], GROUP_VFORK);
}

/// A futex in a `MAP_SHARED` mapping that a `CLONE_VM` process's partner
/// made after their clone is keyed by its memory: a third process, outside
/// their address space, wakes it through its own mapping of the file, as
/// gVisor's Sentry wakes a stub's syscall thread
/// (`guests/c/sharedvmfutex.c`).
#[test]
fn a_shared_futex_mapped_after_a_clone_vm_is_woken_from_outside() {
    c_guest_prints_on(
        Libc::Musl,
        "sharedvmfutex",
        &[],
        "woken through another mapping: 1, the waiter woken: 1\n",
    );
}

/// A traced process's clone with `CLONE_PTRACE` makes a child its tracer
/// traces from the clone on: the tracer's wait for it as the clone returns
/// finds its first `SIGSTOP`, then its end (`guests/c/cloneptrace.c`).
#[test]
fn a_clone_ptrace_child_is_the_tracers_as_the_clone_returns() {
    c_guest_prints_on(
        Libc::Musl,
        "cloneptrace",
        &[],
        "the clone's child the tracer's at once: 1, its end seen by the tracer: 1, by its parent: 1\n",
    );
}

/// A child forked by a process that shares its address space with another
/// stops itself, and its parent sees the stop and the exit after its
/// continue: the child holds none of its parent's locks
/// (`guests/c/groupforkstop.c`).
#[test]
fn a_child_of_an_address_space_partner_stops_and_goes_on() {
    c_guest_prints_on(
        Libc::Musl,
        "groupforkstop",
        &[],
        "the child stopped: 1, exited after it was continued: 1\n",
    );
}

/// Futexes in a shared mapping of a file are keyed by their offset in the
/// file: a wake of one page's word, through a mapping of the whole memfd,
/// wakes the waiter that mapped that page alone, not another page's
/// (`guests/c/sharedfutexkeys.c`).
#[test]
fn shared_futexes_are_keyed_by_their_offset_in_the_file() {
    c_guest_prints_on(
        Libc::Musl,
        "sharedfutexkeys",
        &[],
        "woken: 1; the second page's waiter woken: 1, the first's not: 1\n",
    );
}

/// An open with `O_CREAT` of a name that other processes make and remove
/// at once never fails for want of the file, as on Linux
/// (`guests/c/ocreatrace.c`): in a directory of the host's (`/tmp`, where
/// macOS fails such an open with `ENOENT` while another process removes
/// the name) and in fwe's store (`/dev/shm`, where an open can find the
/// file made by another and removed again before it holds it). SQLite
/// opened its log read-only when one failed so.
#[test]
fn an_open_that_creates_never_finds_no_file() {
    let prog = build_c_dynamic("ocreatrace", Libc::Musl, true);
    for (case, path) in [("host", "/tmp/ocreatrace"), ("store", "/dev/shm/ocreatrace")] {
        let root = libc_rootfs(Libc::Musl, &format!("musl-ocreatrace-{case}"));
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        // Its failed calls and fwe's notes, to name the open that failed.
        let trace = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("ocreatrace-{case}.trace"));
        let _ = std::fs::remove_file(&trace);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--strace=failures").arg(format!("--strace-file={}", trace.display()));
        cmd.arg("--root").arg(&root).arg(&prog).arg(path);
        let out = run_bounded(cmd);
        let _ = std::fs::remove_dir_all(&root);
        let traced = std::fs::read_to_string(&trace).unwrap_or_default();
        let _ = std::fs::remove_file(&trace);
        let about: Vec<&str> =
            traced.lines().filter(|l| l.contains("ocreatrace")).take(40).collect();
        assert_eq!(
            stdout(&out),
            "opens with O_CREAT that found no file: 0; that failed otherwise: 0\n",
            "{path}: {}\nthe failed calls and notes about the file:\n{}",
            String::from_utf8_lossy(&out.stderr),
            about.join("\n")
        );
        assert_eq!(out.status.code(), Some(0), "{path}");
    }
}

/// The shared futex table's steps as processes take them: waiters woken,
/// moved to another word and woken there, a wait that times out, a
/// priority-inheritance lock handed over (`guests/c/futexspec.c`). With
/// `FWE_SPEC_TRACES` set to a directory, the run traces its steps of the
/// table to `FutexTable.trace` there, which `tools/check-tla.sh traces`
/// checks against `verify/tla/FutexTable.tla` (CI runs it alone, so that
/// no other process changes the table meanwhile).
#[test]
fn the_shared_futex_table_takes_its_specs_steps() {
    let prog = build_c_dynamic("futexspec", Libc::Musl, true);
    let root = libc_rootfs(Libc::Musl, "musl-futexspec");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    if let Some(dir) = std::env::var_os("FWE_SPEC_TRACES") {
        let dir = PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        let trace = dir.join("FutexTable.trace");
        let _ = std::fs::remove_file(&trace);
        cmd.arg(format!("--strace-file={}", trace.display()));
    }
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        stdout(&out),
        "woken 1, moved 3, then woken 3, waiters woken 4; timed out 1; the PI lock handed over 1\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// A proc mounted inside a tmpfs is reached through the tmpfs's link to it,
/// as gVisor's sandbox lays out its `/proc`: a file opens, the link reads
/// as itself, a program runs through its descriptor's link there, and proc's
/// `self/fd` bound into the tmpfs reopens a descriptor by its number, an
/// `O_PATH` directory's as a directory to list (`guests/c/proclink.c`).
#[test]
fn a_mountpoint_reopened_in_its_root_names_the_same_path() {
    for args in [&[][..], &["overlay"][..]] {
        c_guest_prints_on(
            Libc::Musl,
            "mountfd",
            args,
            "mounted: 0 0, reopened 1, the same path: 1\n\
             reopened through its link 1, the same path: 1\n",
        );
    }
}

#[test]
fn proc_inside_a_tmpfs_is_reached_through_its_link() {
    c_guest_prints_on(
        Libc::Musl,
        "proclink",
        &[],
        "mounted: 0 0 0\n\
         the link: 17 sandbox-proc/self\n\
         status through the link: read\n\
         bound self/fd: 0, reopened by number: read\n\
         an O_PATH directory reopened lists: yes\n\
         an O_PATH directory reopened lists: yes\n\
         run through the link\n",
    );
}

/// A descriptor of proc's `self/fd` bound into a tmpfs outlives that
/// tmpfs's lazy unmounting by another process, and reopens a descriptor
/// by its number there, as gVisor's Sentry does after its proc-umounter
/// detaches `/proc` (`guests/c/procdetached.c`).
#[test]
fn proc_kept_past_its_lazy_unmounting() {
    c_guest_prints_on(
        Libc::Musl,
        "procdetached",
        &[],
        "bound: 0, detached: 1\n\
         reopened through the detached self/fd: lists\n",
    );
}

/// gVisor's gofer makes its root as on Linux: a tmpfs on `/proc/fs`, `/proc`
/// bound recursively inside it without the unbindable tmpfs, its `self/fd`
/// bound onto its `fs`, mounts pinned and checked through the bound proc,
/// then `pivot_root(".", ".")` into the tmpfs and a chroot into the bound
/// root (`guests/c/gofermount.c`).
#[test]
fn gvisors_gofer_makes_its_root() {
    c_guest_prints_on(
        Libc::Musl,
        "gofermount",
        &[],
        "slave: ok\n\
         tmpfs on /proc/fs: ok\n\
         unbindable: ok\n\
         mkdir: ok\n\
         proc bound in it: ok\n\
         self/fd bound: ok\n\
         root bound: ok\n\
         root read-only: ok\n\
         tmpfs read-only: ok\n\
         pivot: ok\n\
         descriptors through the bound self/fd: /etc\n\
         proc unmounted: ok\n\
         /proc/self: gone\n\
         chroot: ok\n\
         the root's file: there\n",
    );
}

/// A tracer waits for its children as any parent does: one it does not
/// trace that ends (`waitid`), and one its tracee made with `CLONE_PARENT`,
/// which stops itself (`wait4` with `WUNTRACED`), as gVisor's Sentry waits
/// for each stub process (`guests/c/tracerwait.c`).
#[test]
fn a_tracer_waits_for_its_untraced_and_foster_children() {
    c_guest_prints_on(
        Libc::Musl,
        "tracerwait",
        &[],
        "tracee stopped: 1\n\
         its CLONE_PARENT child, the tracer's, stopped: 1\n\
         and killed: 1\n\
         an untraced child's end: 0 1 3\n",
    );
}

/// A tracer that detaches from its child with `SIGSTOP` and attaches again,
/// as gVisor's Sentry does with each stub process's syscall thread: each
/// attach's stop is reported once, as a ptrace stop, and the child is then
/// in it, its group stop not reported apart to its parent, which traces
/// it; the detach leaves it untraced as it returns, so the attach right
/// after it takes (`guests/c/tracedstop.c`).
#[test]
fn a_traced_childs_group_stop_is_reported_once_as_its_trace_stop() {
    c_guest_prints_on(
        Libc::Musl,
        "tracedstop",
        &[],
        "attaches that stopped: 200 of 200\n\
         options set: 200 of 200\n\
         stops reported twice: 0\n",
    );
}

/// A program that copies a piece of its own code holding a system call
/// into memory it maps and runs the copy runs what it was built with, not
/// the branch fwe put at the call in place (`guests/c/copiedcode.c`), as
/// gVisor's Sentry runs its stub code in its stub processes; and so does
/// a copy that first runs once the code it was copied from is unmapped, as
/// a stub process unmaps all but its stub code.
#[test]
fn code_copied_from_the_program_runs_as_built() {
    c_guest_prints_on(
        Libc::Musl,
        "copiedcode",
        &[],
        "the copy called\nit returned 42\nsource unmapped: 0\nthe copy called, its source gone\nit returned 43\n",
    );
}

/// Processes made with `CLONE_FILES` and without `CLONE_VM` share one
/// descriptor table as Linux shares it: a descriptor either opens after
/// the clone (an eventfd with its count) is the other's at its number, a
/// new one takes the lowest number free in the one table, a close by
/// either is both's (a pipe's reader sees its end), a `dup2` over the
/// other's number and close-on-exec are the table's, an exec keeps a copy,
/// and one that ends hands what only it held to the other; an argument
/// that is not a descriptor fetches none (`guests/c/sharedfiles.c`).
#[test]
fn processes_share_a_descriptor_table() {
    c_guest_prints_traced_on(
        Libc::Musl,
        "sharedfiles",
        &[],
        "opened after the clone, read by the other: 1\n\
         the number as a pid, not fetched: 1\n\
         the other's eventfd, its count: 5\n\
         lowest free across both: 1\n\
         closed by one, gone for the other: 1\n\
         the other wrote 1; read 1 then 0 at the end\n\
         dup2 over the other's number: 1\n\
         close-on-exec the table's: 1\n\
         the exec'd child read it: 7\n\
         opened by one that ended: 1\n",
    );
}

/// Scheduling policies are each thread's, as on Linux: one a thread sets
/// is its own, not the main thread's; another thread sets it by its tid;
/// the threads and fork children it makes take it, but a fork child once it
/// asked to reset on fork. A real-time thread's host thread is real-time
/// work for the host too, which fwe's notes say, and the host never refuses
/// (`guests/c/schedthreads.c`).
#[test]
fn scheduling_policies_are_each_threads() {
    let prog = build_c_dynamic("schedthreads", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "schedthreads");
    let trace = root.with_extension("trace");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace=failures").arg(format!("--strace-file={}", trace.display()));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    let report = std::fs::read_to_string(&trace).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_file(&trace);
    assert_eq!(
        stdout(&out),
        "the thread set FIFO 10: 0, its policy 1, priority 10\n\
         the main thread's policy: 0; the thread's, by its tid: 1\n\
         the main thread sets the thread's RR 5: 0\n\
         set by the main thread: policy 2, priority 5\n\
         its new thread's policy: 2\n\
         its fork child's policy: 2\n\
         reset on fork: its fork child's policy 0\n\
         back to an ordinary one: 0, policy 0\n\
         the main thread's policy at the end: 0\n",
        "{}\n--- fwe's notes:\n{report}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
    let realtime = report.matches("the host schedules it as real-time work").count();
    assert!(
        realtime >= 4 && !report.contains("refused to schedule"),
        "the host's real-time threads, in fwe's notes:\n{report}"
    );
}

/// A forked child is in its parent's cgroup however the child's start and
/// the parent's record of it interleave.
#[test]
fn a_forked_child_starts_in_its_parents_cgroup() {
    c_guest_prints("cgroupfork", &[], "children elsewhere: 0\n");
}

/// A connect is made once: one a signal the guest ignores lands in
/// succeeds, and a non-blocking one in progress is finished by the next
/// connect (0), after which the socket is connected (`EISCONN`), as on
/// Linux.
#[test]
fn a_connect_is_made_once_however_signals_land() {
    c_guest_prints(
        "connectsig",
        &[],
        "blocking connects failed: 0\nnon-blocking: 115, then 0, then 106\n",
    );
}

/// A tracer of another process's thread finds its stops as Linux
/// reports them: by its process group (with the thread's user as the
/// sender), by its thread id in a pid namespace, and in two namespaces at
/// once, whose threads have the same numbers, each its own.
#[test]
fn traced_threads_are_found_by_group_and_in_namespaces() {
    c_guest_prints(
        "tracethreads",
        &[],
        "by id: 0\nby group: 0\nin a namespace: 0\nside by side: 0 0, same thread numbers: 1\n",
    );
}

/// `/sys`'s buses and classes, which sandboxes bind (WebKit's, Flatpak's
/// `bwrap`): the CPU bus links each CPU's device.
#[test]
fn sys_buses_and_classes_as_sandboxes_bind_them() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "sysbus",
        &[],
        "/sys has bus: 1, class: 1, block: 1, dev: 1, devices: 1\n\
         /sys/bus has cpu: 1; /sys/class has block: 1\n\
         cpu0 links to: ../../../devices/system/cpu/cpu0\nthrough it, a directory: yes\n\
         the bus lists every CPU: yes\n",
    );
}

/// The files of `/proc/<pid>` are timed at about the process's start, as
/// Linux times them when their inodes are made (`guests/c/proctimes.c`):
/// runsc takes its own start from `/proc/self/status`'s.
#[test]
fn proc_pid_files_are_timed_at_the_process_start() {
    // Linux 7.0's output, on arm64.
    c_guest_prints("proctimes", &[], "its status: 1\nits status, opened: 1\na child's status: 1\n");
}

/// `vm.mmap_min_addr` is the lowest address a mapping can be at: natively
/// 4 GiB, which macOS reserves on arm64. A fixed mapping below it is
/// refused to a process without `CAP_SYS_RAWIO` and a hint below it not
/// taken (`guests/c/mmapmin.c`), so gVisor's Sentry places its programs'
/// memory where fwe can map it. To root, a
/// place there asked for with `MAP_FIXED_NOREPLACE` is mapped (Linux) or
/// taken (`EEXIST`, natively), as LTP's `munmap04` expects as it looks for
/// room.
#[test]
fn mappings_stay_at_or_above_mmap_min_addr() {
    // Linux 7.0's output on arm64, with `vm.mmap_min_addr` set to 4 GiB.
    c_guest_prints(
        "mmapmin",
        &[],
        "as root, not replacing, below it: mapped or taken: 1\n\
         so in a fork child: 1\n\
         vm.mmap_min_addr: 4294967296\nfixed below it: errno 1\n\
         fixed, not replacing, below it: errno 1\n\
         a hint below it, placed at or above it: 1\n",
    );
}

/// A directory of an overlay sent to another process (`SCM_RIGHTS`), as
/// runsc's gofer sends the container's root to its Sentry: lookups
/// relative to the received descriptor find every layer's files
/// (`guests/c/ovlpass.c`): layers on a tmpfs, and on the root's own
/// directories.
#[test]
fn an_overlay_directory_sent_to_another_process_shows_every_layer() {
    // Linux 7.0's output, on arm64.
    let want = "received as a directory:\nlower-file: from the lower layer\n\
                upper-file: from the upper layer\nreceived O_PATH:\n\
                lower-file: from the lower layer\nupper-file: from the upper layer\n\
                receiver exited: 0\n";
    c_guest_prints("ovlpass", &[], want);
    c_guest_prints("ovlpass", &["host"], want);
}

/// `/proc/thread-self/ns/net`, as runsc saves a thread's network namespace
/// before it joins a container's, reads as a link and opens, from the main
/// thread and from another (`guests/c/threadself.c`).
#[test]
fn thread_self_namespace_links_open_from_any_thread() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "threadself",
        &[],
        "main thread: a net link 1, opened 1 (errno 0)\n\
         other thread: a net link 1, opened 1 (errno 0)\n",
    );
}

/// Paths through another process's root and working directory
/// (`/proc/PID/root`, `/proc/PID/cwd`) go on in that process's mount
/// namespace (`guests/c/procroot.c`), as runsc reaches a container's root
/// through its gofer's.
#[test]
fn paths_through_another_process_root_are_in_its_mount_namespace() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "procroot",
        &[],
        "through its root: the child's\nthrough its working directory: the child's\n\
         in the parent's namespace: errno 2\nchild exited: 0\n",
    );
}

/// A jump to nowhere with a return address of 0, as a gVisor stub thread
/// has, under `--strace`: the program dies of SIGSEGV and fwe's trace
/// reports the fetch fault, reading no code where the return address's
/// would wrap below 0 (`guests/c/fetchfault.c`); and one into code made at
/// run time runs it, fwe looking for no call site before it.
#[test]
fn a_fetch_fault_with_no_return_address_is_reported() {
    use std::os::unix::process::ExitStatusExt;
    let prog = build_c_dynamic("fetchfault", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "glibc-fetchfault");
    let trace = root.with_extension("trace");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace=failures").arg(format!("--strace-file={}", trace.display()));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    let report = std::fs::read_to_string(&trace).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_file(&trace);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("panicked"), "{err}");
    assert_eq!(out.status.signal(), Some(libc::SIGSEGV), "{err}");
    assert!(report.contains("fetch fault at 0x10 "), "{report}");
    assert!(report.contains("x30=0x0;"), "{report}");
    // The fault as the program takes it, where it is and what is there.
    assert!(
        report.contains(
            "fault: signal 11 at 0x10 (nothing mapped), pc 0x10 (nothing mapped), lr 0x0"
        ),
        "{report}"
    );
    let prog = build_c_dynamic("fetchfault", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "glibc-fetchfault-translated");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).arg("translated");
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(7), "{err}");
}

/// A tracer that ends without detaching leaves its tracee as Linux does;
/// one that asked for its tracee to end with it, and outlived it, ends
/// with nothing to kill, and fwe sends no signal.
#[test]
fn a_tracer_that_ends_leaves_its_tracee_as_linux_does() {
    let prog = build_c_dynamic("tracerends", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "glibc-tracerends");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    let err = String::from_utf8_lossy(&out.stderr);
    // Linux 7.0's output, on arm64.
    assert_eq!(
        stdout(&out),
        "left at the attach's stop: running\ncontinued, then left: running\n\
         a tracer that outlived its tracee ends: 0\n",
        "{err}"
    );
    assert!(!err.contains("refused"), "{err}");
    assert_eq!(out.status.code(), Some(0));
}

/// A tracer that detaches from its tracee with a SIGSTOP pending, so it
/// stops for it untraced, and attaches to it again finds it stopped for
/// the new attach at once (`guests/c/reattach.c`), as gVisor's Sentry
/// readies each stub thread: also when it attaches as soon as it detached,
/// as the tracee goes into its stop.
#[test]
fn a_tracer_attaches_again_to_a_tracee_it_left_stopped() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "reattach",
        &[],
        "attached: stopped by 19\ndetached with a SIGSTOP pending: stopped by 19\n\
         attached again: 0\nits stop within five seconds: stopped by 19\nkilled: 9\n",
    );
    // A stub thread, made by a traced process with CLONE_PTRACE and
    // CLONE_VM.
    c_guest_prints(
        "reattach",
        &["followed"],
        "made traced: stopped by 19\n\
         detached with a SIGSTOP pending and attached again, stopped for it at once: 20 of 20\n",
    );
}

/// A stop signal sent before a `SIGCONT` is not taken, by a traced process
/// or one just detached, as Linux's `do_signal_stop` ignores it, whatever
/// stops the process's parent took before it forked
/// (`guests/c/stalestop.c`).
#[test]
fn a_stop_signal_sent_before_a_sigcont_is_not_taken() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "stalestop",
        &[],
        "child stopped for its SIGSTOP: 1\n\
         resumed with it after a SIGCONT, went on and exited: 1\n",
    );
    // Traced, it stops next for the SIGCONT, its tracer's to see.
    c_guest_prints(
        "stalestop",
        &["traced"],
        "child stopped for its SIGSTOP: 1\nthen stopped for: 18\n\
         resumed with it after a SIGCONT, went on and exited: 1\n",
    );
}

/// A child made with an exit signal other than `SIGCHLD` is reported only
/// to a `wait` with `__WCLONE` or `__WALL`, and `__WCLONE` alone passes
/// the other children over, as Linux's `eligible_child` has it
/// (`guests/c/waitclone.c`).
#[test]
fn a_clone_child_is_reported_only_with_wclone_or_wall() {
    c_guest_prints(
        "waitclone",
        &[],
        "a plain wait reaps the plain child: 1\n\
         and then finds no child: 1\n\
         nor the clone child, named: 1\n\
         __WCLONE reaps it: 1\n\
         __WCLONE passes the plain child over: 1\n\
         __WALL reaps both: 1\n",
    );
}

/// A `wait` for a child's stop or end returns as the child ends, whichever
/// thread takes its `SIGCHLD`: the waiter blocks it, four spinning threads
/// take it (`guests/c/waitwoken.c`).
#[test]
fn a_wait_returns_whichever_thread_takes_the_childs_sigchld() {
    c_guest_prints("waitwoken", &[], "children reaped as they ended: 300 of 300\n");
}

/// A tracer that detaches with SIGSTOP as the signal to deliver and at once
/// sends a SIGCONT, as gVisor's Sentry readies a stub's system-call thread,
/// leaves its tracee running: the SIGCONT is the later, however late the
/// tracee takes the SIGSTOP (`guests/c/reattach.c`).
#[test]
fn a_sigcont_after_a_detach_with_sigstop_leaves_the_tracee_running() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "reattach",
        &["detachstop"],
        "made traced: stopped by 19\n\
         detached with SIGSTOP, then sent SIGCONT, went on: 50 of 50\n",
    );
}

/// A crash reporter's attach, as crashpad's: to the process, then to each
/// of its other threads by id, each stop found by a wait for that thread.
#[test]
fn a_tracer_attaches_to_each_thread_of_a_stopped_process() {
    // Linux 7.0's output, on arm64.
    c_guest_prints_traced(
        "attachthreads",
        &[],
        "process: stopped by 19\nthread in ppoll: stopped by 19\nthread sleeping: stopped by 19\n\
         tracer: exit 0\n",
    );
}

/// Tracers side by side: each continues its own tracee, stopped; none's
/// requests reach another's, as their mailboxes' pages are freed and made
/// again.
#[test]
fn tracers_side_by_side_continue_only_their_own_tracees() {
    c_guest_prints("tracestorm", &[], "workers broken: 0, tracees not stopped or continued: 0\n");
}

/// Two processes of a user other than root make the same directory, file
/// and FIFO at once (as PostgreSQL's parallel workers make their temporary
/// directories): neither is refused in what the other made, which is never
/// seen before its owner and mode are set, and no hidden name is listed.
#[test]
fn files_made_at_once_by_another_user_are_seen_whole() {
    c_guest_prints("makerace", &[], "failed: 0, listed clean\n");
}

/// A process `/proc` shows sleeping in a semaphore wait is counted as
/// waiting: fwe's own work on the way there is not shown as a sleep.
#[test]
fn a_process_shown_sleeping_in_a_semaphore_wait_is_counted() {
    c_guest_prints("semwaiters", &[], "workers failed: 0, sleeping waiters not counted: 0\n");
}

/// cgroups made, joined, left and removed side by side under one shared
/// parent: a removal of the parent that finds a child is `EBUSY`, never
/// taking the child or its files with it.
#[test]
fn cgroups_made_and_removed_side_by_side() {
    c_guest_prints_traced("cgrouprace", &[], "failed steps: 0\n");
}

/// A signal for a process whose main thread blocks it is taken by another
/// thread that does not, whether that one waits in `pause` or sleeps.
#[test]
fn a_blocked_signal_goes_to_a_thread_that_takes_it() {
    c_guest_prints("blockedwake", &[], "taken by the other thread\n");
    c_guest_prints("blockedwake", &["sleeping"], "taken by the other thread\n");
}

/// A thread waiting in `ppoll` for a hang-up on a Unix stream socket is
/// woken with `POLLHUP | POLLRDHUP` when the socket is shut down, every
/// time (guests/c/shutpoll.c), once its peer has closed too, and once data
/// has come meanwhile (which macOS's `poll` takes as the end of a wait for
/// a hang-up alone): gVisor's Sentry ends its sandbox so.
#[test]
fn a_shutdown_wakes_a_thread_polling_for_the_hangup() {
    c_guest_prints(
        "shutpoll",
        &[],
        "a waiting thread woken by the shutdown: POLLHUP|POLLRDHUP\nevery round: yes\n\
         with its peer closed: POLLHUP|POLLRDHUP\nwith data come first: POLLHUP|POLLRDHUP\n\
         SOCK_SEQPACKET, every round: yes\n\
         with a fork child holding it: POLLHUP|POLLRDHUP\n",
    );
}

/// A thread waiting in `ppoll` for a hang-up on a `SOCK_SEQPACKET` socket
/// is woken by its shutdown while the process shares its descriptor table
/// with others made meanwhile (guests/c/sharedpoll.c), and descriptors
/// are received, opened and closed around the wait: gVisor's Sentry and
/// its stub processes so wait on each gofer connection.
#[test]
fn a_shutdown_wakes_a_poller_in_a_shared_descriptor_table() {
    c_guest_prints(
        "sharedpoll",
        &[],
        "descriptors received meanwhile: yes\nthe waiting thread: POLLHUP|POLLRDHUP\n\
         the gofer ended: 1\n",
    );
}

/// A `MAP_GROWSDOWN` mapping in space the program freed grows as it is
/// written below, to its limit, and a write is a `SIGSEGV` where another
/// mapping is within the guard gap (guests/c/growsdown.c), as LTP's
/// `mmap18` checks.
#[test]
fn a_grows_down_mapping_grows_into_freed_space() {
    c_guest_prints(
        "growsdown",
        &[],
        "grew to its limit: yes\nwith a mapping in its guard gap: SIGSEGV\n",
    );
}

/// A thread takes its pending signals in Linux's order: its own before the
/// process's, and a synchronous one (a fault's, seccomp's `SIGSYS`) before
/// any other, for its handlers, `sigtimedwait` and a signalfd's reads
/// (guests/c/sigorder.c). gVisor's systrap stub hands a trapped system
/// call back without its result if its `SIGCHLD` handler runs first.
#[test]
fn pending_signals_are_taken_in_linuxs_order() {
    c_guest_prints(
        "sigorder",
        &[],
        "handlers: SIGSYS then SIGCHLD\nown before the process's: SIGUSR2 then SIGUSR1\n\
         sigtimedwait: SIGSYS then SIGCHLD\nsignalfd: SIGSYS then SIGCHLD\n",
    );
}

/// A parent-death signal the host has no signal for (`SIGPWR`, which
/// PostgreSQL's processes ask for) reaches the handler of a process
/// blocked in `epoll_wait` as its parent ends, which fails the wait with
/// `EINTR` (guests/c/pdeathpwr.c), with either C library (musl's waits at
/// a cancellation point). Linux prints the same.
#[test]
fn a_parent_death_signal_the_host_lacks_reaches_its_handler() {
    for libc in [Libc::Glibc, Libc::Musl] {
        c_guest_prints_on(libc, "pdeathpwr", &[], "the handler ran: yes\nepoll_wait: EINTR\n");
    }
}

/// A fault signal as the parent-death signal (`SIGSEGV`, `SIGTRAP`)
/// reaches the handler too, as on Linux, though the host's form of it
/// would look like a fault of the process's own.
#[test]
fn a_parent_death_fault_signal_reaches_its_handler() {
    for sig in ["11", "5"] {
        c_guest_prints_on(
            Libc::Musl,
            "pdeathpwr",
            &[sig],
            "the handler ran: yes\nepoll_wait: EINTR\n",
        );
    }
}

/// Two POSIX timers of one standard signal are each taken, with its own
/// value, as Linux queues each timer's signal entry of its own (merged
/// into the first's pending, the second would wait for it for good).
#[test]
fn two_timers_of_one_standard_signal_both_fire() {
    c_guest_prints("timers2", &[], "first timer: taken\nsecond timer: taken\n");
}

/// A pipe several processes' epoll sets watch with `EPOLLEXCLUSIVE` wakes
/// exactly one of them for each byte written, as LTP's `epoll_wait16`
/// checks.
#[test]
fn an_exclusive_epoll_wake_reaches_one_waiter() {
    c_guest_prints("epollx", &[], "each write woke one waiter: yes\n");
}

/// A listening Unix socket fwe did not make, handed to the program as
/// descriptor 3 (as fwe's display hands Xwayland its X socket, `-listenfd
/// 3`), non-blocking as the display has it: it names itself as what it is
/// (a listening Unix stream socket, at its path), the program's epoll set
/// sees a connection come, it accepts it, reads the client's request as it
/// comes and answers (guests/c/listenfd.c).
#[test]
fn a_listening_socket_handed_to_a_program_takes_connections() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let prog = build_c_dynamic("listenfd", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "listenfd");
    let path = root.with_extension("sock");
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    // A copy numbered 10 or more, as the display hands it: `dup2` of a
    // descriptor onto itself would leave it close-on-exec.
    let fd = fwe_kernel::host::sys::fcntl(listener.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10);
    assert!(fd >= 10);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    // SAFETY: [ffi] only dup2 between fork and exec, which is
    // async-signal-safe; the listener is open across the fork.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn_alone().unwrap();
    drop(listener);
    fwe_kernel::host::sys::close(fd);
    // A client, as an X client is: connected (into the listener's queue,
    // which the program holds from its start), its request written in two
    // parts, the answer awaited.
    let mut client = match std::os::unix::net::UnixStream::connect(&path) {
        Ok(c) => c,
        Err(e) => {
            let out = child.wait_with_output().unwrap();
            panic!(
                "connect: {e}; the program said {:?} ({:?}): {}",
                stdout(&out),
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    };
    client.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    client.write_all(b"l\0\x0b\0").unwrap();
    std::thread::sleep(Duration::from_millis(100));
    client.write_all(b"\0\0\0\0\0\0\0\0").unwrap();
    let mut answer = [0u8; 8];
    let read = client.read_exact(&mut answer);
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_file(&path);
    // Its name, the host's path, which the program did not bind; a
    // listening stream socket.
    let said = stdout(&out);
    assert!(
        said.starts_with("getsockname: 0 family 1 ")
            && said.contains(&format!("path \"{}\"\n", path.display()))
            && said.ends_with("type 1 accepting 1\nlistening socket ready: 1\nrequest: 12 bytes\n"),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(read.is_ok(), "no answer: {read:?}");
    assert_eq!(&answer, b"accepted");
    assert_eq!(out.status.code(), Some(0));
}

/// Memory below `sp` is the program's (guests/c/belowsp.c): a system call
/// and each instruction fwe rewrites leave it as it was, in a program's
/// code and in code made at run time. Go's `runtime.clone` keeps a new
/// thread's start function there across its first system call. Linux
/// prints the same.
#[test]
fn memory_below_sp_is_the_programs() {
    c_guest_prints(
        "belowsp",
        &[],
        "below sp after a system call: kept\nafter a thread pointer write: kept\n\
         after a thread pointer read: kept\nafter a use of x18: kept\n\
         after a cache flush: kept\nafter a system call in code made at run time: kept\n",
    );
}

/// What guests/c/pifutex.c prints, as on Linux.
const PIFUTEX: &str = "lock: 0, the owner's: 1\nagain: -35\na waiter marks it: 1\nunlock: 0\n\
                       the waiter's lock: 0, handed to it: 1, then free: 1\n\
                       with junk where unused: try: 0, unlock: 0, free: 1\n\
                       another's unlock: -1, try: -11, timed lock: -110\n\
                       an owner that never ran: -3\ninterrupted: handler ran 1, then locked: 0\n\
                       setprotocol: 0\ncounted: 8000\n\
                       its owner ended: 130, made consistent: 0, unlocked: 0\n";

/// Priority-inheritance futexes (guests/c/pifutex.c) as Linux runs them:
/// a lock handed to its waiter, its errors, the arguments an operation
/// does not use ignored, a lock a signal interrupts going on after the
/// handler, and both C libraries' `PTHREAD_PRIO_INHERIT` mutexes, robust
/// too (musl's tries `FUTEX_LOCK_PI` as one is made, which PulseAudio
/// asserts on).
#[test]
fn priority_inheritance_locks_are_linuxs() {
    for libc in [Libc::Glibc, Libc::Musl] {
        c_guest_prints_on(libc, "pifutex", &[], PIFUTEX);
    }
}

/// Priority-inheritance futexes in the VM (see
/// [`priority_inheritance_locks_are_linuxs`]): only the pointers an
/// operation reads are taken for guest pointers (musl's unlock of a
/// `PTHREAD_PRIO_INHERIT` mutex leaves junk in the second word's
/// argument, and Wine's PulseAudio driver's lock is one).
#[test]
fn hv_priority_inheritance_locks_are_linuxs() {
    for libc in [Libc::Glibc, Libc::Musl] {
        let prog = build_c_dynamic("pifutex", libc, true);
        let root = libc_rootfs(libc, &format!("vm-pifutex-{}", name_suffix(libc)));
        let Some(mut cmd) = hv_command() else { return };
        cmd.arg("--vm").arg("--strace").arg("--root").arg(&root).arg(&prog);
        let out = run_hv(cmd, "pifutex --vm");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(stdout(&out), PIFUTEX, "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(0));
    }
}

/// `F_GETFL` of each kind of descriptor (guests/c/getfl.c), as Linux
/// reports it: an open's own flags less those it drops (`O_CLOEXEC`,
/// `O_CREAT`), `O_LARGEFILE` only on what `open` and `memfd_create` made
/// (Chromium's GPU sandbox kills a process that sets the bit back on a
/// socket), and each anonymous file's access mode; a file opened only to
/// read, which fwe holds non-blocking for its own sake, with the flags its
/// open asked for, through a duplicate and a fork child's number too, and
/// `O_NONBLOCK` set through any of them seen through all. Linux prints the
/// same.
#[test]
fn file_status_flags_are_linuxs_for_each_kind() {
    c_guest_prints(
        "getfl",
        &[],
        "file: 0x20002\ndirectory: 0x24000\ndirectory, plain open: 0x20000\n\
         file, O_CLOEXEC | O_NOFOLLOW: 0x28002\nfile, O_WRONLY | O_APPEND | O_SYNC: 0x121401\n\
         file, O_NOATIME: 0x60000\nO_PATH | O_DIRECTORY: 0x204000\nO_TMPFILE: 0x424002\n\
         /dev/null: 0x20002\npipe read end: 0\npipe write end: 0x1\nnamed FIFO: 0x20802\n\
         TCP socket: 0x2\nUDP socket: 0x2\nsocketpair: 0x2\nepoll: 0x2\neventfd: 0x2\n\
         signalfd: 0x2\ntimerfd: 0x2\ninotify: 0\nmemfd: 0x20002\npidfd: 0x2\n\
         file, read only: 0x20000\nits duplicate: 0x20000\n\
         set non-blocking through its duplicate: 0x20800\n\
         set blocking again through the first: 0x20000\nin a fork child: 0x20000\n\
         set non-blocking by the child: 0x20800\n",
    );
}

/// A link on the disk to a file fwe makes up (guests/c/hostlink.c), which
/// the host cannot follow, is followed to that file by `stat` and `open`;
/// a missing name (which fwe finds missing in one host call), a link to
/// nothing and a name under a missing directory are `ENOENT`. Linux prints
/// the same.
#[test]
fn a_link_to_a_file_fwe_makes_up_is_followed() {
    c_guest_prints(
        "hostlink",
        &[],
        "a link to /proc/self/mounts: stat a regular file, open read some\n\
         a missing name: stat errno 2, open errno 2\n\
         a link to nothing: stat errno 2, open errno 2\n\
         under a missing directory: stat errno 2, open errno 2\n",
    );
}

/// Descriptors without `O_CLOEXEC` keep working across `execve`
/// (guests/c/execkeep.c): an epoll set and its duplicate, a timerfd that
/// expired meanwhile, an eventfd's count, a signalfd with its blocked
/// signal pending, a file of `/proc` as it read when opened; loaded in
/// place, and with a second thread alive, so fwe re-executes itself. The environment is the
/// one `execve` gave, without the entry the new fwe starts under. Linux
/// prints the same.
#[test]
fn event_descriptors_survive_execve() {
    let want = "MallocZeroOnFree entries: 0\nafter execve: epoll sees 42, its duplicate 42; timerfd 8 bytes, 1 expiry; \
                eventfd 8 bytes, count 5; signalfd 128 bytes, signal 10\n\
                /proc file: 14 bytes, Name:\texeckeep\n";
    c_guest_prints("execkeep", &[], want);
    c_guest_prints("execkeep", &["threaded"], want);
}

/// A duplicated epoll descriptor is the same set (guests/c/epolldup.c), as
/// Tokio's registry clones it: what is added through either number is
/// reported through the other, `EEXIST` for an entry added through the
/// other, the set kept while any number holds it; a fork child's two
/// numbers are one set too. Linux prints the same.
#[test]
fn a_duplicated_epoll_descriptor_is_the_same_set() {
    let line = |how: &str| {
        format!(
            "{how}: add through it 0, seen through the original 7; add through the original 0, \
             again through it errno 17, seen through it 8; original closed, add 0, seen 9\n"
        )
    };
    c_guest_prints(
        "epolldup",
        &[],
        &[
            line("dup"),
            line("dup3"),
            line("F_DUPFD_CLOEXEC"),
            "fork child: inherited 5 through the copy, added through the original, seen 6\n".into(),
        ]
        .concat(),
    );
}

/// `SIGURG` a process blocks and reads through a signalfd, sent by another
/// process as the receiver starts each wait (PostgreSQL's latches), is read
/// every time: never left blocked on the host by fwe's look for signals
/// parked on a thread.
#[test]
fn a_signal_read_through_a_signalfd_always_arrives() {
    c_guest_prints("urgwake", &[], "SIGURG: 20000 of 20000 answered\n");
}

/// A process keeps its pid in its pid namespace across an `execve` made
/// while other threads run, which runs a fresh fwe from the exec state.
#[test]
fn a_pid_namespace_holds_across_a_threaded_execve() {
    let prog = build_c_dynamic("pidnsexec", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "pidnsexec");
    // Inside the root, where `/proc/self/exe` leads back to it.
    let inside = root.join("pidnsexec");
    std::fs::copy(&prog, &inside).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&inside);
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        stdout(&out),
        "before execve: pid 1\nafter execve: pid 1\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// Descriptors received with `MSG_CMSG_CLOEXEC` are close-on-exec.
#[test]
fn received_descriptors_close_on_exec_when_asked() {
    c_guest_prints("scmrights", &["cloexec"], "close-on-exec as asked\n");
}

/// Linux's 253 descriptors go in one message, one more is refused, and
/// descriptors the receiver has no room for are closed.
#[test]
fn descriptors_pass_as_many_as_linux_passes() {
    c_guest_prints("scmrights", &["many"], "received 253\n");
    c_guest_prints("scmrights", &["truncated"], "kept 2, truncated 1, end of pipe 0\n");
}

/// An eventfd, timerfd, signalfd, netlink socket and process descriptor
/// passed to another process work there as they do in their maker.
#[test]
fn emulated_descriptors_work_where_they_are_passed() {
    c_guest_prints(
        "scmrights",
        &["emulated"],
        "timerfd: 8 1\nsignalfd: 128 signal 10\nnetlink: answered 1\npidfd: 1\neventfd: 5\n",
    );
}

/// A socket belongs to the network namespace it was made in: one made
/// before `unshare(CLONE_NEWNET)` binds the initial namespace's loopback
/// and abstract names, one made after the new namespace's (its `lo` down).
#[test]
fn a_socket_stays_in_its_network_namespace() {
    c_guest_prints(
        "netns",
        &["pinned"],
        "early inet 0, late inet -1 errno 99, abstract name in each 0 0\n",
    );
}

/// In a network namespace, a datagram to a loopback port nobody bound
/// there never reaches the host's port of that number; a connected sender
/// gets `ECONNREFUSED`; a reply reaches a client that never bound.
#[test]
fn a_datagram_to_an_unbound_namespace_port_goes_nowhere() {
    c_guest_prints(
        "netns",
        &["unbound"],
        "sent 4, connected 0 named 1, sent 4, then -1 errno 111, host got -1\n\
         served 4, answered 4\n",
    );
}

/// The UDP level's options are fwe's: `UDP_CORK` holds sends until
/// cleared, `UDP_SEGMENT` cuts a send into datagrams, and one fwe cannot
/// honour is refused rather than reaching the host as another option.
#[test]
fn udp_options_are_linuxs() {
    c_guest_prints(
        "sockopts",
        &["udp"],
        "corked:\nuncorked: 5\nsegmented: 4 4 2\nencap: -1 errno 92\n",
    );
}

/// `MSG_FASTOPEN` on an unconnected TCP socket connects and sends, as
/// Linux does; on a connected one it is `EISCONN`.
#[test]
fn fast_open_connects_and_sends() {
    c_guest_prints("sockopts", &["fastopen"], "fast open: sent 5, read 5, again -1 errno 106\n");
}

/// The guest's initial network namespace, which every fwe process shares:
/// a test that changes its links holds this for writing, one that compares
/// what it lists, for reading.
#[allow(clippy::disallowed_types)] // the test process forks only to run a program
static INITIAL_NET: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Links of the guest's initial namespace (guests/c/veth.c `initial`), as
/// rootful Podman makes its network's and aardvark-dns serves it: servers
/// bound to a bridge's address there answer a namespace on the bridge, by
/// datagram from that address and port (as a resolver checks), and by
/// stream; the pair to the namespace goes with it (`ENODEV` deleting it).
#[test]
fn links_of_the_initial_namespace_serve_a_namespace() {
    let _changing = INITIAL_NET.write().unwrap_or_else(|e| e.into_inner());
    c_guest_prints_on(
        Libc::Glibc,
        "veth",
        &["initial"],
        "initial: setup 0 0 0 0 0, bound 0 1\n\
         namespace: setup 0, answer a from the gateway's port 1\n\
         namespace: stream from the gateway: s\n\
         initial: datagram q from the client's address 1; namespace exited 0\n\
         initial: deleted -19 0\n",
    );
}

/// Where a datagram was sent (`IP_PKTINFO`, `IPV6_RECVPKTINFO`), as
/// Docker's embedded resolver asks it of each query on 127.0.0.11 and
/// answers from there: in a namespace, by the address a socket is bound to
/// or reached at, an IPv4 datagram to a dual-stack socket told both ways;
/// an answer from an address or interface the namespace has not refused;
/// in the initial namespace, as the Mac tells it.
#[test]
fn datagrams_tell_where_they_were_sent() {
    c_guest_prints_on(
        Libc::Glibc,
        "pktinfo",
        &[],
        "initial: to 127.0.0.1: 1 bytes, from 127.0.0.1; IP_PKTINFO on 1, local 127.0.0.1 to 127.0.0.1\n\
         namespace: bound 0, IP_PKTINFO 0 reads 1, IPV6_RECVPKTINFO on IPv4 -92\n\
         namespace: to 127.0.0.11: 5 bytes, from 127.0.0.1; IP_PKTINFO on 1, local 127.0.0.11 to 127.0.0.11\n\
         namespace: answered from 127.0.0.11 0, got 1 from 127.0.0.11:5353\n\
         namespace: answering from another address -22, through no interface -19\n\
         namespace: IPv4 to 127.0.0.5: 4 bytes, from ::ffff:127.0.0.1; IPV6_PKTINFO on 1 to ::ffff:127.0.0.5 \
         IP_PKTINFO on 1, local 127.0.0.5 to 127.0.0.5\n\
         namespace: IPv6 to ::1: 3 bytes, from ::1; IPV6_PKTINFO on 1 to ::1\n\
         namespace: not asked: 1 bytes, from 127.0.0.1; nothing told\n",
    );
}

/// Socket filters as Linux keeps them, a socket's own in every process
/// that has it: the options (`SO_GET_FILTER`, `SO_LOCK_FILTER`,
/// `SO_BPF_EXTENSIONS`, the checks); a Unix datagram socket's filter on
/// what a fork child sends, a new image sends, and what is sent to it once
/// passed to another process; none on sockets made after a process with
/// filtered ones was killed (the host gives their handles again); an eBPF
/// filter counting in a map the sender has no descriptor of; an accepted
/// TCP connection with its listener's filter and lock, kept when its
/// connection is dropped, bytes held back until it is taken off, bytes
/// trimmed read in pieces; a listener's filter dropping SYNs, the
/// connection held until the next SYN after it is taken off, ending at a
/// send timeout or with `ETIMEDOUT` once `TCP_SYNCNT`'s are spent; UDP
/// filters reading the IP and UDP headers, dropping and trimming, an eBPF
/// one reading the packet's protocol and device, one loading it
/// (`BPF_ABS`); and a netlink socket's.
#[test]
fn socket_filters_are_linuxs() {
    c_guest_prints_traced(
        "sockfilter",
        &[],
        "options: short -22, none 0, detach none -2, attached 0, count 4, too small -22, \
         got 4 the same 1, extensions 64\n\
         locked: 0 reads 1, unlock -1, attach -1, detach -1\n\
         checked: no return -22, unknown ancillary -22, protocol 0\n\
         child sent: 2 2\n\
         from a fork child: k1\n\
         made after a filtered process was killed: filtered 0\n\
         after execve: k2\n\
         passed: k3\n\
         eBPF on a Unix socket: attached 0, dump -13, counted 2 by a process without the map\n\
         received: a b\n\
         accepted: filter of 10, locked 1\n\
         dropped: 0, filter of 10, locked 1\n\
         held back: ready 0, receive -11; taken off 0: ready 1, got xdata\n\
         trimmed: abc def gh\n\
         UDP: attached 0\n\
         UDP: k1 k2\n\
         UDP dropped: ready 0, receive -11\n\
         UDP trimmed: 3 bytes abc, truncated 0\n\
         UDP eBPF: attached 0, reading data refused -13\n\
         UDP eBPF: e1\n\
         UDP eBPF packet loads: k9\n\
         SYN dropped: connect -115, again -114, writable 0; taken off: writable 1 at the third \
         SYN 1, error 0, accepted 1\n\
         waiting: timed out -115 after a second 1\n\
         TCP_SYNCNT 6, 0 -22, 1 0 reads 1: connect -110 after 7 seconds 1\n\
         netlink: all dropped -11; only the end: type 3, then -11\n",
    );
}

/// A connection from a process of the Mac's (this test) to a guest's
/// listener whose filter drops SYNs: held back from `accept` while it
/// drops them, and accepted, with what was sent on it, at the next SYN
/// once the filter is taken off.
#[test]
fn a_listeners_filter_holds_back_the_macs_connections() {
    use std::io::{BufRead, Write};
    let prog = build_c_dynamic("sockfilter", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "glibc-sockfilter-mac");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).arg("mac");
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    out.read_line(&mut first).unwrap();
    let port: u16 = first.trim().strip_prefix("port ").and_then(|p| p.parse().ok()).expect(&first);
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.write_all(b"hello").unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(50));
    }
    if child.try_wait().unwrap().is_none() {
        let _ = child.kill();
    }
    let status = child.wait().unwrap();
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut out, &mut rest).unwrap();
    let mut err = String::new();
    let _ = std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut err);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        rest, "held: accepted 0, -11\ntaken off: accepted from 127.0.0.1, got hello\n",
        "{err}"
    );
    assert_eq!(status.code(), Some(0));
}

/// An IPv6 socket on the wildcard in a namespace takes IPv4 too, as a
/// pod's server listens (busybox `nc -l`): reached over a bridge of the
/// initial namespace by IPv4, its peer named as an IPv4-mapped address,
/// and on the namespace's loopback by IPv4 and IPv6, an IPv6 client and
/// its peer naming each other `::1`; an `IPV6_V6ONLY` one refuses IPv4,
/// and shares a port with an IPv4 socket, each reached by its family; a
/// dual-stack socket's port is not an IPv4 socket's to bind; and
/// `IPV6_V6ONLY` reads back as set, and is refused once bound.
#[test]
fn a_dual_stack_socket_in_a_namespace_takes_ipv4() {
    let _changing = INITIAL_NET.write().unwrap_or_else(|e| e.into_inner());
    c_guest_prints_on(
        Libc::Glibc,
        "veth",
        &["dual"],
        "initial: setup 0 0 0 0 0\n\
         namespace: setup 0, servers 1 1\n\
         namespace: accepted by IPv4 1, its peer the gateway, mapped 1\n\
         initial: IPv4 over the bridge: d (0)\n\
         namespace: IPv4 loopback: 4 (0)\n\
         namespace: IPv6 loopback: 6 (0)\n\
         namespace: IPv6 names: client ::1 1, its peer [::1]:8080 1, accepted from it 1, \
         at [::1]:8080 1\n\
         namespace: accepted 1 1; IPv6 only, by IPv4: -111, by IPv6: 1\n\
         namespace: port 8082 by IPv4 and by IPv6 only: 1 1\n\
         namespace: 8082 by IPv4: a (0)\n\
         namespace: 8082 by IPv6: b (0)\n\
         namespace: IPv4 on the dual-stack port: -98; IPV6_V6ONLY reads 1, changed once \
         bound -22\n\
         initial: namespace exited 0; deleted -19 0\n",
    );
}

/// Netlink (what `getifaddrs` reads) and `SIOCGIFCONF` list the same
/// interfaces and addresses, the host's in the initial network namespace
/// and `lo` in a new one, whose MTU netlink reports as `SIOCSIFMTU` set it.
#[test]
fn interface_views_agree() {
    let _comparing = INITIAL_NET.read().unwrap_or_else(|e| e.into_inner());
    c_guest_prints(
        "ifaces",
        &[],
        "initial namespace agrees: 1\nnew namespace agrees: 1, lo mtu 1280\n",
    );
}

/// `pipe2` and `eventfd2` refuse flags Linux does not know (`EINVAL`), and
/// a notification pipe as a kernel without the watch queue does
/// (`ENOPKG`).
#[test]
fn pipe_and_eventfd_flags_are_checked() {
    c_guest_prints(
        "specialfds",
        &["flags"],
        "pipe2 -1 errno 22, notification pipe -1 errno 65, eventfd -1 errno 22\n",
    );
}

/// A blocking eventfd write that would overflow its count waits for a
/// read, as Linux's does, and a signal ends the wait with `EINTR`.
#[test]
fn an_overflowing_eventfd_write_waits() {
    c_guest_prints(
        "specialfds",
        &["overflow"],
        "interrupted -1 errno 4, after a read 8, count 5\n",
    );
}

/// A signal two signalfds watch is read once, by the first to read it,
/// and a standard signal sent twice before it is read is pending once.
#[test]
fn a_signal_is_read_once_across_signalfds() {
    c_guest_prints("specialfds", &["once"], "first 128, other signalfd -1 errno 11, again -1\n");
}

/// `SO_PROTOCOL` reports the protocol a socket was made with (ICMP for a
/// ping socket, made where `net.ipv4.ping_group_range` lets every group),
/// a Unix socket's error queue reads as empty, and `SO_ACCEPTCONN` (which
/// the host does not answer) tells a listening socket.
#[test]
fn socket_protocol_and_error_queue_are_linuxs() {
    c_guest_prints(
        "sockopts",
        &["protocol"],
        "ping protocol 1, unix error queue -1 errno 11\n\
         listens: tcp 0 then 1, accepted 0, unix 1\n",
    );
}

/// `poll` and `epoll` take and report events by Linux's numbers:
/// `POLLWRNORM`, `POLLWRBAND` and `POLLRDHUP` as Linux reports them,
/// `POLLMSG` never, `EPOLLRDNORM` for a read.
#[test]
fn poll_events_are_linuxs() {
    c_guest_prints("sockopts", &["events"], "poll 3: 0x100 0x200 0x2001\nepoll 1: 0x40\n");
}

/// A Unix stream socket has hung up (`POLLHUP`) only once shut both ways,
/// as Linux reports it: its peer's shut writing is `POLLRDHUP` and
/// readable, its own shut writing writable; `epoll` reports the hang-up of
/// a socket asked for nothing, and `EPOLLRDHUP` alone before it.
#[test]
fn a_socket_hangs_up_once_shut_both_ways() {
    c_guest_prints(
        "sockopts",
        &["hangups"],
        "peer shut writing: 0x2005\nown writing shut: 0x4\nshut both ways: 0x14\n\
         peer closed: 0x2011\nepoll, a peer shut writing: 1, 2 0x2000\n\
         epoll, the peers closed: nothing asked 0x10, EPOLLRDHUP 0x2010\n",
    );
}

/// A message passing a socket, never read because its receiver ended,
/// goes with the receiver's socket, and the passed socket with it: its
/// peer reads end-of-file, as Chromium's zygote sees the browser go (fwe
/// holds what a message passes until it is read or gone, never longer,
/// and a forked child holds none of it).
#[test]
fn a_socket_passed_in_a_message_never_read_closes_with_it() {
    c_guest_prints_traced(
        "unreadsend",
        &[],
        "the sender alone: sent 1, the answer's end read end-of-file\n\
         a child forked after sending: sent 1, the answer's end read end-of-file\n",
    );
}

/// An epoll entry changed to level-triggered `EPOLLIN` is reported at
/// every wait while data waits, whether it was added asking for nothing
/// (as the X server adds its clients) or edge-triggered.
#[test]
fn an_epoll_entry_changed_to_level_triggered_stays_so() {
    c_guest_prints("sockopts", &["changed"], "level-triggered after a change: 2 2 2\n");
}

/// `SO_PEERCRED` names the peer by the ids it has in the guest,
/// `SO_PASSCRED` brings the sender's credentials, and a sender cannot
/// claim credentials it lacks (`EPERM`).
#[test]
fn unix_socket_credentials_are_the_guests() {
    c_guest_prints(
        "scmrights",
        &["creds"],
        "child: claiming root -1 errno 1\npeer is child 1 uid 1000 gid 1000\n\
         passed 1: child 1 uid 1000 gid 1000\ngiven 1: child 1 uid 1000 gid 1000\n",
    );
}

/// A Unix stream socket's connect to a listener whose queue is full, as
/// Linux answers (macOS refuses it): `EAGAIN` not blocking; waiting while
/// blocking, until the listener accepts or the send timeout ends
/// (`EAGAIN`); `ECONNREFUSED` only where nothing listens.
#[test]
fn unix_connect_to_a_full_queue_waits() {
    c_guest_prints(
        "unixqueue",
        &[],
        "a full queue, not blocking: EAGAIN\n\
         a full queue, with a timeout: EAGAIN, after it\n\
         a full queue, blocking: connected, once one was accepted\n\
         no listener: ECONNREFUSED\n",
    );
}

/// A TCP socket's urgent data reaches `epoll` as `EPOLLPRI`, at every
/// wait while it waits once its entry is changed to level-triggered.
#[test]
fn urgent_data_is_epollpri() {
    c_guest_prints(
        "sockopts",
        &["urgent"],
        "urgent: before 0, after 1 events 0x2\nlevel-triggered after a change: 1 1\n",
    );
}

/// `MSG_TRUNC` returns a datagram's whole length, and `SO_LINGER` is in
/// seconds, as on Linux.
#[test]
fn whole_datagrams_and_linger_seconds() {
    c_guest_prints("sockopts", &["trunc"], "whole datagram: peeked 10, read 10; linger 1 7\n");
}

/// A timerfd's absolute time is on its own clock, and a periodic timer
/// first expires at its value.
#[test]
fn timerfd_keeps_its_clock_and_schedule() {
    c_guest_prints(
        "timerfd",
        &[],
        "clock 1: absolute time kept\nclock 7: absolute time kept\n\
         clock 0: absolute time kept\nperiodic: first at its value\n",
    );
}

/// Real dynamic linking, full startup: a normal `main` linked through musl's
/// crt objects, using the heap and buffered stdio from the shared libc:
/// `ld-musl` relocating itself, `crt` `_start`, `__libc_start_main`, `main`,
/// then `malloc`/`printf`, as a dynamically linked program starts.
#[test]
fn dynamic_hello_runs_through_musl_startup() {
    let prog = build_c_dynamic("dynhello", Libc::Musl, true);
    let root = libc_rootfs(Libc::Musl, "musl-hello");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace").arg("--root").arg(&root).arg(&prog).arg("fun-with-emulators");
    let out = run_bounded(cmd);
    eprintln!("--- dynhello stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(stdout(&out), "dynamic hello, fun-with-emulators\n");
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// Real glibc dynamic linking, minimal case: a PIE with its own `_start`
/// calling only `_exit` (a plain syscall wrapper, so no thread-control-block
/// setup is needed). glibc's dynamic linker is a separate object from the
/// shared libc, so this takes a path musl does not: load `ld-linux`, have
/// it map `libc.so.6` itself at run time (translated through the section-aware
/// `mmap` path, since libc.so.6's code segment also holds its symbol and
/// string tables), resolve `_exit`, and hand off. The trace names where it
/// ended, in libc.
#[test]
fn dynamic_glibc_exit_maps_shared_libc() {
    let prog = build_c_dynamic("dynexit", Libc::Glibc, false);
    let root = libc_rootfs(Libc::Glibc, "glibc-exit");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace").arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    eprintln!("--- dynexit(glibc) stderr:\n{err}");
    assert_eq!(out.status.code(), Some(42));
    // The trace names where the process ended: `_exit`, in libc.
    let ended = err.lines().find(|l| l.contains("exit_group(42) = ? from "));
    assert!(ended.is_some_and(|l| l.contains("libc.so.6+0x")), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// Code prepared once is mapped from its prepared image the next time, in
/// the same root (the files unchanged): the program and its dynamic linker,
/// which fwe loads, and glibc, which the dynamic linker maps; and the
/// program runs as before.
#[test]
fn code_runs_from_its_prepared_image_the_next_time() {
    let root = libc_rootfs(Libc::Glibc, "glibc-image");
    // A copy of its own: other tests run the program built, and prepare it.
    let prog = root.join("dynhello");
    std::fs::copy(build_c_dynamic("dynhello", Libc::Glibc, true), &prog).unwrap();
    let run = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--strace").arg("--root").arg(&root).arg(&prog).arg("again");
        run_bounded(cmd)
    };
    let first = run();
    let second = run();
    let _ = std::fs::remove_dir_all(&root);
    let images = |out: &Output| -> Vec<String> {
        String::from_utf8_lossy(&out.stderr)
            .lines()
            .filter(|l| l.contains("from its prepared image"))
            .map(|l| l.split_whitespace().nth(1).unwrap_or("").to_string())
            .collect()
    };
    assert_eq!(stdout(&first), "dynamic hello, again\n");
    assert_eq!(stdout(&second), "dynamic hello, again\n");
    assert!(images(&first).is_empty(), "{}", String::from_utf8_lossy(&first.stderr));
    // The program, its dynamic linker, and glibc's code: each mapping of
    // it (the dynamic linker maps it again with `PROT_BTI` where the CPU
    // has BTI).
    let second_err = String::from_utf8_lossy(&second.stderr);
    let mapped = second_err.lines().filter(|l| l.starts_with("[fwe] code at ")).count();
    let found = images(&second);
    assert!(
        found.len() >= 3
            && found[..2] == ["exe", "interp"]
            && found[2..].iter().all(|w| w == "code")
            && found.len() - 2 == mapped,
        "{second_err}"
    );
}

/// Real glibc dynamic linking, full startup: a normal `main` linked through
/// glibc's crt objects, using the heap and buffered stdio from the shared
/// libc: `ld-linux` maps and relocates `libc.so.6`, crt `_start`,
/// `__libc_start_main` (thread-control-block and TLS setup), `main`, then
/// `malloc`/`printf`, as a Debian program starts.
#[test]
fn dynamic_glibc_hello_runs_through_libc_startup() {
    let prog = build_c_dynamic("dynhello", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "glibc-hello");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace").arg("--root").arg(&root).arg(&prog).arg("fun-with-emulators");
    let out = run_bounded(cmd);
    eprintln!("--- dynhello(glibc) stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(stdout(&out), "dynamic hello, fun-with-emulators\n");
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// `--vm`: a program that would run natively (a dynamic PIE against glibc
/// or musl) runs in the VM, with its 4 KiB pages.
#[test]
fn hv_vm_option_runs_a_pie_in_the_vm() {
    for libc in [Libc::Glibc, Libc::Musl] {
        let prog = build_c_dynamic("dynhello", libc, true);
        let root = libc_rootfs(libc, "vm-hello");
        let Some(mut cmd) = hv_command() else { return };
        cmd.arg("--vm").arg("--strace").arg("--root").arg(&root).arg(&prog).arg("in the VM");
        let out = run_hv(cmd, "dynhello --vm");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(stdout(&out), "dynamic hello, in the VM\n");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("hypervisor backend: exe entry"), "not in the VM: {err}");
    }
}

/// In the VM, the guest's address space ends at fwe's code page (its
/// exception vectors): a `munmap` reaching past the guest's last page
/// takes that page and leaves fwe's, so the calls after it return.
#[test]
fn hv_a_munmap_past_the_guests_last_page_leaves_fwes() {
    let prog = build_c_dynamic("vmtop", Libc::Musl, true);
    let root = libc_rootfs(Libc::Musl, "vm-top");
    let Some(mut cmd) = hv_command() else { return };
    cmd.arg("--vm").arg("--root").arg(&root).arg(&prog);
    let out = run_hv(cmd, "vmtop --vm");
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        stdout(&out),
        "the guest's last page: mapped, holds 7\n\
         munmap past it: 0\n\
         calls after it: pid read\n\
         the guest's last page: free again\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// In the VM, processes made with `CLONE_FILES` share one descriptor
/// table as they do natively ([`processes_share_a_descriptor_table`],
/// [`a_shutdown_wakes_a_poller_in_a_shared_descriptor_table`]): each VM
/// child, a fresh process, joins its parent's table; and a fork child is
/// not handed fwe's own descriptors of its parent's, the bundles of
/// messages in flight among them, so a socket passed in a message never
/// read closes with its receiver
/// ([`a_socket_passed_in_a_message_never_read_closes_with_it`]).
#[test]
fn hv_processes_share_a_descriptor_table() {
    for (libc, name, want) in [
        (
            Libc::Musl,
            "sharedfiles",
            "opened after the clone, read by the other: 1\n\
             the number as a pid, not fetched: 1\n\
             the other's eventfd, its count: 5\n\
             lowest free across both: 1\n\
             closed by one, gone for the other: 1\n\
             the other wrote 1; read 1 then 0 at the end\n\
             dup2 over the other's number: 1\n\
             close-on-exec the table's: 1\n\
             the exec'd child read it: 7\n\
             opened by one that ended: 1\n",
        ),
        (
            Libc::Glibc,
            "sharedpoll",
            "descriptors received meanwhile: yes\nthe waiting thread: POLLHUP|POLLRDHUP\n\
             the gofer ended: 1\n",
        ),
        (
            Libc::Glibc,
            "unreadsend",
            "the sender alone: sent 1, the answer's end read end-of-file\n\
             a child forked after sending: sent 1, the answer's end read end-of-file\n",
        ),
    ] {
        let prog = build_c_dynamic(name, libc, true);
        let root = libc_rootfs(libc, &format!("vm-{name}"));
        let Some(mut cmd) = hv_command() else { return };
        // Traced: every process's calls, in its standard error, for a
        // failure to be read by.
        cmd.arg("--vm").arg("--strace").arg("--root").arg(&root).arg(&prog);
        let out = run_hv(cmd, name);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(stdout(&out), want, "{name}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(0), "{name}");
    }
}

/// In the VM too, the fault signals another process sends reach the
/// handlers of the one they are sent to, as natively
/// ([`fault_signals_from_another_process_reach_handlers`]): the VM
/// process's handler of the faults in fwe's own code takes them for the
/// guest, never for a fault, which would end the process.
#[test]
fn hv_fault_signals_from_another_process_reach_handlers() {
    let prog = build_c_dynamic("faultsfrom", Libc::Musl, true);
    let root = libc_rootfs(Libc::Musl, "vm-faultsfrom");
    let Some(mut cmd) = hv_command() else { return };
    cmd.arg("--vm").arg("--strace").arg("--root").arg(&root).arg(&prog);
    let out = run_hv(cmd, "faultsfrom");
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(stdout(&out), FAULTS_FROM_OTHER, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// In the VM, processes made with `CLONE_VM` and without `CLONE_THREAD`
/// share one address space, each with a VM of its own, as on Linux and as
/// natively ([`processes_share_an_address_space_made_after_their_clone`] and
/// the guests after it): what one maps, unmaps or protects after the clone
/// holds for the other before the call returns, futexes private and shared
/// are woken across, a fork child's memory is its own and a member's exec
/// leaves the others' memory as it was; a member's vfork child is a member
/// while it runs, and a reader never faults while another member changes
/// the protections around it; and a traced process's `CLONE_PTRACE` child
/// is its tracer's as the clone returns (`guests/c/sharedvm.c`,
/// `sharedvmfutex.c`, `groupforkstop.c`, `groupvfork.c`, `cloneptrace.c`).
#[test]
fn hv_processes_share_an_address_space() {
    for (name, want) in [
        (
            "sharedvm",
            "mapped by the child: made by the child\n\
             the child read the parent's write: 1\n\
             in the child: write to read-only 11, read of unmapped 11, read 0\n\
             the break moved for both: 1\n\
             private futex woken across: 1, fork child's write its own: 1\n\
             code the parent wrote, run by the child: 42\n\
             mapped by a third, which ended\n\
             child exit 7\n\
             mapped alone: 1\n",
        ),
        ("sharedvmfutex", "woken through another mapping: 1, the waiter woken: 1\n"),
        ("groupforkstop", "the child stopped: 1, exited after it was continued: 1\n"),
        ("groupvfork", GROUP_VFORK),
        // A traced process's `CLONE_PTRACE` child, its tracer's as the
        // clone returns (`guests/c/cloneptrace.c`).
        (
            "cloneptrace",
            "the clone's child the tracer's at once: 1, its end seen by the tracer: 1, \
             by its parent: 1\n",
        ),
    ] {
        let prog = build_c_dynamic(name, Libc::Musl, true);
        let root = libc_rootfs(Libc::Musl, &format!("vm-{name}"));
        let Some(mut cmd) = hv_command() else { return };
        // Traced: every member's calls, in its standard error, for a
        // failure to be read by.
        cmd.arg("--vm").arg("--strace").arg("--root").arg(&root).arg(&prog);
        let out = run_hv(cmd, name);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(stdout(&out), want, "{name}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(0), "{name}");
    }
}

/// The low part of the address space is the program's, as on Linux, with
/// fwe's file store in use: a JVM's heap at a fixed address below 32 GiB,
/// a hint there taken, a memory file mapped over it fixed (as gVisor maps
/// its memory file), and the whole band macOS's allocator places its
/// ranges in, in the program and in a fork child; the program's
/// environment is without the entry fwe's process starts under
/// (`guests/c/lowheap.c`).
#[test]
fn the_low_address_space_is_the_programs() {
    c_guest_prints_on(
        Libc::Musl,
        "lowheap",
        &[],
        "MallocZeroOnFree entries: 0\nthe program maps below 32 GiB: 0\n\
         so does its fork child: 0\n",
    );
}

/// What the host keeps of the address space (macOS's range from 63 GiB,
/// the host's window from 1 TiB) is listed in the program's maps as a
/// mapping it cannot remove: a fixed mapping there fails as Linux fails one
/// over such a mapping, a hint is placed elsewhere, and a fork child sees
/// the same in its parent's listing, as gVisor's Sentry reads its stub
/// processes'. What the listing shows free, up to the top, is free
/// (`guests/c/hostkept.c`).
#[test]
fn the_hosts_kept_address_space_is_listed_as_a_mapping() {
    c_guest_prints(
        "hostkept",
        &[],
        "64 GiB listed: ---p (anonymous)\n\
         2 TiB listed: ---p (anonymous)\n\
         a mapping there, not replacing: EEXIST\n\
         a fixed mapping there: ENOMEM\n\
         a hint there placed elsewhere, in a listed mapping: 1\n\
         its fork child sees the same: 1\n\
         every gap the listing shows is free: 1\n",
    );
}

/// A part of a file mapped again and again, shared, as gVisor maps parts
/// of its memory file, shows every write through any of its mappings
/// (`guests/c/samesegment.c`).
#[test]
fn a_part_of_a_file_mapped_again_and_again_shows_every_write() {
    c_guest_prints_on(
        Libc::Musl,
        "samesegment",
        &[],
        "201 mappings of one file show its every write: 1\n",
    );
}

/// In the VM, a part of a file mapped again and again, shared (as gVisor
/// maps parts of its memory file), is mapped into the VM once: a mapping
/// of a part of the file a segment already holds uses that segment. The
/// flight recorder counts the VM's mappings: the slab, fwe's region and
/// the file's one segment, not one per mapping (`guests/c/samesegment.c`).
#[test]
fn hv_a_part_of_a_file_mapped_again_uses_its_segment() {
    let prog = build_c_dynamic("samesegment", Libc::Musl, true);
    let root = libc_rootfs(Libc::Musl, "vm-samesegment");
    let Some(mut cmd) = hv_command() else { return };
    let log = out_dir().join(format!("hv-samesegment-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&log);
    cmd.arg("--vm").arg("--hv-record").arg(format!("file:{}", log.display()));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_hv(cmd, "samesegment");
    let _ = std::fs::remove_dir_all(&root);
    let record = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_file(&log);
    assert_eq!(
        stdout(&out),
        "201 mappings of one file show its every write: 1\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let maps = record.lines().filter(|l| l.contains("> hv_vm_map")).count();
    assert!(maps <= 4, "{maps} mappings into the VM:\n{record}");
}

/// In the VM, an `mmap` hint whose range is free is taken as given, as
/// Linux takes it, mappings hinted side by side read as one, and a read
/// or write across mappings backed apart is whole (guests/c/mmaphint.c).
#[test]
fn hv_mmap_takes_a_free_hint() {
    let prog = build_c_dynamic("mmaphint", Libc::Musl, true);
    let root = libc_rootfs(Libc::Musl, "vm-mmaphint");
    let Some(mut cmd) = hv_command() else { return };
    cmd.arg("--vm").arg("--root").arg(&root).arg(&prog);
    let out = run_hv(cmd, "mmaphint --vm");
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(stdout(&out), "hint: taken, 7 9\nread across: 6 across\nbetween: whole\n");
}

/// Real Debian coreutils: unmodified glibc programs from a Debian rootfs run
/// and produce correct output, which takes glibc dynamic linking, process
/// startup, file and terminal calls and the exit status.
#[test]
fn debian_coreutils_true_and_false_exit_status() {
    assert_eq!(run_debian("true", &[], &[]).status.code(), Some(0));
    assert_eq!(run_debian("false", &[], &[]).status.code(), Some(1));
}

#[test]
fn debian_coreutils_echo_prints_arguments() {
    let out = run_debian("echo", &["hello", "world"], &[]);
    assert_eq!(stdout(&out), "hello world\n");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn debian_coreutils_seq_counts() {
    let out = run_debian("seq", &["1", "5"], &[]);
    assert_eq!(stdout(&out), "1\n2\n3\n4\n5\n");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn debian_coreutils_env_shows_environment() {
    let out = run_debian("env", &[], &[]);
    assert!(stdout(&out).lines().any(|l| l == "FOO=bar"), "env output: {:?}", stdout(&out));
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn debian_coreutils_cat_echoes_stdin() {
    let out = run_debian("cat", &[], b"one\ntwo\n");
    assert_eq!(stdout(&out), "one\ntwo\n");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn debian_coreutils_sort_orders_lines() {
    let out = run_debian("sort", &[], b"banana\napple\ncherry\n");
    assert_eq!(stdout(&out), "apple\nbanana\ncherry\n");
    assert_eq!(out.status.code(), Some(0));
}

/// Real Debian `ls`: a program with a transitive shared-library graph
/// (`ls` → `libselinux` → `libpcre2`, plus `libc`). The dynamic linker
/// finds and maps each library from the rootfs, resolving one against another,
/// before `ls` lists a directory. With output to a pipe, GNU `ls` prints one
/// sorted name per line.
#[test]
fn debian_coreutils_ls_lists_directory() {
    // A directory with known contents inside the shared rootfs.
    let dir = debian_root().join("lsdir");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["alpha", "beta", "gamma"] {
        std::fs::write(dir.join(name), b"x").unwrap();
    }
    let out = run_debian("ls", &["/lsdir"], &[]);
    assert_eq!(stdout(&out), "alpha\nbeta\ngamma\n");
    assert_eq!(out.status.code(), Some(0));
}

/// Real Debian bash (run with `-c`, non-interactively), a large glibc
/// program linked against libtinfo: it starts up, parses, and runs
/// builtins, arithmetic and loops in the shell process.
#[test]
fn debian_bash_runs_a_command() {
    let out = run_debian("bash", &["-c", "echo hello world"], &[]);
    assert_eq!(stdout(&out), "hello world\n");
    assert_eq!(out.status.code(), Some(0));
}

/// Debian's git, driven by Debian's bash inside the guest: a repository is
/// created, committed to on two branches, merged, stashed, rebased,
/// searched (`git grep` compiles its pattern with PCRE2's JIT, so code
/// written to writable and executable memory runs), blamed, packed with
/// `gc` and cloned over `file://` (through `/bin/sh` and
/// `git-upload-pack`). Every object name is fixed by the dates, and each
/// matches what git on the host makes of the same steps.
#[test]
fn debian_git_runs_a_workflow() {
    let _workload = workload();
    let root = std::env::temp_dir().join(format!("fwe-git-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for dir in ["lib", "bin", "usr/bin", "usr/lib/git-core", "home/u"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    for entry in std::fs::read_dir(debian_root().join("lib")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), root.join("lib").join(entry.file_name())).unwrap();
    }
    std::fs::copy(debian_bin("bash"), root.join("bin/bash")).unwrap();
    std::fs::copy(debian_bin("git"), root.join("usr/bin/git")).unwrap();
    // As Debian installs them: the shell, and git's helpers as links to git.
    std::os::unix::fs::symlink("bash", root.join("bin/sh")).unwrap();
    std::os::unix::fs::symlink("../../bin/git", root.join("usr/lib/git-core/git")).unwrap();
    std::os::unix::fs::symlink("git", root.join("usr/lib/git-core/git-upload-pack")).unwrap();

    let script = r#"
        set -e
        export HOME=/home/u GIT_CONFIG_NOSYSTEM=1
        export GIT_AUTHOR_DATE=2026-01-01T00:00:00Z GIT_COMMITTER_DATE=2026-01-01T00:00:00Z
        cd /home/u
        git init -q -b main repo
        cd repo
        git config user.name Tester
        git config user.email t@example.com
        printf 'one
two
three
' > a.txt
        git add a.txt
        git commit -q -m first
        git switch -q -c feature
        printf 'one
two
three
four
' > a.txt
        git commit -q -am 'feature: four'
        git switch -q main
        printf 'zero
one
two
three
' > a.txt
        git commit -q -am 'main: zero'
        git merge -q --no-edit feature
        git log --graph --format='%h %s'
        git tag v1
        echo scratch >> a.txt
        git stash -q
        git stash list
        git stash pop -q
        git checkout -q -- a.txt
        git rebase -q HEAD~1
        git grep -n two
        git blame -s a.txt
        git gc -q
        git fsck --no-progress --no-dangling
        cd ..
        git clone -q file:///home/u/repo clone
        git -C clone log --format='%h %s'
        git -C clone status --short --branch
    "#;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root")
        .arg(&root)
        .arg(root.join("bin/bash"))
        .args(["-c", script])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null());
    // About 20 s alone: git's commands start many git processes, each a
    // fresh fwe that prepares the 3.7 MB binary's code.
    let out = run_bounded_for(cmd, &[], Duration::from_secs(60));
    eprintln!("--- git stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        stdout(&out),
        "Auto-merging a.txt\n\
         *   add5a56 Merge branch 'feature'\n\
         |\\  \n\
         | * 032b22c feature: four\n\
         * | c45f3f2 main: zero\n\
         |/  \n\
         * fc2d461 first\n\
         stash@{0}: WIP on main: add5a56 Merge branch 'feature'\n\
         a.txt:3:two\n\
         c45f3f2b 1) zero\n\
         ^fc2d461 2) one\n\
         ^fc2d461 3) two\n\
         ^fc2d461 4) three\n\
         2586db8f 5) four\n\
         2586db8 feature: four\n\
         c45f3f2 main: zero\n\
         fc2d461 first\n\
         ## main...origin/main\n"
    );
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// A root filesystem of its own for one Debian program's test (`tag`): the
/// shared libraries, bash as `/bin/sh` and `/bin/bash`, and the `dirs` the
/// test needs. Removed when dropped.
struct ProgramRoot(PathBuf);

impl ProgramRoot {
    fn new(tag: &str, dirs: &[&str]) -> Self {
        let root = std::env::temp_dir().join(format!("fwe-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["lib", "bin", "tmp"].iter().chain(dirs) {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        for entry in std::fs::read_dir(debian_root().join("lib")).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), root.join("lib").join(entry.file_name())).unwrap();
        }
        std::fs::copy(debian_bin("bash"), root.join("bin/bash")).unwrap();
        std::os::unix::fs::symlink("bash", root.join("bin/sh")).unwrap();
        ProgramRoot(root)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    /// `fwe` running `program` (a path inside the root) with a clean
    /// environment.
    fn command(&self, program: &str) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root")
            .arg(&self.0)
            .arg(self.path(program.trim_start_matches('/')))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/tmp")
            .stdin(Stdio::null());
        cmd
    }
}

impl Drop for ProgramRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Debian's SQLite compiling SQL into programs for its own virtual machine
/// (its bytecode, the VDBE) and running them: some 600 statements, each
/// different and so compiled anew, a recursive query drawing the
/// Mandelbrot set in floating point, window functions, a trigger, an
/// upsert returning what it wrote with a generated column, and JSON's
/// table functions. The output is what SQLite prints on Linux (and on
/// macOS, where it was taken).
#[test]
fn debian_sqlite_compiles_and_runs_its_own_programs() {
    let _workload = workload();
    let root = ProgramRoot::new("sqlite-vdbe", &[]);
    std::fs::copy(debian_bin("sqlite3"), root.path("bin/sqlite3")).unwrap();
    std::fs::copy(debian_bin("seq"), root.path("bin/seq")).unwrap();
    let script = r#"
set -e
cd /tmp
sqlite3 db "create table t(x integer primary key, y)"
sqlite3 db "with recursive c(x) as (select 1 union all select x + 1 from c where x < 2000) insert into t select x, x * 7 % 101 from c"
# Statements compiled one by one, each different: SQLite turns each into
# a program for its virtual machine, then runs it.
for i in $(seq 1 600); do
    echo "insert into r values ($i, (select count(*) from t where y % $i = 0) + $i * $i);"
done | sqlite3 -cmd "create table r(i integer primary key, v)" db
sqlite3 db "select count(*), sum(v), max(v) from r"
sqlite3 db "with recursive
  xaxis(x) as (values(-2.0) union all select x + 0.05 from xaxis where x < 1.2),
  yaxis(y) as (values(-1.0) union all select y + 0.1 from yaxis where y < 1.0),
  m(iter, cx, cy, x, y) as (
    select 0, x, y, 0.0, 0.0 from xaxis, yaxis
    union all
    select iter + 1, cx, cy, x * x - y * y + cx, 2.0 * x * y + cy from m
    where (x * x + y * y) < 4.0 and iter < 28),
  m2(iter, cx, cy) as (select max(iter), cx, cy from m group by cx, cy),
  a(t) as (select group_concat(substr(' .+*#', 1 + min(iter / 7, 4), 1), '')
           from m2 group by cy)
select group_concat(rtrim(t), char(10)) from a"
sqlite3 db "select x, sum(y) over (order by x rows 2 preceding), rank() over (order by y desc)
            from t where x <= 6 order by x"
sqlite3 db "create table log(n);
            create trigger tr after insert on t begin insert into log values (new.x * 2); end;
            insert into t values (3001, 1), (3002, 2);
            select group_concat(n) from log"
sqlite3 db "create table u(k primary key, n, twice as (n * 2));
            insert into u values ('a', 1) on conflict(k) do update set n = n + 1 returning k, n, twice;
            insert into u values ('a', 1) on conflict(k) do update set n = n + 1 returning k, n, twice"
sqlite3 db "select key, value from json_each('{\"a\":[1,2],\"b\":{\"c\":3}}')
            union all select fullkey, atom from json_tree('[10,[20]]') where atom is not null"
"#;
    let mut cmd = root.command("/bin/bash");
    cmd.args(["-c", script]);
    let out = run_bounded_for(cmd, &[], Duration::from_secs(120));
    eprintln!("--- sqlite stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(stdout(&out), SQLITE_PROGRAMS);
    assert_eq!(out.status.code(), Some(0));
}

/// What [`debian_sqlite_compiles_and_runs_its_own_programs`] prints.
const SQLITE_PROGRAMS: &str = r#"600|72201050|360019
                                    ....#
                                   ..#*..
                                 ..+####+.
                            .......+####....   +
                           ..##+*##########+.++++
                          .+.##################+.
              .............+###################+.+
              ..++..#.....*#####################+.
             ...+#######++#######################.
          ....+*################################.
 #############################################...
          ....+*################################.
             ...+#######++#######################.
              ..++..#.....*#####################+.
              .............+###################+.+
                          .+.##################+.
                           ..##+*##########+.++++
                            .......+####....   +
                                 ..+####+.
                                   ..#*..
                                    ....#
                                    +.
1|7|6
2|21|5
3|42|4
4|63|3
5|84|2
6|105|1
6002,6004
a|1|2
a|2|4
a|[1,2]
b|{"c":3}
$[0]|10
$[1][0]|20
"#;

/// Debian's SQLite: a write-ahead-logged
/// database (its index shared between processes through a `MAP_SHARED`
/// mapping) with three processes inserting at once under `fcntl` locks,
/// then full-text search, a recursive query, JSON, an integrity check and
/// the schema. The writers log SQLite's own account of an error (its
/// extended code, the host call that failed) to standard error.
#[test]
fn debian_sqlite_runs_a_database() {
    let _workload = workload();
    let root = ProgramRoot::new("sqlite", &[]);
    std::fs::copy(debian_bin("sqlite3"), root.path("bin/sqlite3")).unwrap();
    std::fs::copy(debian_bin("seq"), root.path("bin/seq")).unwrap();
    let script = r#"
        set -e
        cd /tmp
        sqlite3 db <<'SQL'
pragma journal_mode=wal;
create table kv(k integer primary key, v text not null unique);
create virtual table docs using fts5(body);
insert into docs values ('the quick brown fox'), ('lazy dogs sleep'), ('quick thinking');
SQL
        for w in 1 2 3; do
            (for i in $(seq 1 8); do
                sqlite3 -cmd '.timeout 10000' -cmd '.log stderr' db "insert into kv(v) values ('w$w-$i')"
            done) &
        done
        wait
        sqlite3 db "select count(*), count(distinct substr(v, 1, 2)) from kv"
        sqlite3 db "select rowid from docs where docs match 'quick' order by rowid"
        sqlite3 db "with recursive c(x) as (select 1 union all select x + 1 from c where x < 10)
                    select group_concat(x * x) from c"
        sqlite3 db "select json_object('a', 1, 'b', json_array(2, 3))"
        sqlite3 db "pragma integrity_check"
        sqlite3 db "select sql from sqlite_schema where name = 'kv'"
    "#;
    // Its failed calls and fwe's notes, for an error SQLite logs (a
    // file it opened read-only after a failed open).
    let trace =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("sqlite-{}.trace", std::process::id()));
    let _ = std::fs::remove_file(&trace);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace=failures").arg(format!("--strace-file={}", trace.display()));
    cmd.arg("--root").arg(&root.0).arg(root.path("bin/bash"));
    cmd.env_clear().env("PATH", "/usr/bin:/bin").env("HOME", "/tmp").stdin(Stdio::null());
    cmd.args(["-c", script]);
    // Each sqlite3 is a fresh fwe preparing the 1.5 MB library's code.
    let out = run_bounded_for(cmd, &[], Duration::from_secs(60));
    eprintln!("--- sqlite stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    let traced = std::fs::read_to_string(&trace).unwrap_or_default();
    let _ = std::fs::remove_file(&trace);
    if !out.stderr.is_empty() {
        // The failed calls on the database's files and fwe's notes about
        // a creating open, all of them; the whole trace kept with the
        // tests' traces (CI keeps those of a failed job).
        let about = traced.lines().filter(|l| l.contains("/tmp/db") || l.contains("O_CREAT"));
        eprintln!("--- failed calls on its files:\n{}", about.collect::<Vec<_>>().join("\n"));
        let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-traces");
        let _ = std::fs::create_dir_all(&kept);
        let _ = std::fs::write(kept.join(format!("sqlite-{}.trace", std::process::id())), &traced);
    }
    assert_eq!(
        stdout(&out),
        "wal\n\
         24|3\n\
         1\n\
         3\n\
         1,4,9,16,25,36,49,64,81,100\n\
         {\"a\":1,\"b\":[2,3]}\n\
         ok\n\
         CREATE TABLE kv(k integer primary key, v text not null unique)\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// Where fetched packages are cached (`FWE_FETCH_CACHE`, or under
/// `target/`), so a test downloads each only once. It holds the files
/// fetched and nothing unpacked from them ([`unpacked_roots`]): CI caches
/// it, and a cache restored over what is there can leave half of it.
fn fetch_cache() -> PathBuf {
    std::env::var_os("FWE_FETCH_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo().join("target/fetched-packages"))
}

/// Where the roots unpacked from fetched packages are kept, apart from
/// the packages ([`fetch_cache`]). A root is whole only with its mark
/// ([`COMPLETE`]), an attribute no cache's archive keeps: a root a cache
/// gave back, whole or not, is unpacked again.
fn unpacked_roots() -> PathBuf {
    repo().join("target/fetched-roots")
}

/// Held while this process makes cached root `root` (or adds to it):
/// test processes run side by side, and two that find it unmade would
/// unpack into it at once. A lock on a file beside it, released when the
/// file is dropped; the root is looked at again once it is held.
fn making(root: &Path) -> std::fs::File {
    let parent = root.parent().expect("a root in a directory");
    std::fs::create_dir_all(parent).unwrap();
    let name = root.file_name().expect("a root's name").to_string_lossy();
    let lock = std::fs::File::create(parent.join(format!(".{name}.lock"))).unwrap();
    lock.lock().unwrap();
    lock
}

/// `root` made an empty directory, whatever was there: its read-only
/// directories (`/proc`, `/sys`) made writable first, which would stop a
/// removal halfway.
fn emptied(root: &Path) {
    if root.symlink_metadata().is_ok() {
        run_checked(Command::new("chmod").arg("-R").arg("u+rwX").arg(root));
        std::fs::remove_dir_all(root).unwrap();
    }
    std::fs::create_dir_all(root).unwrap();
}

/// The files listed in `guests/<distro>/fetch/<manifest>.txt` (paths and
/// SHA-256s), and the manifest's text.
fn manifest_in(distro: &str, manifest: &str) -> (String, Vec<(String, String)>) {
    let list =
        std::fs::read_to_string(repo().join(format!("guests/{distro}/fetch/{manifest}.txt")))
            .unwrap();
    let packages = list
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_once(' ').unwrap())
        .map(|(p, h)| (p.to_string(), h.to_string()))
        .collect();
    (list, packages)
}

fn manifest(manifest: &str) -> (String, Vec<(String, String)>) {
    manifest_in("debian", manifest)
}

fn sha256(f: &Path) -> String {
    let out = Command::new("shasum").args(["-a", "256"]).arg(f).output_alone().unwrap();
    String::from_utf8_lossy(&out.stdout).split_whitespace().next().unwrap_or("").to_string()
}

/// A file fetched from the first of `urls` that serves it with SHA-256
/// `sha256`, cached under `name`. Tests of this process that want the same
/// file at once wait for one download of it, not two at once from the
/// same server.
fn fetch_pinned(name: &str, urls: &[String], sha256_hex: &str, tag: &str) -> PathBuf {
    type Fetches = std::collections::BTreeMap<String, std::sync::Arc<std::sync::Mutex<()>>>;
    static FETCHING: std::sync::Mutex<Fetches> = std::sync::Mutex::new(Fetches::new());
    let one = FETCHING.lock().unwrap().entry(name.to_string()).or_default().clone();
    let _fetching = one.lock().unwrap_or_else(|e| e.into_inner());
    let cache = fetch_cache();
    std::fs::create_dir_all(&cache).unwrap();
    let file = cache.join(name);
    if file.exists() && sha256(&file) == sha256_hex {
        return file;
    }
    // Other processes fetch at once too, and manifests share packages: each
    // download goes to a name of its own and is renamed into place once it
    // checks out.
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let part = cache.join(format!("{name}.{tag}.{}-{n}.part", std::process::id()));
    let fetched = urls.iter().any(|url| {
        Command::new("curl")
            .args(["-fsSL", "--retry", "3", "--retry-all-errors", "-o"])
            .arg(&part)
            .arg(url)
            .status_alone()
            .is_ok_and(|s| s.success())
            && sha256(&part) == sha256_hex
    });
    assert!(fetched, "could not fetch {name} with SHA-256 {sha256_hex} from {urls:?}");
    std::fs::rename(&part, &file).unwrap();
    file
}

/// The `.deb` files a manifest lists, fetched on first use and checked
/// against the SHA-256 recorded there. They come from deb.debian.org, or
/// from the snapshot of the archive the manifest names
/// (snapshot.debian.org) once a newer version has replaced them.
fn fetched_debs(manifest_name: &str) -> Vec<PathBuf> {
    let (list, packages) = manifest(manifest_name);
    let snapshot = list
        .lines()
        .find_map(|l| l.strip_prefix("# snapshot: "))
        .unwrap_or_else(|| panic!("{manifest_name}: its header names no snapshot"))
        .trim()
        .to_string();
    packages
        .iter()
        .map(|(pool, sha256)| {
            let name = Path::new(pool).file_name().unwrap().to_string_lossy().into_owned();
            let urls = [
                format!("https://deb.debian.org/debian/{pool}"),
                format!("https://snapshot.debian.org/archive/debian/{snapshot}/{pool}"),
            ];
            fetch_pinned(&name, &urls, sha256, manifest_name)
        })
        .collect()
}

/// A root filesystem of the whole system `manifest` lists
/// ([`fetched_debs`]: its own C library and shells among them), unpacked
/// once and cached: base-files first, whose links (`/lib` to `/usr/lib`)
/// the others' files go through, as debootstrap unpacks it.
fn fetched_system(manifest_name: &str) -> PathBuf {
    // One test at a time unpacks: two can want the same root.
    static MAKING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _making = MAKING.lock().unwrap_or_else(|e| e.into_inner());
    let (list, _) = manifest(manifest_name);
    let roots = unpacked_roots();
    let root = roots.join(format!("root-{manifest_name}"));
    let _other_processes = making(&root);
    if completed(&root).as_deref() == Some(list.as_str()) {
        return root;
    }
    let mut debs = fetched_debs(manifest_name);
    let base = |d: &PathBuf| !d.file_name().unwrap().to_string_lossy().starts_with("base-files_");
    debs.sort_by_key(base);
    emptied(&root);
    for deb in &debs {
        // A .deb is an `ar` archive whose data.tar.* holds the files.
        let unpack = roots.join(format!("unpack-{manifest_name}"));
        emptied(&unpack);
        run_checked(Command::new("ar").arg("x").arg(deb).current_dir(&unpack));
        let data = std::fs::read_dir(&unpack)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("data.tar"))
            .unwrap();
        // `-p`: the modes as the archive has them (`/tmp`'s 1777), not
        // narrowed by the umask.
        run_checked(Command::new("tar").arg("xpf").arg(&data).arg("-C").arg(&root));
    }
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    mark_completed(&root, &list);
    root
}

/// The files an Alpine manifest (`guests/alpine/fetch/<manifest>.txt`)
/// lists, fetched from dl-cdn.alpinelinux.org on first use and checked
/// against their SHA-256s.
fn fetched_alpine(manifest_name: &str) -> Vec<PathBuf> {
    let (_, files) = manifest_in("alpine", manifest_name);
    files
        .iter()
        .map(|(path, sha256)| {
            let name = format!("alpine-{}", Path::new(path).file_name().unwrap().to_string_lossy());
            let urls = [format!("https://dl-cdn.alpinelinux.org/alpine/{path}")];
            fetch_pinned(&name, &urls, sha256, manifest_name)
        })
        .collect()
}

/// A root filesystem of what an Alpine manifest lists, unpacked in order
/// and cached: the minirootfs, then each package. An `.apk` is gzipped tar
/// segments, its signature and metadata (dot files) before the files.
fn alpine_root(manifest_name: &str) -> PathBuf {
    // One test at a time makes a root: two can want the same one.
    static MAKING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _making = MAKING.lock().unwrap_or_else(|e| e.into_inner());
    let (list, _) = manifest_in("alpine", manifest_name);
    // How it is unpacked counts too: a root unpacked another way is
    // unpacked again.
    let list = format!("{list}\nunpacked with the archive's modes\n");
    let root = unpacked_roots().join(format!("alpine-root-{manifest_name}"));
    let _other_processes = making(&root);
    if completed(&root).as_deref() == Some(list.as_str()) {
        return root;
    }
    let files = fetched_alpine(manifest_name);
    // What is there goes whole: unpacking over it keeps its directories'
    // modes.
    emptied(&root);
    for f in &files {
        run_checked(
            // With the files' extended attributes (a program's file
            // capabilities, `security.capability`, among them), and their
            // modes as the archive has them (`-p`: `/tmp`'s 1777, not
            // narrowed by the umask).
            Command::new("tar")
                .arg("--xattrs")
                .arg("-xpzf")
                .arg(f)
                .args(["--exclude", ".PKGINFO", "--exclude", ".SIGN.*", "--exclude", ".pre-*"])
                .args(["--exclude", ".post-*", "--exclude", ".trigger", "-C"])
                .arg(&root),
        );
    }
    mark_completed(&root, &list);
    root
}

/// The attribute that marks an unpacked root whole ([`alpine_root`],
/// [`fetched_system`]): a copy that lost its attributes (CI's caches keep
/// none) is unpacked again, as its files can be gone too.
const COMPLETE: &std::ffi::CStr = c"user.fwe-complete";

/// The manifest an unpacked root was marked whole with, if any.
fn completed(root: &Path) -> Option<String> {
    let path =
        std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(root.as_os_str())).ok()?;
    let mut buf = vec![0u8; 1 << 16];
    // SAFETY: [ffi] a NUL-terminated path and name; a buffer of its length.
    let n = unsafe {
        libc::getxattr(path.as_ptr(), COMPLETE.as_ptr(), buf.as_mut_ptr().cast(), buf.len(), 0, 0)
    };
    buf.truncate(usize::try_from(n).ok()?);
    String::from_utf8(buf).ok()
}

/// Mark the unpacked root whole, with the manifest it holds.
fn mark_completed(root: &Path, list: &str) {
    let path =
        std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(root.as_os_str())).unwrap();
    // SAFETY: [ffi] a NUL-terminated path and name; the value's bytes.
    let rc = unsafe {
        libc::setxattr(path.as_ptr(), COMPLETE.as_ptr(), list.as_ptr().cast(), list.len(), 0, 0)
    };
    assert_eq!(rc, 0, "marking {} whole: {}", root.display(), std::io::Error::last_os_error());
}

/// The Alpine release of manifest `manifest_name`'s minirootfs: in full
/// (`3.24.4`), and the image's tag (`alpine:3.24`).
fn alpine_release(manifest_name: &str) -> (String, String) {
    let (_, packages) = manifest_in("alpine", manifest_name);
    let file = packages.iter().map(|(p, _)| p).find(|p| p.contains("minirootfs")).unwrap();
    let full = file.split("alpine-minirootfs-").nth(1).unwrap().split('-').next().unwrap();
    let minor: Vec<&str> = full.split('.').take(2).collect();
    (full.to_string(), format!("alpine:{}", minor.join(".")))
}

/// The minirootfs of an Alpine manifest: the standard `alpine` image's
/// root filesystem, for a container to run.
fn alpine_image(manifest_name: &str) -> PathBuf {
    fetched_alpine(manifest_name)
        .into_iter()
        .find(|f| f.to_string_lossy().contains("minirootfs"))
        .unwrap()
}

/// Whether the tests of fetched programs that `var` gates run: they run
/// only where it is set (CI's own job for them), not on a development
/// machine.
fn fetched_program_tests(var: &str) -> bool {
    let on = std::env::var_os(var).is_some();
    if !on {
        eprintln!("skipped: set {var}=1 to run them");
    } else if var == "FWE_DISPLAY_TESTS" {
        display_started_traced();
    }
    on
}

/// Where `FWE_DISPLAY_TRACE` is set (CI's `display` job), fwe's display
/// started by an fwe with the test process's environment, which has it,
/// before any test's own fwe, whose environment is cleared, starts it
/// without: the display traces the Xwayland it starts ([`display_log`]).
fn display_started_traced() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    if std::env::var_os("FWE_DISPLAY_TRACE").is_none() {
        return;
    }
    STARTED.call_once(|| {
        let _ = display_dir_of_fwe();
        let root = alpine_root("display");
        let out = Command::new(env!("CARGO_BIN_EXE_fwe"))
            .arg("--root")
            .arg(&root)
            .arg(root.join("bin/busybox"))
            .arg("true")
            .stdin(Stdio::null())
            .output_alone()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    });
}

/// Whether the debugger tests run: they need Alpine's strace and gdb
/// (fetched: `guests/alpine/fetch/ptrace.txt`), run only where
/// `FWE_DEBUGGER_TESTS` is set (CI's `debuggers` job).
fn debugger_tests() -> bool {
    fetched_program_tests("FWE_DEBUGGER_TESTS")
}

/// `fwe --pull IMAGE DIR` into a fresh directory, then `script` run by the
/// root's shell `sh` (a path in the root): its output.
fn pulled_and_run(image: &str, sh: &str, script: &str) -> Output {
    let root = std::env::temp_dir().join(format!(
        "fwe-pulled-{}-{}",
        std::process::id(),
        image.replace([':', '/'], "-")
    ));
    let _ = std::fs::remove_dir_all(&root);
    let pull = run_bounded_for(
        {
            let mut c = Command::new(env!("CARGO_BIN_EXE_fwe"));
            c.arg("--pull").arg(image).arg(&root);
            c
        },
        &[],
        Duration::from_secs(300),
    );
    eprintln!("--- pull {image}:\n{}", String::from_utf8_lossy(&pull.stderr));
    assert_eq!(pull.status.code(), Some(0), "pull {image}");
    // The userland, as a user runs it: its root's environment from fwe.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("-r").arg(&root).arg("--cwd").arg("/").arg(sh).args(["-c", script]);
    cmd.env_clear().env("TERM", "dumb");
    let out = run_bounded_for(cmd, &[], Duration::from_secs(180));
    let _ = std::fs::remove_dir_all(&root);
    eprintln!("--- {image} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// Alpine's and Debian's images, pulled from Docker Hub (`fwe --pull`) and
/// run with `--root`: their shells and package tools (`apk add` fetching
/// and installing a package), the owners and set-ID modes an unprivileged
/// unpacking loses kept, and `su` (set-ID) running a command as another
/// user. Only where `FWE_PULL_TESTS` is set
/// (CI): the images' programs are downloaded.
#[test]
fn pulled_images_run() {
    if !fetched_program_tests("FWE_PULL_TESTS") {
        return;
    }
    let out = pulled_and_run(
        "alpine:3.24",
        "/bin/sh",
        "cat /etc/alpine-release; apk --version; stat -c '%a %U:%G' /etc/shadow; id -un; \
         apk add -q --no-progress tree && tree --version | cut -d' ' -f1",
    );
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() == 5 && lines[0].starts_with("3.24."), "{text}");
    assert!(lines[1].starts_with("apk-tools "), "{text}");
    assert_eq!(lines[2..], ["640 root:shadow", "root", "tree"], "{text}");
    assert_eq!(out.status.code(), Some(0));

    let out = pulled_and_run(
        "debian:trixie",
        "/bin/bash",
        "cat /etc/debian_version; dpkg-query -W -f '${Status}\\n' base-files; \
         stat -c '%a %U:%G' /usr/bin/su /etc/shadow; su -s /bin/sh nobody -c 'id -un'",
    );
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() == 5 && lines[0].starts_with("13."), "{text}");
    assert_eq!(
        lines[1..],
        ["install ok installed", "4755 root:root", "640 root:shadow", "nobody"],
        "{text}"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// `fwe --pull` into a userland it pulled before updates it: a changed tag
/// makes the root exactly the new image (a file put there in between is
/// gone), and the same tag again leaves it as it is; a root an earlier fwe
/// pulled into the directory itself, with no record of its image, is made
/// a userland and replaced whole. Only where `FWE_PULL_TESTS` is set (CI).
#[test]
fn pulling_again_updates_the_root() {
    if !fetched_program_tests("FWE_PULL_TESTS") {
        return;
    }
    let dir = std::env::temp_dir().join(format!("fwe-repull-{}", std::process::id()));
    let _ = Command::new("chmod").args(["-R", "u+rwx"]).arg(&dir).status();
    let _ = std::fs::remove_dir_all(&dir);
    // The userland's root is named after it.
    let root = dir.join(dir.file_name().unwrap());
    let pull = |image: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_fwe"));
        c.arg("--pull").arg(image).arg(&dir);
        let out = run_bounded_for(c, &[], Duration::from_secs(300));
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        eprintln!("--- pull {image}:\n{err}");
        assert_eq!(out.status.code(), Some(0), "pull {image}");
        err
    };
    let release = || std::fs::read_to_string(root.join("etc/alpine-release")).unwrap();
    pull("alpine:3.23");
    assert!(release().starts_with("3.23."), "{}", release());
    std::fs::write(root.join("root/mine"), "x").unwrap();
    let said = pull("alpine:3.24");
    assert!(said.contains("holds alpine:3.23; it becomes alpine:3.24"), "{said}");
    assert!(release().starts_with("3.24."), "{}", release());
    assert!(!root.join("root/mine").exists(), "the old root's file is gone");
    std::fs::write(root.join("root/mine"), "x").unwrap();
    let said = pull("alpine:3.24");
    assert!(said.contains("is up to date with alpine:3.24"), "{said}");
    assert!(root.join("root/mine").exists(), "an unchanged image leaves the root as it is");
    // A root an earlier fwe pulled into the directory itself, with no
    // record of its image: the userland's root, moved up.
    let _ = Command::new("chmod").args(["-R", "u+rwx"]).arg(&dir).status();
    let old = dir.with_extension("old");
    let _ = std::fs::remove_dir_all(&old);
    std::fs::rename(&root, &old).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::rename(&old, &dir).unwrap();
    let said = pull("alpine:3.24");
    assert!(said.contains("holds an image fwe did not record; it becomes alpine:3.24"), "{said}");
    assert!(release().starts_with("3.24."), "{}", release());
    assert!(!root.join("root/mine").exists(), "the unrecorded root is replaced whole");
    let _ = Command::new("chmod").args(["-R", "u+rwx"]).arg(&dir).status();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The user guide's tested recipes (`docs/user-guide.md`), run as written:
/// each block marked `<!-- tested: NAME -->` runs in `bash` on the host,
/// in order, sharing a home directory, with `fwe` on the `PATH`, and passes
/// if it prints what the `text` block after it shows. Only where
/// `FWE_PULL_TESTS` is set (CI): they pull images and run their programs.
#[test]
fn user_guide_recipes() {
    if !fetched_program_tests("FWE_PULL_TESTS") {
        return;
    }
    let guide = std::fs::read_to_string(repo().join("docs/user-guide.md")).unwrap();
    let block = |from: usize, fence: &str| -> Option<(String, usize)> {
        let start = guide[from..].find(fence)? + from + fence.len();
        let end = guide[start..].find("\n```")? + start;
        Some((guide[start..end].trim_start_matches('\n').to_string(), end + 4))
    };
    let home = std::env::temp_dir().join(format!("fwe-guide-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_fwe")).parent().unwrap().to_path_buf();
    let mut at = 0;
    let mut ran = Vec::new();
    // Every recipe runs, so one run of CI shows each that fails.
    let mut failed = Vec::new();
    while let Some(i) = guide[at..].find("<!-- tested: ") {
        let i = i + at;
        let name = guide[i + 13..].split(' ').next().unwrap().to_string();
        let (script, after) = block(i, "```sh").unwrap();
        let (want, after) = block(after, "```text").unwrap();
        at = after;
        let mut cmd = Command::new("bash");
        cmd.args(["-euo", "pipefail", "-c", &script]);
        cmd.env_clear().env("HOME", &home);
        cmd.env("PATH", format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", bin.display()));
        let out = run_bounded_for(cmd, &[], Duration::from_secs(900));
        eprintln!("--- guide {name} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
        if stdout(&out) != format!("{want}\n") || out.status.code() != Some(0) {
            eprintln!("--- guide {name} printed ({}):\n{}", out.status, stdout(&out));
            failed.push(name.clone());
        }
        ran.push(name);
    }
    let _ = std::fs::remove_dir_all(&home);
    assert_eq!(ran, ["debian", "alpine", "podman", "docker", "strace"]);
    assert!(failed.is_empty(), "guide recipes that failed: {failed:?}");
}

/// fwe's sound server (`fwe-sound`, which fwe starts) for the sound
/// tests: what its sink plays is recorded through its test interface; the
/// end of its log is kept beside the display tests' files when dropped.
struct SoundServer {
    test: String,
    /// Its directory: its sockets and its log.
    dir: PathBuf,
}

/// What a recording of [`SoundServer::recorded`] held: its frames, those of
/// sound, and the silences between the first and the last of them (where,
/// and how long, in frames), for a failure's report.
struct Recording {
    frames: usize,
    sound: u64,
    first: Option<usize>,
    last: Option<usize>,
    gaps: Vec<(usize, usize)>,
}

impl std::fmt::Display for Recording {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} frames of sound in {}, from frame {:?} to {:?}, silences (at, frames) between: {:?}",
            self.sound, self.frames, self.first, self.last, self.gaps
        )
    }
}

impl Recording {
    /// A recording of 16-bit stereo frames `data`; a silence counts as a
    /// gap from 10 ms (441 frames).
    fn of(data: &[u8]) -> Recording {
        let frames = data.as_chunks::<4>().0;
        let loud = |f: &[u8; 4]| f.iter().any(|&b| b != 0);
        let first = frames.iter().position(loud);
        let last = frames.iter().rposition(loud);
        let mut gaps = Vec::new();
        if let (Some(a), Some(b)) = (first, last) {
            let mut quiet = None;
            for (i, f) in frames[a..=b].iter().enumerate() {
                match (loud(f), quiet) {
                    (false, None) => quiet = Some(a + i),
                    (true, Some(q)) => {
                        if a + i - q >= 441 {
                            gaps.push((q, a + i - q));
                        }
                        quiet = None;
                    }
                    _ => {}
                }
            }
        }
        Recording {
            frames: frames.len(),
            sound: frames.iter().filter(|f| loud(f)).count() as u64,
            first,
            last,
            gaps,
        }
    }
}

impl SoundServer {
    /// The server, checking that the add-on is built beside fwe.
    fn start(test: &str) -> SoundServer {
        let addon = Path::new(env!("CARGO_BIN_EXE_fwe")).with_file_name("fwe-sound");
        assert!(
            addon.is_file(),
            "the sound tests need fwe-sound beside fwe: cargo build -p fwe-sound"
        );
        let socket = fwe_kernel::addon::SOUND.socket().expect("fwe's directory for the user");
        let socket = PathBuf::from(
            <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(socket),
        );
        SoundServer { test: test.to_string(), dir: socket.parent().unwrap().to_path_buf() }
    }

    /// A command of its test interface, and its answer: once a program fwe
    /// started afresh has started the server.
    fn command(&self, line: &str) -> String {
        use std::io::{Read, Write};
        let control = self.dir.join("control");
        let began = Instant::now();
        let mut s = loop {
            match std::os::unix::net::UnixStream::connect(&control) {
                Ok(s) => break s,
                Err(e) => assert!(
                    began.elapsed() < Duration::from_secs(30),
                    "no fwe-sound ({e}): {}",
                    self.log()
                ),
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        s.write_all(format!("{line}\n").as_bytes()).unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).unwrap();
        answer
    }

    /// The end of its log.
    fn log(&self) -> String {
        let log = std::fs::read_to_string(self.dir.join("log")).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(60)..].join("\n")
    }

    /// The frames of sound (not silence) its sink plays while `play` runs,
    /// and a second after, recorded from its monitor as 16-bit stereo at
    /// 44.1 kHz.
    fn recorded(&self, play: impl FnOnce()) -> Recording {
        let raw = self.record();
        play();
        std::thread::sleep(Duration::from_secs(1));
        self.stop(&raw)
    }

    /// The frames of sound its sink plays from now until more than `sound`
    /// of them are recorded (as [`SoundServer::recorded`] records them), or
    /// for `most` at most.
    fn recorded_until(&self, sound: u64, most: Duration) -> Recording {
        let raw = self.record();
        let began = Instant::now();
        // The recording's file, read as it is written (a frame written in
        // part is left out).
        while began.elapsed() < most
            && Recording::of(&std::fs::read(&raw).unwrap_or_default()).sound <= sound
        {
            std::thread::sleep(Duration::from_millis(100));
        }
        self.stop(&raw)
    }

    /// A recording begun, into the file named.
    fn record(&self) -> PathBuf {
        let raw = std::env::temp_dir().join(format!(
            "fwe-sound-{}-{}.raw",
            self.test,
            std::process::id()
        ));
        assert_eq!(self.command(&format!("record {} 44100 2", raw.display())), "ok\n");
        raw
    }

    /// Recording `raw` ([`SoundServer::record`]) stopped: what it holds.
    fn stop(&self, raw: &Path) -> Recording {
        let stopped = self.command(&format!("stop {}", raw.display()));
        assert!(stopped.starts_with("ok "), "{stopped}");
        let rec = Recording::of(&std::fs::read(raw).unwrap());
        let _ = std::fs::remove_file(raw);
        rec
    }
}

impl Drop for SoundServer {
    fn drop(&mut self) {
        let _ = std::fs::write(display_dir().join(format!("sound-{}.log", self.test)), self.log());
    }
}

/// `secs` seconds of a 440 Hz tone and `silence_ms` of silence, as a WAV
/// file: 16-bit stereo at 44.1 kHz. (A player's server can drop what it
/// holds of a stream as it ends: PipeWire's sink to a PulseAudio server
/// corks its stream, what the server holds unplayed, once nothing plays.)
fn tone_wav(secs: u32, silence_ms: u32) -> Vec<u8> {
    let sound = 44_100 * secs;
    let frames = sound + 441 * silence_ms / 10;
    let mut w = b"RIFF".to_vec();
    w.extend((36 + frames * 4).to_le_bytes());
    w.extend(b"WAVEfmt ");
    w.extend(16u32.to_le_bytes());
    w.extend(1u16.to_le_bytes());
    w.extend(2u16.to_le_bytes());
    w.extend(44_100u32.to_le_bytes());
    w.extend((44_100u32 * 4).to_le_bytes());
    w.extend(4u16.to_le_bytes());
    w.extend(16u16.to_le_bytes());
    w.extend(b"data");
    w.extend((frames * 4).to_le_bytes());
    for i in 0..frames {
        let t = f64::from(i) / 44_100.0;
        let s =
            if i < sound { ((t * 440.0 * std::f64::consts::TAU).sin() * 8000.0) as i16 } else { 0 };
        w.extend(s.to_le_bytes());
        w.extend(s.to_le_bytes());
    }
    w
}

/// Run `f` beside two host threads that sleep 2 ms at a time, noting
/// each wake 20 ms or more late: the time it woke, by the UTC wall clock
/// PipeWire's log is stamped in, which thread, and how late. One is at
/// the QoS fwe gives the threads that run guest code (user-interactive):
/// a guest thread late when it is too was held up by the host, not by
/// fwe. The other is a real-time thread (Mach's time-constraint policy,
/// a 2 ms period, as the host's own sound threads run): whether one is on
/// time where the first is not.
fn with_host_stalls<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    static STOP: AtomicBool = AtomicBool::new(false);
    STOP.store(false, SeqCst);
    unsafe extern "C" {
        fn pthread_set_qos_class_self_np(qos: u32, relative: i32) -> i32;
        fn mach_thread_self() -> u32;
        fn thread_policy_set(thread: u32, flavor: u32, policy: *const u32, count: u32) -> i32;
        fn mach_timebase_info(info: *mut [u32; 2]) -> i32;
    }
    fn sleeper(
        name: &'static str,
        setup: fn() -> Result<(), String>,
    ) -> std::thread::JoinHandle<Vec<String>> {
        std::thread::spawn(move || {
            if let Err(e) = setup() {
                return vec![format!("{name}: {e}")];
            }
            let mut late = Vec::new();
            while !STOP.load(SeqCst) {
                let before = Instant::now();
                std::thread::sleep(Duration::from_millis(2));
                let over = before.elapsed().saturating_sub(Duration::from_millis(2));
                if over >= Duration::from_millis(20) {
                    let t = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default();
                    let s = t.as_secs() % 86_400;
                    late.push(format!(
                        "{:02}:{:02}:{:02}.{:06} {name} {} ms late",
                        s / 3600,
                        s / 60 % 60,
                        s % 60,
                        t.subsec_micros(),
                        over.as_millis()
                    ));
                }
            }
            late
        })
    }
    let interactive = sleeper("interactive", || {
        const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
        // SAFETY: [ffi] changes only how the host schedules this thread.
        unsafe { pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0) };
        Ok(())
    });
    let realtime = sleeper("real-time", || {
        const THREAD_TIME_CONSTRAINT_POLICY: u32 = 2;
        let mut tb = [0u32; 2];
        // SAFETY: [ffi] fills the two words given.
        unsafe { mach_timebase_info(&mut tb) };
        let ticks = |ns: u64| (ns * u64::from(tb[1]) / u64::from(tb[0].max(1))) as u32;
        // Period, computation, constraint (in host ticks), preemptible.
        let policy = [ticks(2_000_000), ticks(500_000), ticks(2_000_000), 1];
        // SAFETY: [ffi] changes only how the host schedules this thread; the
        // policy's four words, as the flavor takes them.
        let kr = unsafe {
            thread_policy_set(mach_thread_self(), THREAD_TIME_CONSTRAINT_POLICY, policy.as_ptr(), 4)
        };
        if kr == 0 { Ok(()) } else { Err(format!("the time-constraint policy refused ({kr:#x})")) }
    });
    let out = f();
    STOP.store(true, SeqCst);
    let mut late = interactive.join().unwrap_or_default();
    late.extend(realtime.join().unwrap_or_default());
    late.sort();
    (out, late)
}

/// fwe's PipeWire tunnel module, built by `tools/pipewire/build.py` once
/// in this test process, into a directory of its own (processes side by
/// side each build theirs): the directory `FWE_PIPEWIRE` names to fwe.
fn pipewire_module() -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let base = repo().join(format!("target/pipewire/{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let out = base.join("module");
        run_checked(
            Command::new("python3")
                .arg(repo().join("tools/pipewire/build.py"))
                .arg(fetch_cache())
                .arg(base.join("roots"))
                .arg(&out),
        );
        out
    })
    .clone()
}

/// Linux's sound clients play on fwe's sound server (`fwe-sound`), which
/// they find where a Linux session has its PulseAudio server, given no
/// `PULSE_SERVER`: `pactl` lists it, and a second of tone played by
/// PulseAudio's `paplay`, by ALSA's `aplay` (through ALSA's PulseAudio
/// plugin) and by PipeWire's `pw-play` (through the guest's PipeWire and
/// WirePlumber, to a sink fwe's PipeWire tunnel module makes, to the
/// system server's socket, `/run/pulse/native`) reaches the server's
/// sink, whose monitor records it.
#[test]
fn sound_clients_play_on_fwes_sound_server() {
    if !fetched_program_tests("FWE_SOUND_TESTS") {
        return;
    }
    let sound = SoundServer::start("clients");
    let root = std::env::temp_dir().join(format!("fwe-sound-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(fetched_system("sound")).arg(&root));
    let root = ScratchRoot(root);
    std::fs::write(root.0.join("tmp/tone.wav"), tone_wav(1, 500)).unwrap();
    // For PipeWire, silence for longer than its tunnel holds.
    std::fs::write(root.0.join("tmp/tone-long.wav"), tone_wav(1, 2000)).unwrap();
    // PipeWire's sink on fwe's server, as a user's configuration adds it:
    // fwe's tunnel module (`tools/pipewire/`, PipeWire's own with fwe's
    // patch), which fwe shows in the root's PipeWire module directory.
    // The tunnel keeps half its `pulse.latency` (200 ms by default) at the
    // server and as much in its own ring, and answers a request of the
    // server's its ring cannot fill with silence; PipeWire with no device
    // of its own fills the ring 2048 frames (43 ms) a cycle. A server that
    // wakes unevenly (a CI runner's, whose native clients underrun as well)
    // asks ahead of that: a second's latency keeps up. (The tunnel holds
    // as much once its player is done: the player's file plays silence for
    // longer.)
    let conf = root.0.join("root/.config/pipewire/pipewire.conf.d");
    std::fs::create_dir_all(&conf).unwrap();
    std::fs::write(
        conf.join("mac.conf"),
        "context.modules = [\n\
         \x20 { name = libpipewire-module-fwe-pulse-tunnel\n\
         \x20   args = { tunnel.mode = sink, pulse.server.address = \"unix:/run/pulse/native\",\n\
         \x20            pulse.latency = 1000, node.name = mac } }\n\
         ]\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root.0).arg(root.0.join(&args[0][1..])).args(&args[1..]);
        cmd.env_clear().env("HOME", "/root").env("PATH", "/usr/bin:/bin");
        cmd.env("FWE_PIPEWIRE", pipewire_module());
        let out = run_bounded_for(cmd, &[], Duration::from_secs(120));
        if !out.status.success() {
            // PipeWire's and WirePlumber's own accounts, which the script
            // shows only when pw-play fails (a run that times out ends
            // before).
            let logs: String = ["tmp/pipewire.err", "tmp/wireplumber.err"]
                .iter()
                .filter_map(|f| {
                    let text = std::fs::read_to_string(root.0.join(f)).ok()?;
                    Some(format!("\n--- /{f}:\n{text}"))
                })
                .collect();
            panic!("{args:?}: {}{logs}", String::from_utf8_lossy(&out.stderr));
        }
        stdout(&out)
    };
    let info = run(&["/usr/bin/pactl", "info"]);
    assert!(info.contains("Server Name: PulseAudio (on fwe)"), "{info}");
    assert!(info.contains("Default Sink: fwe\n"), "{info}");
    // A second of tone is 44100 frames, those at its zero crossings silent
    // (900 of them): all are recorded.
    // PipeWire and its session manager, for as long as pw-play plays.
    // WirePlumber links a stream to its own item for a node, made after
    // PipeWire lists the node, and a stream that comes first is refused
    // ("no target node available"): pw-play starts once WirePlumber's
    // default sink, chosen among its items, is the tunnel's. Each quits
    // of the SIGTERM that ends it, with status 0; anything else (a fault,
    // which the kernel's log names) fails the run. Both are ended as soon
    // as pw-play is done (what the tunnel holds then is the file's
    // trailing silence), its stream still playing: the tunnel stops
    // libpulse's thread and drops what that thread had handed its main
    // loop (volumes to set on a stream being destroyed).
    // The tunnel's own account is at debug level: what the server asked
    // of it and what its ring held (a ring that ran dry is sent as
    // silence, which the server plays as sound). The graph's is at info
    // level: a cycle a node had not finished when the next began (an
    // xrun), with when that node was signalled, woke and finished; the
    // node's input for that cycle is silence.
    let pipewire = "export XDG_RUNTIME_DIR=/tmp/xdg; mkdir -p -m 700 $XDG_RUNTIME_DIR
        PIPEWIRE_DEBUG=2,mod.pulse-tunnel:4,pw.node:3 pipewire 2>/tmp/pipewire.err & p=$!
        until [ -S $XDG_RUNTIME_DIR/pipewire-0 ]; do sleep 0.1; done
        wireplumber 2>/tmp/wireplumber.err & w=$!
        until wpctl inspect @DEFAULT_AUDIO_SINK@ 2>/dev/null | grep -q 'node.name = \"mac\"'
        do sleep 0.1; done
        pw-play --target mac /tmp/tone-long.wav; r=$?
        kill $w $p; wait $w; we=$?; wait $p; pe=$?
        if [ $r != 0 ] || [ $we != 0 ] || [ $pe != 0 ]; then
            echo \"pw-play $r, wireplumber $we, pipewire $pe\" >&2
            cat /tmp/pipewire.err /tmp/wireplumber.err >&2; dmesg | tail -20 >&2; exit 1
        fi";
    for player in [
        &["/usr/bin/paplay", "/tmp/tone.wav"][..],
        &["/usr/bin/aplay", "-q", "-D", "pulse", "/tmp/tone.wav"],
        &["/bin/sh", "-c", pipewire],
    ] {
        let (rec, stalls) = with_host_stalls(|| {
            sound.recorded(|| {
                run(player);
            })
        });
        eprintln!("{player:?}: {rec}; the host's late wakes meanwhile: {stalls:?}");
        let said = |f: &str| std::fs::read_to_string(root.0.join(f)).unwrap_or_default();
        assert!(
            rec.sound > 43_000,
            "{player:?}: {rec}, of the tone; the host's late wakes meanwhile: {stalls:?}; \
             PipeWire said: {}; WirePlumber said: {}",
            said("tmp/pipewire.err"),
            said("tmp/wireplumber.err")
        );
    }
}

/// NT synchronization objects (`/dev/ntsync`, `guests/c/ntsync.c`) as
/// wineserver and Wine's processes use them: an object's descriptor is
/// Linux's anonymous inode; a fork child's wait is served by its parent's
/// post; an object made after the fork and passed over a Unix socket
/// (`SCM_RIGHTS`) is waited on in the child; a thread's wait for all of two
/// objects is served once both are posted; a mutex whose owner, another
/// process, left it is killed and then taken as abandoned (`EOWNERDEAD`).
#[test]
fn ntsync_objects_between_processes() {
    c_guest_prints_traced(
        "ntsync",
        &[],
        "device: open\nevent: anon_inode:ntsync\n\
         fork child, then a passed semaphore: status 0\n\
         a thread's wait for both: 0\nowner's child: status 0\nkilled: 0\ntaken: EOWNERDEAD\n",
    );
}

/// Memory below 4 GiB at a fixed address (`guests/c/lowmap.c`), which
/// macOS keeps from every arm64 program: natively `MAP_FIXED_NOREPLACE`
/// finds the place taken (`EEXIST`), and `MAP_FIXED` is given memory there,
/// which fwe backs elsewhere and whose every access it carries out: each
/// size, atomics, the kernel's copies both ways, a thread's and a fork
/// child's reads, a shared file's later writes, `/proc/self/maps`,
/// `mprotect` and `munmap`; code there is refused. A program that maps
/// elsewhere when refused, as HotSpot does, ends well and is told nothing;
/// one that fails after a refusal, as an unpatched Wine does, is told once,
/// on standard error, that such a program runs in fwe's VM.
#[test]
fn memory_below_4_gib_given_to_map_fixed() {
    let prog = build_c("lowmap", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "lowmap");
    // (For the file it maps.)
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    let refused = "noreplace at 0x7ffe0000: EEXIST\n";
    let note = "below 4 GiB, which macOS keeps from every arm64 program: a program that needs \
                it (Wine) runs in fwe's VM (fwe --vm)";
    let run = |arg: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root).arg(&prog).args(arg);
        run_bounded(cmd)
    };
    let out = run(None);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stdout(&out),
        format!(
            "{refused}code at 0x30000000: ENOMEM\n\
             fixed at 0x10000000: mapped there\n\
             stores: read back\n\
             atomics: 42, then 7\n\
             kernel: both ways\n\
             thread and child: 1234 each\n\
             shared file at 0x20000000: mapped there\n\
             file: first, then later\n\
             maps: listed\n\
             mprotect exec: EACCES\n\
             mprotect read: read\n\
             munmap: done\n\
             noreplace at 0x10000000: EEXIST\n"
        ),
        "{err}"
    );
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(!err.contains("below 4 GiB"), "{err}");
    let out = run(Some("elsewhere"));
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert_eq!(stdout(&out), format!("{refused}anywhere: mapped elsewhere\n"), "{err}");
    assert!(!err.contains("below 4 GiB"), "{err}");
    let out = run(Some("fail"));
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert_eq!(stdout(&out), refused, "{err}");
    assert_eq!(err.matches(note).count(), 1, "{err}");
}

/// The examples of the README (`README.md`) and of the user guide
/// (`docs/user-guide.md`), run as written where `FWE_README_TESTS` is set
/// (CI), on fwe's display (`fwe-display`, built beside fwe, which fwe
/// starts and makes its X server's userland for, as for a user). Each
/// block marked `<!-- example: NAME, window "SEARCH"[ WxH][, sound] -->`
/// runs in `bash`, in order, sharing a home directory, with `fwe` and
/// `fwe-fetch` (`tools/fwe-fetch`) on the `PATH` and nothing else set,
/// until a window whose title SEARCH finds (of that size, if given) has
/// drawn; then its processes are ended. A block marked `window WxH`
/// instead waits for a window of that size with no title (its program
/// names none: vkcube's on X). Their sound goes to fwe's sound server
/// (`fwe-sound`, built beside fwe); a block marked `sound` has to have
/// played some once its window has drawn, and one marked `NAME, sound`
/// alone, while it runs to its end, which it reaches with status 0. A
/// window marked `text` shows text on a plain background (a terminal's
/// prompt): a thousand pixels of it drawn, not ten thousand. No example
/// runs fwe's VM, whose programs are not run on a development Mac.
#[test]
fn readme_examples() {
    if std::env::var_os("FWE_README_TESTS").is_none() {
        eprintln!("skipped: set FWE_README_TESTS to run them");
        return;
    }
    let addon = Path::new(env!("CARGO_BIN_EXE_fwe")).with_file_name("fwe-display");
    assert!(addon.is_file(), "{}: build fwe-display beside fwe", addon.display());
    let x = XServer { number: 0, run: Run::Fwe };
    let server = SoundServer::start("readme");
    let home = std::env::temp_dir().join(format!("fwe-readme-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let mut ran = Vec::new();
    // Every example runs, so one run of CI shows each that fails.
    let mut failed = Vec::new();
    for doc in ["README.md", "docs/user-guide.md"] {
        let text = std::fs::read_to_string(repo().join(doc)).unwrap();
        for example in examples_of(&text) {
            if !run_example(&example, &home, &x, &server) {
                failed.push(example.name.clone());
            }
            ran.push(example.name);
        }
    }
    // The display's log, with what each example left.
    let log = std::fs::read(display_dir_of_fwe().join("log")).unwrap_or_default();
    let _ = std::fs::write(display_dir().join("readme-display.log"), log);
    run_checked(Command::new("chmod").arg("-R").arg("u+rwX").arg(&home));
    let _ = std::fs::remove_dir_all(&home);
    let want = [
        "tuxracer",
        "xonotic",
        "vkcube",
        "putty",
        "openttd",
        "winfile",
        "winemine",
        "guide-notepad",
        "guide-xterm",
        "guide-xephyr",
        "guide-vkcube",
        "guide-sound",
    ];
    assert_eq!(ran, want);
    assert!(failed.is_empty(), "examples that failed: {failed:?}");
}

/// An example of a document's ([`readme_examples`]): its name, its
/// script, and what shows it worked.
struct Example {
    name: String,
    script: String,
    /// The window it draws (a title's search, its size), if it draws one.
    window: Option<(String, Option<(i32, i32)>)>,
    sound: bool,
    /// Whether its window shows text alone ([`readme_examples`]).
    text: bool,
}

/// The examples marked in document `text`.
fn examples_of(text: &str) -> Vec<Example> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = text[at..].find("<!-- example: ") {
        let i = i + at + "<!-- example: ".len();
        let marker = &text[i..i + text[i..].find(" -->").unwrap()];
        let mut fields = marker.splitn(2, ", ");
        let name = fields.next().unwrap().to_string();
        let rest = fields.next().unwrap_or_default();
        let (window, rest) = match rest.strip_prefix("window ") {
            Some(w) => {
                let (search, rest) = match w.strip_prefix('"') {
                    Some(quoted) => quoted.split_once('"').unwrap(),
                    // An untitled window, found by its size.
                    None => ("^$", w),
                };
                let mut parts = rest.splitn(2, ',');
                let size = parts.next().unwrap_or_default().trim();
                let size = (!size.is_empty()).then(|| {
                    let (w, h) = size.split_once('x').unwrap();
                    (w.parse().unwrap(), h.parse().unwrap())
                });
                (Some((search.to_string(), size)), parts.next().unwrap_or_default())
            }
            None => (None, rest),
        };
        let flags: Vec<&str> = rest.split(',').map(str::trim).filter(|f| !f.is_empty()).collect();
        assert!(flags.iter().all(|f| matches!(*f, "sound" | "text")), "{marker}");
        let (sound, text_only) = (flags.contains(&"sound"), flags.contains(&"text"));
        assert!(window.is_some() || sound, "{marker}: a window or sound to show it worked");
        let start = i + text[i..].find("```sh\n").unwrap() + "```sh\n".len();
        let end = start + text[start..].find("\n```").unwrap();
        let script = text[start..end].to_string();
        assert!(!script.contains("fwe --vm"), "{marker}: an example runs no VM");
        at = end;
        out.push(Example { name, script, window, sound, text: text_only });
    }
    out
}

/// Example `e` run in home directory `home`, on display `x` with sound
/// server `server`: whether it showed it worked.
fn run_example(e: &Example, home: &Path, x: &XServer, server: &SoundServer) -> bool {
    // `fwe` on the PATH.
    let bin = home.join(format!(".fwe-{}", e.name));
    std::fs::create_dir_all(&bin).unwrap();
    let fwe = bin.join("fwe");
    let line = format!("exec '{}' \"$@\"", env!("CARGO_BIN_EXE_fwe"));
    std::fs::write(&fwe, format!("#!/bin/sh\n{line}\n")).unwrap();
    std::fs::set_permissions(&fwe, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    // `fwe-fetch` beside it, as Homebrew and the release install it.
    std::fs::copy(repo().join("tools/fwe-fetch"), bin.join("fwe-fetch")).unwrap();
    let mut cmd = Command::new("bash");
    // Each command traced with the time it began: a failure tells a
    // download still running from a program that never drew.
    cmd.args(["-xeuo", "pipefail", "-c", &e.script]);
    cmd.env_clear().env("HOME", home).env("PS4", "+ [$(date +%H:%M:%S)] ");
    cmd.env("PATH", format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", bin.display()));
    // The machine's choice of the Mac's Vulkan driver (CI's names
    // MoltenVK: KosmicKrisp, which fwe takes first, has no device on a
    // runner).
    if let Some(driver) = std::env::var_os("FWE_VULKAN_DRIVER") {
        cmd.env("FWE_VULKAN_DRIVER", driver);
    }
    // fwe's Wine for `fwe-fetch wine`, for a build of fwe with no release
    // (the user guide's `FWE_WINE`): CI's `wine-build` job's.
    if let Some(wine) = std::env::var_os("FWE_WINE") {
        cmd.env("FWE_WINE", wine);
    }
    let shot = format!("readme-{}", e.name);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut gui = Gui::run(&shot, cmd);
        let Some((search, size)) = &e.window else {
            // Sound alone: what it plays as it runs to its end.
            let mut status = None;
            let rec = server.recorded(|| status = Some(gui.exits(1200)));
            let status = status.unwrap();
            assert!(status.success(), "{} ended: {status}: {}", e.name, gui.report());
            assert!(rec.sound > 4_410, "{} played {rec}: {}", e.name, gui.report());
            return;
        };
        // Its downloads and installs first.
        x.window_sized(&mut gui, &["--name", search], *size, 1200);
        let least = if e.text { 1_000 } else { 10_000 };
        let drawn = x.drawn_found(&mut gui, &["--name", search], *size, &shot, least, 300);
        assert!(drawn.drawn > least, "{} drew {drawn:?}: {}", e.name, gui.report());
        if e.sound {
            // What it plays after, until it has played a tenth of a second.
            let rec = server.recorded_until(4_410, Duration::from_secs(20));
            assert!(rec.sound > 4_410, "{} played {rec}: {}", e.name, gui.report());
        }
    }))
    .is_ok()
}

/// Run `args` (a program of the root, then its arguments) in a copy of the
/// `ptrace` manifest's Alpine root, with `/prog` the given program, if
/// any: its output, and the root's file `keep` (if any) as it was left.
fn in_debugger_root(args: &[&str], prog: Option<&Path>, keep: Option<&str>) -> (Output, Vec<u8>) {
    let root = std::env::temp_dir().join(format!(
        "fwe-dbg-{}-{}",
        std::process::id(),
        args[0].replace('/', "-")
    ));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(alpine_root("ptrace")).arg(&root));
    if let Some(p) = prog {
        std::fs::copy(p, root.join("prog")).unwrap();
    }
    let _workload = workload();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg("--cwd").arg("/tmp");
    cmd.arg(root.join(args[0].trim_start_matches('/'))).args(&args[1..]);
    // The environment of a Linux login, not the host's.
    cmd.env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").env("HOME", "/root");
    cmd.env("TERM", "dumb").env("SHELL", "/bin/sh");
    let out = run_bounded_for(cmd, &[], Duration::from_secs(180));
    let kept = keep.and_then(|k| std::fs::read(root.join(k.trim_start_matches('/'))).ok());
    let _ = std::fs::remove_dir_all(&root);
    eprintln!("--- {args:?} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    (out, kept.unwrap_or_default())
}

/// Alpine's strace (fetched) traces a shell and what it runs (`-f`): the
/// calls with their arguments as Linux's strace shows them, the child's
/// `execve`, and both ends.
#[test]
fn alpine_strace_traces_a_program() {
    if !debugger_tests() {
        return;
    }
    let (out, trace) = in_debugger_root(
        &["/usr/bin/strace", "-f", "-o", "/tmp/trace", "/bin/sh", "-c", "echo hi; /bin/true"],
        None,
        Some("/tmp/trace"),
    );
    let trace = String::from_utf8_lossy(&trace);
    eprintln!("--- trace:\n{trace}");
    assert_eq!(stdout(&out), "hi\n");
    assert_eq!(out.status.code(), Some(0));
    for want in [
        "execve(\"/bin/sh\", [\"/bin/sh\", \"-c\", \"echo hi; /bin/true\"]",
        "execve(\"/bin/true\", [\"/bin/true\"]",
        "+++ exited with 0 +++",
    ] {
        assert!(trace.contains(want), "no {want:?} in the trace");
    }
    // (strace pads the result into a column.)
    let write = trace.lines().find(|l| l.contains("write(1, \"hi\\n\", 3)"));
    assert!(write.is_some_and(|l| l.ends_with("= 3")), "no write of \"hi\" in the trace");
}

/// Alpine's gdb (fetched) debugs a C program built with debug
/// information: a breakpoint on a function stops it there with its
/// arguments, the backtrace names its caller, `finish` returns its value,
/// and the program runs on to its end.
#[test]
fn alpine_gdb_debugs_a_program() {
    if !debugger_tests() {
        return;
    }
    let prog = build_c_debug("debuggee", Libc::Musl);
    let (out, _) = in_debugger_root(
        &[
            "/usr/bin/gdb",
            "-nx",
            "-batch",
            "-ex",
            "break add",
            "-ex",
            "run",
            "-ex",
            "bt",
            "-ex",
            "print a",
            "-ex",
            "print b",
            "-ex",
            "finish",
            "-ex",
            "delete",
            "-ex",
            "continue",
            "/prog",
        ],
        Some(&prog),
        None,
    );
    let text = stdout(&out);
    for want in [
        "Breakpoint 1, add (a=0, b=1) at",
        "in main () at",
        "$1 = 0",
        "$2 = 1",
        "#1  0x",
        "Value returned is $3 = 1",
        "total 6",
        "exited normally]",
    ] {
        assert!(text.contains(want), "no {want:?} in gdb's output ({}):\n{text}", out.status);
    }
}

/// What the container prints in [`alpine_crun_runs_an_image`].
const IN_CONTAINER: &str = "echo pid $$ host $(hostname); cat /proc/self/cgroup; \
    ls /proc | grep -E '^[0-9]+$' | head -1; grep -E 'CapEff|NoNewPrivs|Seccomp:' /proc/self/status; \
    touch /x 2>&1 | sed 's/.*: //'; mkdir /dev/shm/d 2>&1 | sed 's/.*: //'; echo $(ls /dev); \
    echo $(awk '{print $5}' /proc/self/mountinfo); cat /etc/alpine-release";

/// Alpine's crun (fetched: `guests/alpine/fetch/crun.txt`) runs the
/// standard `alpine` image from the spec it writes itself, with a seccomp
/// profile added: in its own pid, network, IPC, UTS, cgroup and mount
/// namespaces, on a read-only root with the mounts and devices the spec
/// names, with the capabilities it keeps, `no_new_privs`, and the profile
/// refusing `mkdirat`.
#[test]
fn alpine_crun_runs_an_image() {
    let root = std::env::temp_dir().join(format!("fwe-crun-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(alpine_root("crun")).arg(&root));
    let bundle = root.join("bundle");
    std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
    run_checked(
        Command::new("tar")
            .arg("xpzf")
            .arg(alpine_image("crun"))
            .arg("-C")
            .arg(bundle.join("rootfs")),
    );
    let _workload = workload();
    // Traced: the container's run to a file (its program writes its own
    // standard error into what the test reads), for a run that goes wrong.
    let run_trace = root.join("tmp/crun-run.trace");
    let crun = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root).arg("--cwd").arg("/bundle");
        if args[0] == "run" {
            cmd.arg("--strace").arg(format!("--strace-file={}", run_trace.display()));
        } else {
            cmd.arg("--strace=failures");
        }
        cmd.arg(root.join("usr/bin/crun")).args(args);
        let out = run_bounded_for(cmd, &[], Duration::from_secs(120));
        eprintln!("--- crun {args:?} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
        out
    };
    let out = crun(&["--version"]);
    assert!(stdout(&out).contains("crun version 1.17"), "{}", stdout(&out));
    assert_eq!(crun(&["spec"]).status.code(), Some(0));
    // The spec as crun wrote it, with no terminal, the program to run, and
    // a seccomp profile.
    let config = bundle.join("config.json");
    let mut spec = std::fs::read_to_string(&config).unwrap();
    spec = spec.replacen("\"terminal\": true", "\"terminal\": false", 1);
    let args_at = spec.find("\"args\": [").unwrap();
    let args_end = args_at + spec[args_at..].find(']').unwrap() + 1;
    let quoted = format!("{IN_CONTAINER:?}");
    spec.replace_range(args_at..args_end, &format!("\"args\": [\"/bin/sh\", \"-c\", {quoted}]"));
    let linux_at = spec.find("\"linux\": {").unwrap() + "\"linux\": {".len();
    spec.insert_str(
        linux_at,
        "\"seccomp\": {\"defaultAction\": \"SCMP_ACT_ALLOW\", \"architectures\": [\"SCMP_ARCH_AARCH64\"], \
         \"syscalls\": [{\"names\": [\"mkdirat\"], \"action\": \"SCMP_ACT_ERRNO\", \"errnoRet\": 1}]},",
    );
    std::fs::write(&config, spec).unwrap();
    let id = format!("fwe-test-{}", std::process::id());
    let out = crun(&["run", &id]);
    let want = "pid 1 host crun\n0::/\n1\nCapEff:\t0000000020000420\nNoNewPrivs:\t1\nSeccomp:\t2\n\
         Read-only file system\nOperation not permitted\n\
         core fd full mqueue null ptmx pts random shm stderr stdin stdout tty urandom zero\n\
         / /proc /dev /dev/pts /dev/shm /dev/mqueue /sys /sys/fs/cgroup /proc/keys /proc/fs \
         /proc/sys\n3.20.10\n";
    if stdout(&out) != want {
        print_last_calls(&run_trace);
        // And every call that moved a process or made its namespaces.
        let trace = std::fs::read_to_string(&run_trace).unwrap_or_default();
        for line in trace.lines().filter(|l| {
            ["cgroup", "unshare", "clone", "setns", "execve"].iter().any(|w| l.contains(w))
        }) {
            eprintln!("{line}");
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(stdout(&out), want);
    assert_eq!(out.status.code(), Some(0));
}

/// The standard `alpine` image as an OCI archive at `out`, made from its
/// one layer, the minirootfs, as the official image is: named for its
/// release (`docker.io/library/alpine:3.24`). With `docker`, it also has the
/// `manifest.json` that `docker save` writes beside the OCI layout.
fn alpine_oci_archive(manifest_name: &str, out: &Path, docker: bool) {
    let dir = out.with_extension("layout");
    let _ = std::fs::remove_dir_all(&dir);
    let (_, tag) = alpine_release(manifest_name);
    let blobs = dir.join("blobs/sha256");
    std::fs::create_dir_all(&blobs).unwrap();
    let blob = |bytes: &[u8]| {
        let tmp = dir.join("blob");
        std::fs::write(&tmp, bytes).unwrap();
        let digest = sha256(&tmp);
        std::fs::rename(&tmp, blobs.join(&digest)).unwrap();
        (digest, bytes.len())
    };
    let layer = std::fs::read(alpine_image(manifest_name)).unwrap();
    let tar =
        Command::new("gunzip").arg("-c").arg(alpine_image(manifest_name)).output_alone().unwrap();
    let unpacked = dir.join("layer.tar");
    std::fs::write(&unpacked, &tar.stdout).unwrap();
    let diff_id = sha256(&unpacked);
    std::fs::remove_file(&unpacked).unwrap();
    let (layer_digest, layer_size) = blob(&layer);
    let config = format!(
        r#"{{"architecture":"arm64","variant":"v8","os":"linux","config":{{"Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"Cmd":["/bin/sh"]}},"rootfs":{{"type":"layers","diff_ids":["sha256:{diff_id}"]}}}}"#
    );
    let (config_digest, config_size) = blob(config.as_bytes());
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{config_digest}","size":{config_size}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:{layer_digest}","size":{layer_size}}}]}}"#
    );
    let (manifest_digest, manifest_size) = blob(manifest.as_bytes());
    std::fs::write(
        dir.join("index.json"),
        format!(
            r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:{manifest_digest}","size":{manifest_size},"annotations":{{"org.opencontainers.image.ref.name":"docker.io/library/{tag}"}}}}]}}"#
        ),
    )
    .unwrap();
    std::fs::write(dir.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
    let mut entries = vec!["oci-layout", "index.json", "blobs"];
    if docker {
        std::fs::write(
            dir.join("manifest.json"),
            format!(
                r#"[{{"Config":"blobs/sha256/{config_digest}","RepoTags":["{tag}"],"Layers":["blobs/sha256/{layer_digest}"]}}]"#
            ),
        )
        .unwrap();
        entries.push("manifest.json");
    }
    // Without the host's own attributes, which an archive made on Linux
    // would not have.
    run_checked(
        Command::new("tar")
            .args(["--no-xattrs", "--no-mac-metadata", "-cf"])
            .arg(out)
            .args(&entries)
            .current_dir(&dir),
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Print the last calls of each process in the `--strace-file` trace
/// `trace`, for a run that failed.
fn print_last_calls(trace: &Path) {
    use std::io::{Read, Seek, SeekFrom};
    // Its end only: a trace of a program polling for hours holds gigabytes.
    const TAIL: u64 = 16 << 20;
    let (mut bytes, mut cut) = (Vec::new(), false);
    if let Ok(mut f) = std::fs::File::open(trace) {
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        cut = len > TAIL;
        let _ = f.seek(SeekFrom::Start(len.saturating_sub(TAIL)));
        let _ = f.read_to_end(&mut bytes);
    }
    let text = String::from_utf8_lossy(&bytes);
    // A line cut by the start of the tail is dropped.
    let text = if cut { text.split_once('\n').map_or("", |t| t.1) } else { &text };
    let mut pids: Vec<&str> = Vec::new();
    for l in text.lines() {
        let p = l.split(']').next().unwrap_or("");
        if !pids.contains(&p) {
            pids.push(p);
        }
    }
    for p in pids {
        let lines: Vec<&str> = text.lines().filter(|l| l.starts_with(p)).collect();
        eprintln!("--- {p}] last calls:");
        for l in &lines[lines.len().saturating_sub(15)..] {
            eprintln!("{l}");
        }
    }
}

/// What the container prints in [`alpine_podman_runs_an_image`].
const IN_PODMAN: &str = "cat /etc/alpine-release; echo pid $$; id -u; \
    grep -E 'NoNewPrivs|Seccomp:' /proc/self/status; ls /proc | grep -E '^[0-9]+$' | head -1; \
    touch /made-here && echo writable; \
    awk '$5 == \"/\" && / - overlay / {print \"root on overlay\"}' /proc/self/mountinfo; exit 3";

/// Alpine's podman (fetched: `guests/alpine/fetch/podman.txt`), as root
/// with its default storage driver, `overlay`: it loads the standard
/// `alpine` image from an OCI archive and runs a container of it, whose
/// root is an overlay of the image's layer, through conmon and crun
/// (conmon adopting the container's init as a subreaper, and attaching to
/// it over a `SOCK_SEQPACKET` socket); the container's exit status is
/// podman's, and `--rm` leaves no container behind.
#[test]
fn alpine_podman_runs_an_image() {
    let root = std::env::temp_dir().join(format!("fwe-podman-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(alpine_root("podman")).arg(&root));
    let etc = root.join("etc/containers");
    std::fs::write(
        etc.join("storage.conf"),
        "[storage]\ndriver = \"overlay\"\nrunroot = \"/run/containers/storage\"\n\
         graphroot = \"/var/lib/containers/storage\"\n",
    )
    .unwrap();
    std::fs::write(
        etc.join("containers.conf"),
        "[engine]\ncgroup_manager = \"cgroupfs\"\nevents_logger = \"file\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(root.join("root")).unwrap();
    alpine_oci_archive("podman", &root.join("tmp/alpine.tar"), false);
    let _workload = workload();
    let podman = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        // As a login would have it, not the host's.
        cmd.env_clear().env("HOME", "/root").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        // Each process's calls, for a step that fails.
        let trace = root.join("tmp/podman.trace");
        let _ = std::fs::remove_file(&trace);
        cmd.arg("--strace").arg(format!("--strace-file={}", trace.display()));
        cmd.arg("--root").arg(&root).arg(root.join("usr/bin/podman")).args(args);
        let out = run_bounded_for(cmd, &[], Duration::from_secs(300));
        eprintln!(
            "--- podman {args:?} ({}) stderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        // A `run` ends with its container's status; one killed hung.
        if !out.status.success() && (args[0] != "run" || out.status.code().is_none()) {
            print_last_calls(&trace);
            // The whole trace, for CI to keep.
            let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-traces");
            let _ = std::fs::create_dir_all(&kept);
            let _ = std::fs::copy(&trace, kept.join(format!("podman-{}.trace", args[0])));
        }
        out
    };
    let loaded = podman(&["load", "-i", "/tmp/alpine.tar"]);
    let images = podman(&["images", "--format", "{{.Repository}}:{{.Tag}}"]);
    let driver = podman(&["info", "--format", "{{.Store.GraphDriverName}}"]);
    let (release, tag) = alpine_release("podman");
    let run = podman(&["run", "--rm", "--network=none", &tag, "sh", "-c", IN_PODMAN]);
    let after = podman(&["ps", "-a", "--format", "{{.ID}}"]);
    let _ = std::fs::remove_dir_all(&root);
    assert!(stdout(&loaded).contains(&format!("Loaded image: docker.io/library/{tag}")));
    assert_eq!(stdout(&images), format!("docker.io/library/{tag}\n"));
    assert_eq!(stdout(&driver), "overlay\n");
    assert_eq!(
        stdout(&run),
        format!("{release}\npid 1\n0\nNoNewPrivs:\t0\nSeccomp:\t2\n1\nwritable\nroot on overlay\n")
    );
    assert_eq!(run.status.code(), Some(3));
    assert_eq!(stdout(&after), "");
}

/// The server [`alpine_podman_runs_a_pod_on_a_network`] runs in its pod:
/// HTTP on port 8080, one connection at a time.
const POD_SERVER: &str = "while :; do printf 'HTTP/1.0 200 OK\\r\\n\\r\\nfrom the pod\\n' | nc -l -p 8080 >/dev/null; done";

/// Alpine's podman (fetched: `guests/alpine/fetch/podman.txt`), as root,
/// with netavark, its nftables rules and aardvark-dns, only where
/// `FWE_PODMAN_TESTS` is set (CI's `podman` job): a network of its own, a
/// pod on it with a port published on the Mac's loopback and a server in
/// it, and a container on the network that reaches the pod by its name;
/// a client on the Mac reaches the server through the published port,
/// and before the server starts (the pod started, its port published) is
/// reset. Taking the pod and network down leaves nothing behind.
#[test]
fn alpine_podman_runs_a_pod_on_a_network() {
    if !fetched_program_tests("FWE_PODMAN_TESTS") {
        return;
    }
    let root = std::env::temp_dir().join(format!("fwe-podnet-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(alpine_root("podman")).arg(&root));
    let etc = root.join("etc/containers");
    std::fs::write(
        etc.join("storage.conf"),
        "[storage]\ndriver = \"overlay\"\nrunroot = \"/run/containers/storage\"\n\
         graphroot = \"/var/lib/containers/storage\"\n",
    )
    .unwrap();
    std::fs::write(
        etc.join("containers.conf"),
        // netavark's rules through `nft`, the root's nftables.
        "[engine]\ncgroup_manager = \"cgroupfs\"\nevents_logger = \"file\"\n\
         [network]\nfirewall_driver = \"nftables\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(root.join("root")).unwrap();
    // The name servers a system has (`--pull` writes the Mac's so), which
    // aardvark-dns forwards to.
    std::fs::write(root.join("etc/resolv.conf"), std::fs::read("/etc/resolv.conf").unwrap())
        .unwrap();
    alpine_oci_archive("podman", &root.join("tmp/alpine.tar"), false);
    let (_, image) = alpine_release("podman");
    let _workload = workload();
    let step = std::cell::Cell::new(0);
    let podman = |args: &[&str]| {
        step.set(step.get() + 1);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.env_clear().env("HOME", "/root").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        // Each process's calls, for a step that fails.
        let trace = root.join(format!("tmp/podnet-{}-{}.trace", step.get(), args[0]));
        let _ = std::fs::remove_file(&trace);
        cmd.arg("--strace").arg(format!("--strace-file={}", trace.display()));
        cmd.arg("--root").arg(&root).arg(root.join("usr/bin/podman")).args(args);
        let out = run_bounded_for(cmd, &[], Duration::from_secs(300));
        eprintln!(
            "--- podman {args:?} ({}) stdout:\n{}stderr:\n{}",
            out.status,
            stdout(&out),
            String::from_utf8_lossy(&out.stderr)
        );
        if !out.status.success() {
            print_last_calls(&trace);
        }
        out
    };
    // What the steps and the daemons they started did, and the network's
    // name configuration, kept for a failing test: a step's daemon (conmon,
    // aardvark-dns) goes on writing its step's trace.
    let keep = |what: &Path| {
        let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("podman-traces");
        let _ = std::fs::create_dir_all(&kept);
        let _ = Command::new("cp").arg("-R").arg(what).arg(&kept).status();
    };
    let loaded = podman(&["load", "-i", "/tmp/alpine.tar"]);
    let network = podman(&["network", "create", "fwenet"]);
    // A port free a moment ago, which another test can take before the pod
    // publishes it: then its start fails, and the pod is made again on
    // another.
    let mut tries = 0;
    let (port, pod, started) = loop {
        tries += 1;
        let port = free_port();
        let published = format!("127.0.0.1:{port}:8080");
        let pod =
            podman(&["pod", "create", "--name", "web", "--network", "fwenet", "-p", &published]);
        let started = podman(&["pod", "start", "web"]);
        let taken = String::from_utf8_lossy(&started.stderr).contains("address already in use");
        if !taken || tries == 5 {
            break (port, pod, started);
        }
        podman(&["pod", "rm", "-f", "-t", "0", "web"]);
    };
    let before = mac_connection_ends(port);
    let server =
        podman(&["run", "-d", "--pod", "web", "--name", "server", &image, "sh", "-c", POD_SERVER]);
    let by_name =
        podman(&["run", "--rm", "--network", "fwenet", &image, "wget", "-qO-", "http://web:8080/"]);
    let from_mac = http_get_from_the_mac(port);
    let passed =
        stdout(&by_name) == "from the pod\n" && from_mac == "from the pod\n" && before == "reset";
    if !passed {
        keep(&root.join("run/containers/networks"));
        // The rules netavark made, as the initial namespace has them.
        let mut nft = Command::new(env!("CARGO_BIN_EXE_fwe"));
        nft.env_clear().arg("--root").arg(&root).arg(root.join("usr/sbin/nft"));
        nft.args(["list", "ruleset"]);
        let rules = run_bounded_for(nft, &[], Duration::from_secs(60));
        eprintln!(
            "--- nft list ruleset:\n{}{}",
            stdout(&rules),
            String::from_utf8_lossy(&rules.stderr)
        );
        let containers = root.join("var/lib/containers/storage/overlay-containers");
        for c in std::fs::read_dir(&containers).into_iter().flatten().flatten() {
            let resolv = c.path().join("userdata/resolv.conf");
            let name = c.file_name().to_string_lossy().chars().take(12).collect::<String>();
            let at = Path::new(env!("CARGO_TARGET_TMPDIR")).join("podman-traces").join(name);
            let _ = std::fs::create_dir_all(&at);
            let _ = std::fs::copy(&resolv, at.join("resolv.conf"));
        }
    }
    let pod_rm = podman(&["pod", "rm", "-f", "-t", "0", "web"]);
    let network_rm = podman(&["network", "rm", "fwenet"]);
    let left = podman(&["ps", "-a", "--format", "{{.ID}}"]);
    if !passed
        || [&network, &pod, &server, &pod_rm, &network_rm].iter().any(|o| !o.status.success())
    {
        for t in std::fs::read_dir(root.join("tmp")).into_iter().flatten().flatten() {
            if t.file_name().to_string_lossy().ends_with(".trace") {
                keep(&t.path());
            }
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(stdout(&loaded).contains(&image), "{}", stdout(&loaded));
    for (what, out) in
        [("network", &network), ("pod", &pod), ("started", &started), ("server", &server)]
    {
        assert_eq!(out.status.code(), Some(0), "{what}");
    }
    assert_eq!(before, "reset", "a connection with no server behind the port");
    assert_eq!(stdout(&by_name), "from the pod\n");
    assert_eq!(from_mac, "from the pod\n");
    assert_eq!(pod_rm.status.code(), Some(0));
    assert_eq!(network_rm.status.code(), Some(0));
    assert_eq!(stdout(&left), "");
}

/// What the container prints in [`alpine_podman_runs_an_image_with_runsc`]:
/// gVisor's kernel release and the first line of its log, not the host's.
const IN_RUNSC: &str = "cat /etc/alpine-release; echo pid $$; id -u; uname -r; \
    dmesg | head -1 | sed 's/^\\[[^]]*\\] //'; touch /made-here && echo writable; exit 5";

/// The directory holding gVisor's runsc and its `gvisor-bin`, as
/// `tools/gvisor/build.py --asahi-16k` builds them, if `FWE_RUNSC` names
/// one: the runsc tests run only where it does (CI's `runsc-16k` job).
fn runsc_dir() -> Option<PathBuf> {
    let dir = std::env::var_os("FWE_RUNSC").map(PathBuf::from);
    if dir.is_none() {
        eprintln!("skipped: set FWE_RUNSC to a runsc built by tools/gvisor/build.py to run them");
    }
    dir
}

/// A root of Alpine's podman, with `newuidmap` for its rootless runs
/// (fetched: `guests/alpine/fetch/podman-further.txt`), with gVisor's runsc
/// at `runsc` installed as its runtime `runsc`, and an ordinary user with
/// subordinate ids, its home and runtime directory
/// (made its own by [`runsc_step`]'s first step, as root), the script
/// that runs a command as the user in a cgroup of its own ([`DELEGATED`],
/// with util-linux's `unshare`), and the standard `alpine` image's
/// archive at `/tmp/alpine.tar`.
fn runsc_podman_root(runsc: &Path, tag: &str) -> PathBuf {
    let root = delegating_root(tag);
    for f in ["runsc", "gvisor-bin"] {
        run_checked(
            Command::new("cp").arg("-cpR").arg(runsc.join(f)).arg(root.join("usr/local/bin")),
        );
    }
    let etc = root.join("etc/containers");
    std::fs::write(
        etc.join("storage.conf"),
        "[storage]\ndriver = \"overlay\"\nrunroot = \"/run/containers/storage\"\n\
         graphroot = \"/var/lib/containers/storage\"\n",
    )
    .unwrap();
    std::fs::write(
        etc.join("containers.conf"),
        "[engine]\ncgroup_manager = \"cgroupfs\"\nevents_logger = \"file\"\n\
         [engine.runtimes]\nrunsc = [\"/usr/local/bin/runsc\"]\n",
    )
    .unwrap();
    std::fs::write(root.join("etc/subuid"), "user:100000:65536\n").unwrap();
    std::fs::write(root.join("etc/subgid"), "user:100000:65536\n").unwrap();
    for d in ["home/user", "run/user/1000", "tmp/runsc"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    alpine_oci_archive("podman-further", &root.join("tmp/alpine.tar"), false);
    root
}

/// A root of Alpine's podman (fetched:
/// `guests/alpine/fetch/podman-further.txt`) with an ordinary user, `user`
/// (1000), and the script that runs a command as it in a cgroup delegated to it ([`DELEGATED`]).
fn delegating_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("fwe-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(alpine_root("podman-further")).arg(&root));
    let mut passwd = std::fs::read_to_string(root.join("etc/passwd")).unwrap();
    passwd.push_str("user:x:1000:1000:user:/home/user:/bin/sh\n");
    std::fs::write(root.join("etc/passwd"), passwd).unwrap();
    let mut group = std::fs::read_to_string(root.join("etc/group")).unwrap();
    group.push_str("user:x:1000:\n");
    std::fs::write(root.join("etc/group"), group).unwrap();
    std::fs::create_dir_all(root.join("root")).unwrap();
    std::fs::write(root.join(DELEGATED), delegated_user_script(&root)).unwrap();
    root
}

/// A cgroup delegated to a user, its cgroup namespace's root
/// ([`DELEGATED`]), is the user's to divide, as on Linux: it enables
/// controllers for its children, makes a child with a limit and moves a
/// process there, which then sees itself in it from the namespace's root,
/// and removes it; without the delegation the hierarchy's root is not
/// the user's.
#[test]
fn a_cgroup_delegated_to_a_user_is_its_own_to_divide() {
    let root = delegating_root("delegated-cgroup");
    let _workload = workload();
    let divide = "cat /proc/self/cgroup; cat /sys/fs/cgroup/cgroup.controllers; \
        echo '+memory +pids' > /sys/fs/cgroup/cgroup.subtree_control && \
        mkdir /sys/fs/cgroup/c1 && echo 5 > /sys/fs/cgroup/c1/pids.max && \
        sh -c 'echo $$ > /sys/fs/cgroup/c1/cgroup.procs && cat /proc/self/cgroup' && \
        cat /sys/fs/cgroup/c1/pids.max && rmdir /sys/fs/cgroup/c1 && echo divided";
    let undelegated = "echo +pids > /sys/fs/cgroup/cgroup.subtree_control || echo refused";
    let run = |script: &str, delegated: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.env_clear().env("HOME", "/root").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        cmd.arg("--root").arg(&root).arg(root.join("bin/busybox"));
        if delegated {
            cmd.args(["sh", &format!("/{DELEGATED}"), script]);
        } else {
            cmd.args(["su", "-s", "/bin/sh", "user", "-c", script]);
        }
        run_bounded(cmd)
    };
    let divided = run(divide, true);
    let refused = run(undelegated, false);
    let cg = delegated_cgroup(&root);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(root.join("bin/busybox")).args([
        "sh",
        "-c",
        &delegated_removal(&cg),
    ]);
    let removed = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        stdout(&divided),
        "0::/session\ncpu io memory pids\n0::/c1\n5\ndivided\n",
        "{}",
        String::from_utf8_lossy(&divided.stderr)
    );
    assert_eq!(stdout(&refused), "refused\n", "{}", String::from_utf8_lossy(&refused.stderr));
    assert!(removed.status.success(), "{}", String::from_utf8_lossy(&removed.stderr));
}

/// The script, in a [`runsc_podman_root`], that runs a command as its user
/// in a cgroup of the user's own, as root starts it ([`runsc_step`]).
const DELEGATED: &str = "usr/local/bin/delegated-user";

/// The cgroup delegated to the user of `root`, a [`runsc_podman_root`]:
/// of its own in the hierarchy all of the Mac user's fwe processes share.
fn delegated_cgroup(root: &Path) -> String {
    root.file_name().unwrap().to_string_lossy().into_owned()
}

/// [`DELEGATED`]: as root, a cgroup made the user's (its directory and
/// interface files chowned, the controllers enabled for it), the user's
/// cgroup namespace rooted there with `cgroup2` mounted at its root, and
/// the command run as the user in a leaf of it, `session`; as a Linux
/// system delegates a cgroup to a user (systemd's `Delegate=yes`, a
/// container's private cgroup namespace). The user's runtime then makes
/// its containers' cgroups in its own subtree, and enables controllers for
/// them in the user's cgroup, which from then on takes no process (cgroup
/// v2's rule: `EBUSY`). So the namespace is made once, from the user's
/// cgroup while it is fresh, and held by a process parked in a leaf of it,
/// `holder`; each command joins it from `session`, as a user's login
/// joins the session its manager holds.
fn delegated_user_script(root: &Path) -> String {
    let cg = delegated_cgroup(root);
    format!(
        "set -e\n\
         c=/sys/fs/cgroup/{cg}\n\
         held=/run/delegated-{cg}.pid\n\
         if ! {{ [ -s $held ] && kill -0 $(cat $held) 2>/dev/null; }}; then\n\
         echo '+cpu +io +memory +pids' > /sys/fs/cgroup/cgroup.subtree_control\n\
         mkdir -p $c/holder $c/session\n\
         chown -R user:user $c\n\
         /bin/sh -c 'echo $$ > \"$0/cgroup.procs\"; exec /usr/bin/unshare --cgroup /bin/sh -c \
         \"echo \\$\\$ > $0/holder/cgroup.procs; exec sleep 2147483647\"' $c \
         </dev/null >/dev/null 2>&1 &\n\
         echo $! > $held\n\
         for i in $(seq 100); do grep -qx $! $c/holder/cgroup.procs && break; sleep 0.1; done\n\
         grep -qx $! $c/holder/cgroup.procs\n\
         fi\n\
         echo $$ > $c/session/cgroup.procs\n\
         exec /usr/bin/nsenter --cgroup --target $(cat $held) /usr/bin/unshare --mount /bin/sh -c '\n\
         set -e\n\
         umount -l /sys/fs/cgroup\n\
         mount -t cgroup2 cgroup2 /sys/fs/cgroup\n\
         exec su -s /bin/sh user -c \"$1\"' sh \"$1\"\n"
    )
}

/// Upstream gVisor's runsc in the VM, whose stage-1 pages are 4 KiB as
/// gVisor's arm64 builds need (as Asahi Linux runs it in muvm's 4 KiB VM),
/// as `--vm --gvisor` chooses it: `runsc do` runs a program in its
/// sandbox, its Sentry on the systrap platform, the stub processes it
/// makes with `CLONE_VM` sharing its address space, each a VM process of
/// its own. runsc's debug log (`--runsc-debug-log`) is kept with the
/// run's failed calls.
#[test]
fn hv_upstream_runsc_runs_a_program_in_the_vm() {
    let Some(builds) = gvisor_builds() else { return };
    let Some(mut cmd) = hv_command() else { return };
    let root = gvisor_root("vm-runsc");
    cmd.env_clear().env("HOME", "/root").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("FWE_GVISOR", &builds);
    let trace = root.join("tmp/vm-runsc.trace");
    std::fs::create_dir_all(root.join("tmp/runsc")).unwrap();
    cmd.arg("--vm").arg("--strace=failures").arg(format!("--strace-file={}", trace.display()));
    cmd.args(["--gvisor", "--runsc-debug-log=/tmp/runsc", "--root"]).arg(&root);
    cmd.args(["/bin/echo", "hello from gVisor in the VM"]);
    // A run that fails its checks (a timeout, a rule the stand-in saw
    // broken) panics: its logs are kept first.
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_hv_for(cmd, "runsc do", Duration::from_secs(1800))
    }));
    if !run.as_ref().is_ok_and(|out| out.status.success()) {
        print_last_calls(&trace);
    }
    // runsc's logs and the run's failed calls, kept in `test-traces` for CI.
    let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-traces");
    let _ = std::fs::create_dir_all(&kept);
    let _ = std::fs::remove_dir_all(kept.join("runsc-vm"));
    run_checked(
        Command::new("cp").arg("-R").arg(root.join("tmp/runsc")).arg(kept.join("runsc-vm")),
    );
    let _ = std::fs::copy(&trace, kept.join("runsc-vm.trace"));
    let _ = std::fs::remove_dir_all(&root);
    let out = run.unwrap_or_else(|e| std::panic::resume_unwind(e));
    assert_eq!(
        stdout(&out),
        "hello from gVisor in the VM\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The directory of gVisor's builds `--gvisor` takes in place of fwe's
/// release's (`upstream/` and `asahi-16k/`, as `tools/gvisor/build.py`
/// makes each), if `FWE_GVISOR` names one (CI's `runsc-16k` job, and the
/// self-hosted `hypervisor` job's upstream runsc).
fn gvisor_builds() -> Option<PathBuf> {
    let dir = std::env::var_os("FWE_GVISOR").map(PathBuf::from);
    if dir.is_none() {
        eprintln!(
            "skipped: set FWE_GVISOR to a directory of runsc builds made by tools/gvisor/build.py"
        );
    }
    dir
}

/// A root of Alpine's (`podman-further`'s packages) for a program run in
/// gVisor: nothing of gVisor's in it, as `--gvisor` shows runsc to the
/// program from outside.
fn gvisor_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("fwe-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(alpine_root("podman-further")).arg(&root));
    root
}

/// `--gvisor` runs a program in gVisor natively, in its 16 KiB port: runsc,
/// from the builds `FWE_GVISOR` names, shown at its guest path, runs it
/// with `runsc do` in the root fwe was given, as root, its sandbox without
/// a network (loopback only). The option's choice of build and its
/// refusals are the `fwe` binary's unit tests'; that the directory is
/// shown read-only is the kernel's
/// (`a_host_directory_bound_read_only_is_only_this_views`).
#[test]
fn the_gvisor_option_runs_a_program_with_runsc() {
    let Some(builds) = gvisor_builds() else { return };
    let root = gvisor_root("gvisor-option");
    let trace = root.join("tmp/gvisor-option.trace");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.env_clear().env("HOME", "/root").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("FWE_GVISOR", &builds);
    cmd.arg("--strace=failures").arg(format!("--strace-file={}", trace.display()));
    cmd.args(["--gvisor", "--root"]).arg(&root).args([
        "/bin/sh",
        "-c",
        "id -u; uname -r; dmesg | head -1 | sed 's/^\\[[^]]*\\] //'; \
         tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '",
    ]);
    let out = run_bounded_for(cmd, &[], Duration::from_secs(900));
    if !out.status.success() {
        print_last_calls(&trace);
    }
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        stdout(&out),
        "0\n4.19.0-gvisor\nStarting gVisor...\nlo\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `--gvisor-network=host` gives the sandbox the Mac's network, through
/// fwe's sockets: a program in gVisor connects to a server of the test's
/// on the Mac's loopback and sends it a line, which the server answers by
/// closing.
#[test]
fn the_gvisor_option_reaches_the_host_network_with_runsc() {
    use std::io::BufRead;
    let Some(builds) = gvisor_builds() else { return };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    // Bounded: a program that never connects leaves it nothing.
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(900);
        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => return String::new(),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(600))).unwrap();
        let mut line = String::new();
        let _ = std::io::BufReader::new(&stream).read_line(&mut line);
        line
    });
    let root = gvisor_root("gvisor-host-net");
    let trace = root.join("tmp/gvisor-host-net.trace");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.env_clear().env("HOME", "/root").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("FWE_GVISOR", &builds);
    cmd.arg("--strace=failures").arg(format!("--strace-file={}", trace.display()));
    cmd.args(["--gvisor", "--gvisor-network=host", "--root"]).arg(&root).args([
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        format!("echo through gVisor | nc 127.0.0.1 {port}; echo sent"),
    ]);
    let out = run_bounded_for(cmd, &[], Duration::from_secs(900));
    if !out.status.success() {
        print_last_calls(&trace);
    }
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(stdout(&out), "sent\n", "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(server.join().unwrap(), "through gVisor\n");
}

/// The Mac's own address on its network (the one its default route
/// leaves from), as a client of the guest's names it: found without
/// sending anything.
fn mac_address() -> std::net::IpAddr {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    s.connect("192.0.2.1:9").unwrap();
    s.local_addr().unwrap().ip()
}

/// gVisor's runsc (the 16 KiB port `FWE_RUNSC` names) as root, sharing a
/// network of its own with its sandbox (`runsc --network=host do`): runsc
/// makes it in the guest's initial namespace as on Linux, with BusyBox's
/// `sysctl` and the root's `ip` and `iptables`: a veth pair, one end in a
/// namespace it names (`ip netns`), routes by the other end, forwarding,
/// and masquerading out by the default route's interface. A program in
/// the sandbox reaches a server of the test's at the Mac's own address
/// through it, and sends it a line.
#[test]
fn runsc_do_makes_its_network_as_root_with_runsc() {
    use std::io::BufRead;
    let Some(runsc) = runsc_dir() else { return };
    let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(900);
        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(_) => return String::new(),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(600))).unwrap();
        let mut line = String::new();
        let _ = std::io::BufReader::new(&stream).read_line(&mut line);
        line
    });
    let root = std::env::temp_dir().join(format!("fwe-runsc-net-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(alpine_root("docker")).arg(&root));
    for f in ["runsc", "gvisor-bin"] {
        run_checked(
            Command::new("cp").arg("-cpR").arg(runsc.join(f)).arg(root.join("usr/local/bin")),
        );
    }
    let mac = mac_address();
    let trace = root.join("tmp/runsc-net.trace");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.env_clear()
        .env("HOME", "/root")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin");
    cmd.arg("--strace=failures").arg(format!("--strace-file={}", trace.display()));
    // BusyBox's shell, by its path in the root ([`runsc_step`]).
    cmd.arg("--root").arg(&root).arg(root.join("bin/busybox")).args([
        "sh".to_owned(),
        "-c".to_owned(),
        format!(
            "mkdir -p /tmp/runsc; runsc --debug --debug-log=/tmp/runsc/ --network=host \
             --platform=systrap do /bin/sh -c \
             'echo through its network | nc {mac} {port}; echo sent'; \
             iptables -t nat -S POSTROUTING | grep -c MASQUERADE"
        ),
    ]);
    let out = run_bounded_for(cmd, &[], Duration::from_secs(900));
    if !out.status.success() {
        print_last_calls(&trace);
        let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-traces");
        let _ = std::fs::create_dir_all(&kept);
        let _ = std::fs::copy(&trace, kept.join("runsc-net.trace"));
        // runsc's own debug log, of each of its processes.
        let _ = std::fs::remove_dir_all(kept.join("runsc-net"));
        let _ = Command::new("cp")
            .arg("-R")
            .arg(root.join("tmp/runsc"))
            .arg(kept.join("runsc-net"))
            .status();
    }
    let _ = std::fs::remove_dir_all(&root);
    // runsc takes its rules away as it ends.
    assert_eq!(stdout(&out), "sent\n0\n", "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(server.join().unwrap(), "through its network\n");
}

/// A reply to a datagram a DNAT rule moved comes from the address it was
/// sent to, as conntrack undoes the DNAT (what Docker's embedded resolver
/// and musl's resolver need): in a network namespace of its own whose
/// `nat` `OUTPUT` rule (the root's `iptables`) moves UDP to
/// 127.0.0.11:53 to port 5353 there, a client sending to port 53, and one
/// connected there, are answered from 127.0.0.11:53
/// (`guests/c/dnatreply.c`). On the Docker root (fetched), only where
/// `FWE_DOCKER_TESTS` is set (CI's `docker` job).
#[test]
fn alpine_docker_dnat_replies_come_from_where_they_were_sent() {
    if !fetched_program_tests("FWE_DOCKER_TESTS") {
        return;
    }
    let prog = build_c_dynamic("dnatreply", Libc::Musl, true);
    let root = std::env::temp_dir().join(format!("fwe-dnat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(alpine_root("docker")).arg(&root));
    std::fs::copy(&prog, root.join("usr/local/bin/dnatreply")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin");
    // BusyBox's shell, by its path in the root ([`runsc_step`]).
    cmd.arg("--root").arg(&root).arg(root.join("bin/busybox")).args([
        "sh",
        "-c",
        "exec unshare -n sh -c 'ip link set lo up && \
         iptables -t nat -A OUTPUT -d 127.0.0.11 -p udp --dport 53 \
         -j DNAT --to-destination 127.0.0.11:5353 && exec dnatreply'",
    ]);
    let out = run_bounded_for(cmd, &[], Duration::from_secs(120));
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        stdout(&out),
        "sent to: sent 1, served 1, answered 1 from 127.0.0.11:53\n\
         connected: sent 1, served 1, answered 1 from 127.0.0.11:53\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// What the user's runs of podman in a [`runsc_podman_root`] need set.
const ROOTLESS_ENV: &str = "export XDG_RUNTIME_DIR=/run/user/1000 HOME=/home/user;";

/// A shell command in `root`, a [`runsc_podman_root`], as root or
/// (`user`) as its user in a cgroup delegated to it ([`DELEGATED`]), with
/// `step` naming it. Its failed calls are traced: printed for a step that
/// fails (a run's own exit status aside), and kept in `test-traces` for
/// CI, a run's whole (its gofer's and Sentry's among them).
fn runsc_step(root: &Path, step: &str, script: &str, user: bool) -> std::process::Output {
    let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-traces");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.env_clear().env("HOME", "/root").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let trace = root.join("tmp/podman.trace");
    let _ = std::fs::remove_file(&trace);
    cmd.arg("--strace=failures").arg(format!("--strace-file={}", trace.display()));
    // BusyBox's applets, by name: `/bin/sh` and `/bin/su` are links to it,
    // which name it by its path in the root.
    cmd.arg("--root").arg(root).arg(root.join("bin/busybox"));
    if user {
        // In a cgroup delegated to the user, as root starts it.
        cmd.args(["sh", &format!("/{DELEGATED}")]);
    } else {
        cmd.args(["sh", "-c"]);
    }
    cmd.arg(script);
    let out = run_bounded_for(cmd, &[], Duration::from_secs(900));
    eprintln!(
        "--- {step}: {script:?} ({}) stderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let ran = step.ends_with("run");
    if !out.status.success() && (!ran || out.status.code().is_none()) {
        print_last_calls(&trace);
    }
    if ran || !out.status.success() {
        let _ = std::fs::create_dir_all(&kept);
        let _ = std::fs::copy(&trace, kept.join(format!("podman-runsc-{step}.trace")));
    }
    out
}

/// The first step in a [`runsc_podman_root`]: the user's directories made
/// its own, and runsc's log directory open to it.
fn runsc_prepare(root: &Path) {
    let out = runsc_step(
        root,
        "prepare",
        "chown -R user:user /home/user /run/user/1000 && chmod 700 /run/user/1000 && \
         chmod 1777 /tmp/runsc",
        false,
    );
    assert!(out.status.success());
}

/// A script that removes the cgroup delegated to the user, `cg` under
/// `/sys/fs/cgroup`. What the user left running (the wrapper's holder of
/// the cgroup namespace, rootless podman's pause process, which keeps its
/// user namespace) ends first, as a logout's does; then the cgroups go,
/// the user's and every one made under it (the wrapper's, and rootless
/// podman's own), the deepest first. One that stays busy is shown with
/// the processes left in the tree.
fn delegated_removal(cg: &str) -> String {
    format!(
        "c=/sys/fs/cgroup/{cg}; if [ -d $c ]; then echo 1 > $c/cgroup.kill; \
         for i in $(seq 100); do grep -q 'populated 0' $c/cgroup.events && break; \
         sleep 0.1; done; \
         find $c -depth -type d | while read d; do rmdir $d || \
         {{ find $c -name cgroup.procs -exec grep -H . {{}} +; exit 1; }}; done; fi"
    )
}

/// runsc's logs from `root`, kept in `test-traces` for CI, the user's
/// cgroup removed, and the root removed.
fn runsc_done(root: &Path, tag: &str) {
    let cg = delegated_cgroup(root);
    let gone = runsc_step(root, "cgroup-removed", &delegated_removal(&cg), false);
    let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-traces");
    let _ = std::fs::create_dir_all(&kept);
    let _ = std::fs::remove_dir_all(kept.join(tag));
    run_checked(Command::new("cp").arg("-R").arg(root.join("tmp/runsc")).arg(kept.join(tag)));
    let _ = std::fs::remove_dir_all(root);
    assert!(gone.status.success(), "the user's cgroup is left behind");
}

/// `podman run` with gVisor's runsc as the runtime, logging to
/// `/tmp/runsc/`, of the rest of the command line, `args`. A `rootless`
/// run's runsc leaves cgroups alone (`--ignore-cgroups`), as it does on
/// Linux: there its sandbox's device filter, a
/// `BPF_PROG_TYPE_CGROUP_DEVICE` program, is the initial user namespace's
/// `CAP_BPF` or `CAP_SYS_ADMIN` to load, and `runsc create` refuses the
/// `--rootless` that would go on without it.
fn podman_runsc(args: &str, rootless: bool) -> String {
    let cgroups = if rootless { "--runtime-flag ignore-cgroups " } else { "" };
    format!(
        "podman --runtime runsc --runtime-flag debug --runtime-flag debug-log=/tmp/runsc/ \
         {cgroups}run --rm --network=none {args}"
    )
}

/// Alpine's podman running a container of the standard `alpine` image with
/// gVisor's runsc as its runtime (ported to 16 KiB pages,
/// `tools/gvisor/asahi-16k.patch`), on its systrap platform, as root and
/// then rootless: as an ordinary user, in a user namespace `newuidmap`
/// maps from `/etc/subuid`, with its storage in the user's home. The
/// container's programs run on gVisor's kernel, its namespaces made by
/// runsc; the container's exit status is podman's, and `--rm` leaves no
/// container behind. As root, the sandbox is in a cgroup runsc made with
/// the container's limits: gVisor's memory is the cgroup's `memory.max`
/// (rootless, runsc leaves cgroups alone, as on Linux: [`podman_runsc`]).
#[test]
fn alpine_podman_runs_an_image_with_runsc() {
    let Some(runsc) = runsc_dir() else { return };
    let root = runsc_podman_root(&runsc, "podman-runsc");
    let _workload = workload();
    runsc_prepare(&root);
    let image = "docker.io/library/alpine:3.20";
    let in_runsc =
        |rootless| podman_runsc(&format!("{image} sh -c {}", shell_quote(IN_RUNSC)), rootless);
    let limited = podman_runsc(
        &format!("--memory=300m {image} awk '/^MemTotal:/ {{ print $2 }}' /proc/meminfo"),
        false,
    );
    let ps = "podman ps -a --format '{{.ID}}'";
    let load = "podman load -q -i /tmp/alpine.tar";
    let loaded = runsc_step(&root, "load", load, false);
    let run = runsc_step(&root, "run", &in_runsc(false), false);
    let after = runsc_step(&root, "ps", ps, false);
    let memory = runsc_step(&root, "memory-limit", &limited, false);
    let user_loaded = runsc_step(&root, "user-load", &format!("{ROOTLESS_ENV} {load}"), true);
    let user_run =
        runsc_step(&root, "user-run", &format!("{ROOTLESS_ENV} {}", in_runsc(true)), true);
    let user_after = runsc_step(&root, "user-ps", &format!("{ROOTLESS_ENV} {ps}"), true);
    runsc_done(&root, "runsc");
    // 300 MiB, in KiB; and the container's end, which podman waits for.
    assert_eq!(stdout(&memory), "307200\n", "{}", String::from_utf8_lossy(&memory.stderr));
    assert!(
        memory.status.success(),
        "{}: {}",
        memory.status,
        String::from_utf8_lossy(&memory.stderr)
    );
    // gVisor's kernel's release and first log line, not the host's.
    let want = "3.20.10\npid 1\n0\n4.19.0-gvisor\nStarting gVisor...\nwritable\n";
    for (loaded, run, after) in [(&loaded, &run, &after), (&user_loaded, &user_run, &user_after)] {
        assert!(stdout(loaded).contains("alpine:3.20"), "{}", stdout(loaded));
        assert_eq!(stdout(run), want, "{}", String::from_utf8_lossy(&run.stderr));
        assert_eq!(run.status.code(), Some(5));
        assert_eq!(stdout(after), "");
    }
}

/// What the JDK workload's application (`tools/bench/workloads/jdk`) prints
/// at scale 4.
const JDK_WORKLOAD_OUT: &str = "words: 5120000 in 1884 kinds, most sa=142941 vi=142901 ka=142853 ne=142759 lo=142580\n\
     primes below 80000000: 4669382, sum 180946446237951\n\
     matrix 160x160 x8: checksum 774043540\n\
     bank: 100 accounts, 8 threads, total 100000, money moved\n\
     done\n";

/// The JDK workload in gVisor: Alpine's podman runs a container whose root
/// is Alpine's OpenJDK 25 root (fetched: `guests/alpine/fetch/jdk.txt`,
/// `--rootfs`) with runsc as its runtime, as root and rootless; in it
/// `javac` compiles the benchmark's multi-threaded application and `java`
/// runs it, HotSpot's JIT compilers at work in gVisor's stub processes.
#[test]
fn alpine_podman_runs_the_jdk_workload_with_runsc() {
    let Some(runsc) = runsc_dir() else { return };
    let root = runsc_podman_root(&runsc, "podman-runsc-jdk");
    // The container's root, its user's own for the rootless run.
    let jdk = root.join("home/user/jdk");
    run_checked(Command::new("cp").arg("-cpR").arg(alpine_root("jdk")).arg(&jdk));
    let src = repo().join("tools/bench/workloads/jdk");
    let mut sources: Vec<String> = std::fs::read_dir(&src)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".java"))
        .collect();
    sources.sort();
    std::fs::create_dir_all(jdk.join("tmp/src")).unwrap();
    for n in &sources {
        std::fs::copy(src.join(n), jdk.join("tmp/src").join(n)).unwrap();
    }
    let _workload = workload();
    runsc_prepare(&root);
    let bin = "/usr/lib/jvm/java-25-openjdk/bin";
    let files: Vec<String> = sources.iter().map(|n| format!("/tmp/src/{n}")).collect();
    let errors = "-XX:+ErrorFileToStdout";
    let work = format!(
        "rm -rf /tmp/out && {bin}/javac -J{errors} -d /tmp/out {} && \
         {bin}/java {errors} -cp /tmp/out Main 4",
        files.join(" ")
    );
    let run_jdk = |rootless| {
        podman_runsc(&format!("--rootfs /home/user/jdk sh -c {}", shell_quote(&work)), rootless)
    };
    let run = runsc_step(&root, "jdk-run", &run_jdk(false), false);
    let user_run =
        runsc_step(&root, "jdk-user-run", &format!("{ROOTLESS_ENV} {}", run_jdk(true)), true);
    runsc_done(&root, "runsc-jdk");
    for run in [&run, &user_run] {
        assert_eq!(stdout(run), JDK_WORKLOAD_OUT, "{}", String::from_utf8_lossy(&run.stderr));
        assert_eq!(run.status.code(), Some(0));
    }
}

/// What the container prints in [`alpine_containerd_runs_an_image`].
const IN_CONTAINERD: &str = "cat /etc/alpine-release; echo pid $$; id -u; \
    grep -E 'NoNewPrivs|Seccomp:' /proc/self/status; touch /made-here && echo writable; \
    awk '$5 == \"/\" && / - overlay / {print \"root on overlay\"}' /proc/self/mountinfo; exit 4";

/// Alpine's containerd (fetched: `guests/alpine/fetch/containerd.txt`), as
/// root: the daemon runs, `ctr` imports the standard `alpine` image from an
/// OCI archive into its overlay snapshotter and runs a container of it
/// through containerd's runc shim and runc, in its own namespaces, with
/// `no_new_privs` and, asked for, containerd's default seccomp profile; the
/// container's exit status is `ctr`'s, and `--rm` leaves no container
/// behind.
#[test]
fn alpine_containerd_runs_an_image() {
    let root = std::env::temp_dir().join(format!("fwe-containerd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(alpine_root("containerd")).arg(&root));
    std::fs::create_dir_all(root.join("etc/containerd")).unwrap();
    std::fs::write(
        root.join("etc/containerd/config.toml"),
        "version = 2\nroot = \"/var/lib/containerd\"\nstate = \"/run/containerd\"\n\
         disabled_plugins = [\"io.containerd.grpc.v1.cri\"]\n\
         [grpc]\n  address = \"/run/containerd/containerd.sock\"\n",
    )
    .unwrap();
    alpine_oci_archive("containerd", &root.join("tmp/alpine.tar"), false);
    let _workload = workload();
    // Each process's calls, for a step that fails: the daemon's (its
    // shims' and runc's with them), and each ctr's.
    let fwe = |prog: &str, trace: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.env_clear().env("HOME", "/root").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        let trace = root.join("tmp").join(trace);
        let _ = std::fs::remove_file(&trace);
        cmd.arg("--strace").arg(format!("--strace-file={}", trace.display()));
        cmd.arg("--root").arg(&root).arg(root.join(prog));
        cmd
    };
    let log = std::fs::File::create(root.join("tmp/containerd.log")).unwrap();
    let mut daemon = fwe("usr/bin/containerd", "containerd.trace")
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn_alone()
        .unwrap();
    let socket = root.join("run/containerd/containerd.sock");
    for _ in 0..600 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // `ctr` with `args`, which is to end with status `expect`; otherwise
    // the last calls of it and of containerd's processes (the shims, runc)
    // are printed.
    let ctr = |args: &[&str], expect: i32| {
        let trace = format!("ctr-{}.trace", args[..2].join("-"));
        let mut cmd = fwe("usr/bin/ctr", &trace);
        cmd.args(args);
        let out = run_bounded_for(cmd, &[], Duration::from_secs(120));
        eprintln!("--- ctr {args:?} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
        if out.status.code() != Some(expect) {
            print_last_calls(&root.join("tmp").join(&trace));
            print_last_calls(&root.join("tmp/containerd.trace"));
            // The whole traces, for CI to keep.
            let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-traces");
            let _ = std::fs::create_dir_all(&kept);
            for t in [trace.as_str(), "containerd.trace"] {
                let _ =
                    std::fs::copy(root.join("tmp").join(t), kept.join(format!("{}-{t}", args[1])));
            }
        }
        out
    };
    let imported = ctr(&["images", "import", "/tmp/alpine.tar"], 0);
    let images = ctr(&["images", "ls", "-q"], 0);
    let run =
        ctr(&["run", "--rm", "docker.io/library/alpine:3.20", "t1", "sh", "-c", IN_CONTAINERD], 4);
    // Again with containerd's default seccomp profile.
    let filtered = ctr(
        &[
            "run",
            "--rm",
            "--seccomp",
            "docker.io/library/alpine:3.20",
            "t2",
            "sh",
            "-c",
            "grep Seccomp: /proc/self/status; uname -r",
        ],
        0,
    );
    let after = ctr(&["containers", "ls", "-q"], 0);
    // SAFETY: [ffi] plain call, to the daemon this test started.
    unsafe { libc::kill(daemon.id() as i32, libc::SIGTERM) };
    let _ = daemon.wait();
    eprintln!(
        "--- containerd log:\n{}",
        std::fs::read_to_string(root.join("tmp/containerd.log")).unwrap_or_default()
    );
    let _ = std::fs::remove_dir_all(&root);
    assert!(stdout(&imported).contains("docker.io/library/alpine:3.20"), "{}", stdout(&imported));
    assert_eq!(stdout(&images), "docker.io/library/alpine:3.20\n");
    // ctr's spec sets no_new_privs and, without `--seccomp`, no filter.
    assert_eq!(
        stdout(&run),
        "3.20.10\npid 1\n0\nNoNewPrivs:\t1\nSeccomp:\t0\nwritable\nroot on overlay\n"
    );
    assert_eq!(run.status.code(), Some(4));
    assert!(stdout(&filtered).starts_with("Seccomp:\t2\n"), "{}", stdout(&filtered));
    assert_eq!(filtered.status.code(), Some(0));
    assert_eq!(stdout(&after), "");
}

/// What the container prints in [`alpine_docker_runs_and_builds_images`].
const IN_DOCKER: &str = "cat /etc/alpine-release; echo pid $$; id -u; \
    grep -E 'NoNewPrivs|Seccomp:' /proc/self/status; hostname | grep -cE '^[0-9a-f]{12}$'; \
    touch /made-here && echo writable; \
    awk '$5 == \"/\" && / - overlay / {print \"root on overlay\"}' /proc/self/mountinfo; exit 5";

/// The Dockerfile [`alpine_docker_runs_and_builds_images`] builds (from
/// the image `@IMAGE@` names).
const DOCKERFILE: &str = "FROM @IMAGE@\n\
    RUN echo built > /built && mkdir /data\n\
    COPY greeting.txt /data/\n\
    CMD [\"sh\", \"-c\", \"cat /built /data/greeting.txt\"]\n";

/// The Compose project [`alpine_docker_runs_and_builds_images`] brings up:
/// a service that writes to a named volume, and one built from the
/// Dockerfile (with no network) that reads it once the first has
/// completed.
const COMPOSE: &str = "services:\n\
    \x20 store:\n\
    \x20   image: @IMAGE@\n\
    \x20   network_mode: none\n\
    \x20   volumes: [\"shared:/data\"]\n\
    \x20   command: [\"sh\", \"-c\", \"echo stored > /data/f\"]\n\
    \x20 reader:\n\
    \x20   build:\n\
    \x20     context: /tmp/context\n\
    \x20     network: none\n\
    \x20   network_mode: none\n\
    \x20   volumes: [\"shared:/data\"]\n\
    \x20   depends_on:\n\
    \x20     store:\n\
    \x20       condition: service_completed_successfully\n\
    \x20   command: [\"sh\", \"-c\", \"cat /data/f /built; exit 6\"]\n\
    volumes:\n\
    \x20 shared: {}\n";

/// What a container on Docker's default bridge prints in
/// [`alpine_docker_runs_and_builds_images`]: its address, and whether its
/// default route goes by the bridge's gateway.
const BRIDGED: &str = "ip -4 -o addr show eth0 | awk '{print $4}'; \
    ip route | grep -c '^default via 172.17.0.1 dev eth0'";

/// The Compose project of [`alpine_docker_runs_and_builds_images`] on a
/// bridge network: `web` answers HTTP on port 8080, published on the
/// Mac's loopback at `@PORT@`; `client` reaches it by its name.
const COMPOSE_NET: &str = "services:\n\
    \x20 web:\n\
    \x20   image: @IMAGE@\n\
    \x20   networks: [front]\n\
    \x20   ports: [\"127.0.0.1:@PORT@:8080\"]\n\
    \x20   command: [\"sh\", \"-c\", \"while :; do printf 'HTTP/1.0 200 OK\\\\r\\\\n\\\\r\\\\nfrom web\\\\n' | nc -l -p 8080 >/dev/null; done\"]\n\
    \x20 client:\n\
    \x20   image: @IMAGE@\n\
    \x20   networks: [front]\n\
    \x20   command: [\"wget\", \"-qO-\", \"http://web:8080/\"]\n\
    networks:\n\
    \x20 front: {}\n";

/// An HTTP GET of `/` from `127.0.0.1:port`, as a client on the Mac makes
/// it: the response's body, once one comes (within a minute).
fn http_get_from_the_mac(port: u16) -> String {
    use std::io::{Read, Write};
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let got = std::net::TcpStream::connect(("127.0.0.1", port)).and_then(|mut c| {
            c.set_read_timeout(Some(Duration::from_secs(10)))?;
            c.write_all(b"GET / HTTP/1.0\r\n\r\n")?;
            let mut r = String::new();
            c.read_to_string(&mut r)?;
            Ok(r)
        });
        match got {
            Ok(r) if r.contains("\r\n\r\n") => {
                return r.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
            }
            other if Instant::now() > until => return format!("{other:?}"),
            _ => std::thread::sleep(Duration::from_millis(500)),
        }
    }
}

/// How a connection from the Mac to `127.0.0.1:port` with a request on
/// it ends: `reset`, `closed` (end of file), `answered`, or the error.
fn mac_connection_ends(port: u16) -> String {
    use std::io::{Read, Write};
    let got = std::net::TcpStream::connect(("127.0.0.1", port)).and_then(|mut c| {
        c.set_read_timeout(Some(Duration::from_secs(10)))?;
        c.write_all(b"GET / HTTP/1.0\r\n\r\n")?;
        let mut b = [0u8; 64];
        c.read(&mut b)
    });
    match got {
        Ok(0) => "closed".into(),
        Ok(_) => "answered".into(),
        // (A write after the reset is `EPIPE`.)
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            "reset".into()
        }
        Err(e) => format!("{e:?}"),
    }
}

/// A port of the Mac's loopback nothing listens on now.
fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port()
}

/// Alpine's Docker Engine (fetched: `guests/alpine/fetch/docker.txt`), as
/// root, only where `FWE_DOCKER_TESTS` is set (CI's `docker` job): `dockerd`
/// starts its own containerd, with its `overlay2` storage, its bridge and
/// its iptables rules; the `docker` CLI loads the standard `alpine` image
/// from an archive, runs containers of it through containerd's runc shim
/// and runc, with no network, the host's and the default bridge's, and
/// builds an image from a Dockerfile with BuildKit (through the buildx plugin), whose `RUN` step
/// runs in a container and whose `COPY` takes a file of the build context;
/// a container of the built image runs. Docker Compose (the CLI's plugin)
/// brings up a project of two services sharing a named volume, one built,
/// the second started once the first completed, each with its own exit
/// status, and takes it down with its volume; a second project's services
/// on a bridge network reach each other by name (Docker's DNS), and one's
/// port, published on the Mac's loopback, answers a client on the Mac.
/// Each container's exit status is `docker`'s, and nothing is left behind.
#[test]
fn alpine_docker_runs_and_builds_images() {
    if !fetched_program_tests("FWE_DOCKER_TESTS") {
        return;
    }
    let root = std::env::temp_dir().join(format!("fwe-docker-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(alpine_root("docker")).arg(&root));
    alpine_oci_archive("docker", &root.join("tmp/alpine.tar"), true);
    let context = root.join("tmp/context");
    std::fs::create_dir_all(&context).unwrap();
    let (release, image) = alpine_release("docker");
    std::fs::write(context.join("Dockerfile"), DOCKERFILE.replace("@IMAGE@", &image)).unwrap();
    std::fs::write(context.join("greeting.txt"), "from the context\n").unwrap();
    std::fs::create_dir_all(root.join("tmp/compose")).unwrap();
    std::fs::write(root.join("tmp/compose/compose.yaml"), COMPOSE.replace("@IMAGE@", &image))
        .unwrap();
    std::fs::create_dir_all(root.join("tmp/net")).unwrap();
    std::fs::create_dir_all(root.join("root")).unwrap();
    let _workload = workload();
    // Each process's calls, for a step that fails: the daemon's (containerd's,
    // the shims' and runc's with them), and each docker's.
    let fwe = |prog: &str, trace: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.env_clear().env("HOME", "/root").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        let trace = root.join("tmp").join(trace);
        let _ = std::fs::remove_file(&trace);
        cmd.arg("--strace").arg(format!("--strace-file={}", trace.display()));
        cmd.arg("--root").arg(&root).arg(root.join(prog));
        cmd
    };
    let log = std::fs::File::create(root.join("tmp/dockerd.log")).unwrap();
    let mut daemon = fwe("usr/bin/dockerd", "dockerd.trace")
        .args(["--debug", "--storage-driver=overlay2"])
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn_alone()
        .unwrap();
    let socket = root.join("run/docker.sock");
    for _ in 0..1200 {
        if socket.exists() || daemon.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let dockerd_log = || std::fs::read_to_string(root.join("tmp/dockerd.log")).unwrap_or_default();
    // `docker` with `args`, which is to end with status `expect`; otherwise
    // the last calls of it and of the daemon's processes are printed.
    let step = std::cell::Cell::new(0);
    let docker = |args: &[&str], expect: i32| {
        step.set(step.get() + 1);
        let trace = format!("docker-{}-{}.trace", step.get(), args[0]);
        let mut cmd = fwe("usr/bin/docker", &trace);
        cmd.args(args);
        let out = run_bounded_for(cmd, &[], Duration::from_secs(300));
        eprintln!(
            "--- docker {args:?} ({}) stderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.code() != Some(expect) {
            print_last_calls(&root.join("tmp").join(&trace));
            print_last_calls(&root.join("tmp/dockerd.trace"));
            eprintln!("--- dockerd log:\n{}", dockerd_log());
        }
        out
    };
    let info = docker(&["info", "--format", "{{.Driver}} {{.CgroupVersion}} {{.Name}}"], 0);
    let loaded = docker(&["load", "-i", "/tmp/alpine.tar"], 0);
    let images = docker(&["images", "--format", "{{.Repository}}:{{.Tag}}"], 0);
    let run = docker(&["run", "--rm", "--network=none", &image, "sh", "-c", IN_DOCKER], 5);
    let host = docker(&["run", "--rm", "--network=host", &image, "hostname"], 0);
    // The default bridge: an address of its network, a route by its
    // gateway.
    let bridged = docker(&["run", "--rm", &image, "sh", "-c", BRIDGED], 0);
    let built = docker(&["build", "--network=none", "-t", "fwe-built:1", "/tmp/context"], 0);
    let ran = docker(&["run", "--rm", "--network=none", "fwe-built:1"], 0);
    let compose = ["compose", "-p", "fwe", "-f", "/tmp/compose/compose.yaml"];
    let up = docker(&[&compose[..], &["up", "--no-color"]].concat(), 0);
    let codes = docker(
        &[&compose[..], &["ps", "-a", "--format", "{{.Service}} {{.ExitCode}}"]].concat(),
        0,
    );
    let down = docker(&[&compose[..], &["down", "--volumes"]].concat(), 0);
    let net = ["compose", "-p", "fwenet", "-f", "/tmp/net/compose.yaml"];
    // A port free a moment ago, which another test can take before the
    // service publishes it: then its start fails, and the project is
    // brought up again on another.
    let mut tries = 0;
    let (port, web) = loop {
        tries += 1;
        let port = free_port();
        std::fs::write(
            root.join("tmp/net/compose.yaml"),
            COMPOSE_NET.replace("@IMAGE@", &image).replace("@PORT@", &port.to_string()),
        )
        .unwrap();
        let web = docker(&[&net[..], &["up", "-d", "web"]].concat(), 0);
        let taken = String::from_utf8_lossy(&web.stderr).contains("address already in use");
        if !taken || tries == 5 {
            break (port, web);
        }
        docker(&[&net[..], &["down"]].concat(), 0);
    };
    let by_name = docker(&[&net[..], &["run", "--rm", "client"]].concat(), 0);
    let from_mac = http_get_from_the_mac(port);
    let net_down = docker(&[&net[..], &["down"]].concat(), 0);
    let networks = docker(&["network", "ls", "--format", "{{.Name}}"], 0);
    let after = docker(&["ps", "-a", "--format", "{{.ID}}"], 0);
    let volumes = docker(&["volume", "ls", "-q"], 0);
    // SAFETY: [ffi] plain call, to the daemon this test started.
    unsafe { libc::kill(daemon.id() as i32, libc::SIGTERM) };
    let mut ended = None;
    for _ in 0..600 {
        ended = daemon.try_wait().unwrap();
        if ended.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if ended.is_none() {
        let _ = daemon.kill();
        let _ = daemon.wait();
    }
    eprintln!("--- dockerd log:\n{}", dockerd_log());
    // The traces and the daemon's log, for CI to keep if a step fails.
    let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("docker-traces");
    let _ = std::fs::remove_dir_all(&kept);
    std::fs::create_dir_all(&kept).unwrap();
    for e in std::fs::read_dir(root.join("tmp")).unwrap().flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".trace") || name.ends_with(".log") {
            let _ = std::fs::copy(e.path(), kept.join(&*name));
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    let info = stdout(&info);
    let name = info.split_whitespace().nth(2).unwrap_or_default().to_string();
    assert!(info.starts_with("overlay2 2 "), "{info}");
    assert!(stdout(&loaded).contains(&format!("Loaded image: {image}")), "{}", stdout(&loaded));
    assert_eq!(stdout(&images), format!("{image}\n"));
    // Docker's default seccomp profile, and no `no_new_privs`.
    assert_eq!(
        stdout(&run),
        format!("{release}\npid 1\n0\nNoNewPrivs:\t0\nSeccomp:\t2\n1\nwritable\nroot on overlay\n")
    );
    assert_eq!(run.status.code(), Some(5));
    // The host's network, and with it its name.
    assert_eq!(stdout(&host), format!("{name}\n"));
    assert_eq!(stdout(&bridged), "172.17.0.2/16\n1\n");
    assert_eq!(built.status.code(), Some(0));
    assert_eq!(stdout(&ran), "built\nfrom the context\n");
    let up = stdout(&up);
    assert!(up.contains("reader-1  | stored\n") && up.contains("reader-1  | built\n"), "{up}");
    let mut codes: Vec<String> = stdout(&codes).lines().map(str::to_string).collect();
    codes.sort();
    assert_eq!(codes, ["reader 6", "store 0"]);
    assert_eq!(down.status.code(), Some(0));
    assert_eq!(web.status.code(), Some(0));
    assert_eq!(stdout(&by_name), "from web\n");
    assert_eq!(from_mac, "from web\n");
    assert_eq!(net_down.status.code(), Some(0));
    let networks = stdout(&networks);
    let mut networks: Vec<&str> = networks.lines().collect();
    networks.sort();
    assert_eq!(networks, ["bridge", "host", "none"]);
    assert_eq!(stdout(&after), "");
    assert_eq!(stdout(&volumes), "");
    assert!(ended.is_some_and(|s| s.success()), "dockerd did not end cleanly: {ended:?}");
}

/// The Containerfile [`alpine_podman_builds_pulls_and_runs_rootless`]
/// builds.
const CONTAINERFILE: &str = "FROM docker.io/library/alpine:3.20\n\
    RUN echo built > /built && mkdir /data\n\
    COPY greeting.txt /data/\n\
    CMD [\"sh\", \"-c\", \"cat /built /data/greeting.txt\"]\n";

/// What a rootless container prints: its uid, its user namespace's map (its
/// root the user, the rest the user's subordinate ids), and a file a
/// subordinate id owns.
const IN_ROOTLESS: &str = "id -u; awk '{print $1, $2, $3}' /proc/self/uid_map; \
    touch /f && chown 1234 /f && stat -c %u /f";

/// Alpine's podman (fetched: `guests/alpine/fetch/podman-further.txt`),
/// only where `FWE_PODMAN_TESTS` is set (CI's `podman` job): as root, it
/// builds an image from a Containerfile (Buildah's `RUN` in a container
/// and `COPY` from the context) and runs it, pushes it to a registry
/// (distribution's, running alongside) and pulls it back; then as an
/// ordinary user, rootless, in a user namespace `newuidmap` maps from
/// `/etc/subuid` (which it can, by its file capability `cap_setuid`), with
/// overlay storage in the user's home, it pulls the image from the registry
/// and runs it, and runs a container whose root is the user.
#[test]
fn alpine_podman_builds_pulls_and_runs_rootless() {
    if !fetched_program_tests("FWE_PODMAN_TESTS") {
        return;
    }
    let root = std::env::temp_dir().join(format!("fwe-podman2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(alpine_root("podman-further")).arg(&root));
    let etc = root.join("etc/containers");
    std::fs::write(
        etc.join("storage.conf"),
        "[storage]\ndriver = \"overlay\"\nrunroot = \"/run/containers/storage\"\n\
         graphroot = \"/var/lib/containers/storage\"\n",
    )
    .unwrap();
    std::fs::write(
        etc.join("containers.conf"),
        "[engine]\ncgroup_manager = \"cgroupfs\"\nevents_logger = \"file\"\n",
    )
    .unwrap();
    std::fs::write(
        etc.join("registries.conf"),
        "unqualified-search-registries = []\n\
         [[registry]]\nlocation = \"127.0.0.1:15000\"\ninsecure = true\n",
    )
    .unwrap();
    std::fs::write(
        root.join("etc/docker-registry/config.yml"),
        "version: 0.1\nstorage:\n  filesystem:\n    rootdirectory: /var/lib/registry\n\
         http:\n  addr: 127.0.0.1:15000\n",
    )
    .unwrap();
    // The user, its subordinate ids, its home and its runtime directory
    // (made its own below, as root).
    let mut passwd = std::fs::read_to_string(root.join("etc/passwd")).unwrap();
    passwd.push_str("user:x:1000:1000:user:/home/user:/bin/sh\n");
    std::fs::write(root.join("etc/passwd"), passwd).unwrap();
    let mut group = std::fs::read_to_string(root.join("etc/group")).unwrap();
    group.push_str("user:x:1000:\n");
    std::fs::write(root.join("etc/group"), group).unwrap();
    std::fs::write(root.join("etc/subuid"), "user:100000:65536\n").unwrap();
    std::fs::write(root.join("etc/subgid"), "user:100000:65536\n").unwrap();
    for d in ["root", "home/user", "run/user/1000", "tmp/context"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::write(root.join("tmp/context/Containerfile"), CONTAINERFILE).unwrap();
    std::fs::write(root.join("tmp/context/greeting.txt"), "from the context\n").unwrap();
    alpine_oci_archive("podman-further", &root.join("tmp/alpine.tar"), false);
    let _workload = workload();
    // Each process's calls, for a step that fails.
    let fwe = |args: &[&str], trace: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.env_clear().env("HOME", "/root").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        let trace = root.join("tmp").join(trace);
        let _ = std::fs::remove_file(&trace);
        cmd.arg("--strace").arg(format!("--strace-file={}", trace.display()));
        cmd.arg("--root").arg(&root).arg(root.join(args[0].trim_start_matches('/')));
        cmd.args(&args[1..]);
        cmd
    };
    let log = std::fs::File::create(root.join("tmp/registry.log")).unwrap();
    let mut registry = fwe(
        &["/usr/bin/docker-registry", "serve", "/etc/docker-registry/config.yml"],
        "registry.trace",
    )
    .stdin(Stdio::null())
    .stdout(log.try_clone().unwrap())
    .stderr(log)
    .spawn_alone()
    .unwrap();
    let registry_log =
        || std::fs::read_to_string(root.join("tmp/registry.log")).unwrap_or_default();
    // A shell command, as root or (`user`) as the user, which is to end
    // with status `expect`; otherwise its processes' last calls and the
    // registry's log are printed.
    let step = std::cell::Cell::new(0);
    let sh = |script: &str, user: bool, expect: i32| {
        step.set(step.get() + 1);
        let trace = format!("step-{}.trace", step.get());
        // BusyBox's applets, by name: `/bin/sh` and `/bin/su` are links to
        // it, which name it by its path in the root.
        let cmd = if user {
            fwe(&["/bin/busybox", "su", "-s", "/bin/sh", "user", "-c", script], &trace)
        } else {
            fwe(&["/bin/busybox", "sh", "-c", script], &trace)
        };
        let out = run_bounded_for(cmd, &[], Duration::from_secs(300));
        eprintln!(
            "--- {script:?} ({}) stderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.code() != Some(expect) {
            print_last_calls(&root.join("tmp").join(&trace));
            eprintln!("--- registry log:\n{}", registry_log());
        }
        out
    };
    let image = "127.0.0.1:15000/fwe/built:1";
    sh("chown -R user:user /home/user /run/user/1000 && chmod 700 /run/user/1000", false, 0);
    let loaded = sh("podman load -q -i /tmp/alpine.tar", false, 0);
    let built = sh(
        &format!("podman build -q --network=none -t {image} /tmp/context >/dev/null && echo built"),
        false,
        0,
    );
    let ran = sh(&format!("podman run --rm --network=none {image}"), false, 0);
    let pushed = sh(
        &format!("podman push -q {image} && podman rmi -f {image} >/dev/null && echo pushed"),
        false,
        0,
    );
    let pulled = sh(
        &format!("podman pull -q {image} >/dev/null && podman run --rm --network=none {image}"),
        false,
        0,
    );
    // Rootless, as the user.
    let rootless_env = "export XDG_RUNTIME_DIR=/run/user/1000 HOME=/home/user;";
    let info = sh(
        &format!(
            "{rootless_env} podman info --format '{{{{.Host.Security.Rootless}}}} {{{{.Store.GraphDriverName}}}}'"
        ),
        true,
        0,
    );
    let user_pulled = sh(
        &format!(
            "{rootless_env} podman pull -q {image} >/dev/null && podman run --rm --network=none {image}"
        ),
        true,
        0,
    );
    let mapped = sh(
        &format!(
            "{rootless_env} podman load -q -i /tmp/alpine.tar >/dev/null && \
             podman run --rm --network=none docker.io/library/alpine:3.20 sh -c {}",
            shell_quote(IN_ROOTLESS)
        ),
        true,
        0,
    );
    // SAFETY: [ffi] plain call, to the registry this test started.
    unsafe { libc::kill(registry.id() as i32, libc::SIGTERM) };
    let _ = registry.wait();
    // The traces and logs, for CI to keep if a step fails.
    let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("podman-traces");
    let _ = std::fs::remove_dir_all(&kept);
    std::fs::create_dir_all(&kept).unwrap();
    for e in std::fs::read_dir(root.join("tmp")).unwrap().flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".trace") || name.ends_with(".log") {
            let _ = std::fs::copy(e.path(), kept.join(&*name));
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(stdout(&loaded).contains("alpine:3.20"), "{}", stdout(&loaded));
    assert_eq!(stdout(&built), "built\n");
    assert_eq!(stdout(&ran), "built\nfrom the context\n");
    assert_eq!(stdout(&pushed), "pushed\n");
    assert_eq!(stdout(&pulled), "built\nfrom the context\n");
    assert_eq!(stdout(&info), "true overlay\n");
    assert_eq!(stdout(&user_pulled), "built\nfrom the context\n");
    assert_eq!(stdout(&mapped), "0\n0 1000 1\n1 100000 65536\n1234\n");
}

/// `s` quoted for a POSIX shell, as one word.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Debian's podman 5.4 (fetched: `guests/debian/fetch/podman.txt`), a
/// non-PIE executable the VM runs, only where `FWE_PODMAN_TESTS` is set
/// (CI's `podman` job), as root: it loads the standard `alpine` image and
/// runs a container of it through conmon and crun, which run natively, each
/// a program podman's VM process starts with `execve`; the container's
/// exit status is podman's.
#[test]
fn debian_podman_runs_in_the_vm() {
    if !fetched_program_tests("FWE_PODMAN_TESTS") {
        return;
    }
    let Some(_) = hv_mode() else {
        eprintln!("skipped: no hypervisor on this host");
        return;
    };
    let cached = fetched_system("podman");
    let root = std::env::temp_dir().join(format!("fwe-debpodman-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(&cached).arg(&root));
    let etc = root.join("etc/containers");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::write(
        etc.join("storage.conf"),
        "[storage]\ndriver = \"overlay\"\nrunroot = \"/run/containers/storage\"\n\
         graphroot = \"/var/lib/containers/storage\"\n",
    )
    .unwrap();
    std::fs::write(
        etc.join("containers.conf"),
        "[engine]\ncgroup_manager = \"cgroupfs\"\nevents_logger = \"file\"\n\
         runtime = \"crun\"\n",
    )
    .unwrap();
    std::fs::write(root.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
    std::fs::write(root.join("etc/group"), "root:x:0:\n").unwrap();
    for d in ["root", "tmp", "run", "var/tmp"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    alpine_oci_archive("podman", &root.join("tmp/alpine.tar"), false);
    let _workload = workload();
    let podman = |args: &[&str]| {
        let mut cmd = hv_command().unwrap();
        let trace = root.join("tmp/podman.trace");
        let _ = std::fs::remove_file(&trace);
        cmd.arg("--strace").arg(format!("--strace-file={}", trace.display()));
        cmd.arg("--root").arg(&root).arg(root.join("usr/bin/podman")).args(args);
        cmd.env_clear().env("HOME", "/root").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        cmd.stdin(Stdio::null());
        let out = run_hv_for(cmd, "podman", Duration::from_secs(1200));
        eprintln!(
            "--- podman {args:?} ({}) stderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        if !out.status.success() && args[0] != "run" {
            print_last_calls(&trace);
        }
        out
    };
    let loaded = podman(&["--log-level=debug", "load", "-i", "/tmp/alpine.tar"]);
    if !stdout(&loaded).contains("Loaded image") {
        print_last_calls(&root.join("tmp/podman.trace"));
        // The whole trace, for CI to keep.
        let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("podman-traces");
        let _ = std::fs::create_dir_all(&kept);
        let _ = std::fs::copy(root.join("tmp/podman.trace"), kept.join("debian-load.trace"));
    }
    // The name it was loaded as (`Loaded image(s): <name>`).
    let name = stdout(&loaded)
        .lines()
        .find_map(|l| l.strip_prefix("Loaded image").and_then(|l| l.split_once(": ")))
        .map(|(_, n)| n.trim().to_string())
        .unwrap_or_default();
    eprintln!("--- loaded: {}", stdout(&loaded));
    let images = podman(&["images", "--format", "{{.Repository}}:{{.Tag}} {{.ID}}"]);
    eprintln!("--- images: {}", stdout(&images));
    let run = podman(&[
        "run",
        "--rm",
        "--network=none",
        &name,
        "sh",
        "-c",
        "cat /etc/alpine-release; echo pid $$; id -u; exit 3",
    ]);
    if run.status.code() != Some(3) {
        print_last_calls(&root.join("tmp/podman.trace"));
        // The whole trace, for CI to keep.
        let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("podman-traces");
        let _ = std::fs::create_dir_all(&kept);
        let _ = std::fs::copy(root.join("tmp/podman.trace"), kept.join("debian-run.trace"));
    }
    let _ = std::fs::remove_dir_all(&root);
    let (release, tag) = alpine_release("podman");
    assert!(stdout(&loaded).contains(&tag), "{}", stdout(&loaded));
    assert_eq!(stdout(&run), format!("{release}\npid 1\n0\n"));
    assert_eq!(run.status.code(), Some(3));
}

/// Alpine's Wine 11 (fetched: `guests/alpine/fetch/wine.txt`) running
/// Windows programs built for ARM64, in the VM (`--vm`: Alpine's Wine
/// wants memory below 4 GiB for Windows' shared user data and its first
/// thread's block), only where `FWE_WINE_TESTS` is set (CI's `wine` job):
/// the steps of [`wine_runs_windows_programs`].
#[test]
fn alpine_wine_runs_windows_programs() {
    if !fetched_program_tests("FWE_WINE_TESTS") {
        return;
    }
    let cached = alpine_root("wine");
    wine_runs_windows_programs(&cached, None, true, "wine-11.0");
}

/// fwe's Wine (`tools/wine/build.py`, Wine 12 with fwe's patch: Windows'
/// shared user data above 4 GiB, its copy at 0x7ffe0000 given by fwe and
/// reached by fault) running the same Windows programs natively, from the
/// build `FWE_WINE_NATIVE` names (CI's `wine` job, from its `wine-build`
/// job) put in an Alpine root (`guests/alpine/fetch/wine-native.txt`) by
/// `fwe-fetch wine`, as a user's is: the steps of
/// [`wine_runs_windows_programs`].
#[test]
fn wine_runs_windows_programs_natively() {
    let Some(build) = std::env::var_os("FWE_WINE_NATIVE") else {
        eprintln!("skipped: set FWE_WINE_NATIVE to a build of tools/wine/build.py");
        return;
    };
    let cached = alpine_root("wine-native");
    wine_runs_windows_programs(&cached, Some(Path::new(&build)), false, "wine-12.0-rc3");
}

/// Wine in a copy of root `cached` (with `build` in its `/usr/local`, by
/// `fwe-fetch wine`), in the VM if `vm`: `wine --version` gives `version`, `wineboot` makes a
/// prefix, `cmd` runs a batch command, and a C program
/// (`guests/windows/winprog.c`, built with zig) reads the shared user data
/// at 0x7ffe0000 and uses files, threads, an exception and a child process.
fn wine_runs_windows_programs(cached: &Path, build: Option<&Path>, vm: bool, version: &str) {
    use std::os::unix::process::CommandExt;
    // A root of each test's own: the VM's and the native one run side by
    // side in one test process.
    let kind = if vm { "vm" } else { "native" };
    let root = std::env::temp_dir().join(format!("fwe-wine-{kind}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(cached).arg(&root));
    if let Some(build) = build {
        let fetched = Command::new("sh")
            .arg(repo().join("tools/fwe-fetch"))
            .arg("wine")
            .arg(&root)
            .env("FWE_WINE", build)
            .output_alone()
            .unwrap();
        assert!(
            fetched.status.success(),
            "fwe-fetch wine: {}",
            String::from_utf8_lossy(&fetched.stderr)
        );
        assert!(
            root.join("usr/local/bin/wine").is_file(),
            "fwe-fetch wine: no /usr/local/bin/wine"
        );
    }
    for d in ["root", "tmp"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    run_checked(
        Command::new("zig")
            .args(["cc", "-target", "aarch64-windows-gnu", "-O1", "-o"])
            .arg(root.join("tmp/winprog.exe"))
            .arg(repo().join("guests/windows/winprog.c")),
    );
    let _workload = workload();
    let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join(if vm {
        "wine-traces"
    } else {
        "wine-native-traces"
    });
    let _ = std::fs::remove_dir_all(&kept);
    std::fs::create_dir_all(&kept).unwrap();
    let mut step = 0;
    // Processes beyond what a step needs fail to start, rather than a run
    // that goes wrong taking the machine's: the user's processes now, and
    // room for Wine's (each VM process has a stand-in watcher too).
    let uid = fwe_kernel::host::sys::getuid();
    let mine =
        Command::new("ps").args(["-U", &uid.to_string(), "-o", "pid="]).output_alone().unwrap();
    let cap = (stdout(&mine).lines().count() + 300) as libc::rlim_t;
    let mut wine = |command: &str| {
        step += 1;
        let mut cmd = if vm {
            let mut cmd = hv_command().unwrap();
            cmd.arg("--vm");
            cmd
        } else {
            Command::new(env!("CARGO_BIN_EXE_fwe"))
        };
        let trace = root.join(format!("tmp/step-{step}.trace"));
        let err = format!("/tmp/step-{step}.err");
        cmd.arg("--strace").arg(format!("--strace-file={}", trace.display()));
        // Wine's messages to a file: wineserver holds the standard error it
        // was given.
        // busybox by name: `/bin/sh` is an absolute link the host would
        // follow out of the root. The step waits for wineserver, which
        // stays a while after its last client, to end with it.
        cmd.arg("--root").arg(&root).arg(root.join("bin/busybox"));
        cmd.args([
            "sh",
            "-c",
            &format!("{command} 2>{err}; s=$?; wineserver -w 2>>{err}; exit $s"),
        ]);
        // No display: Wine runs its console programs without one. No Mono or
        // Gecko to offer to install. Wine's errors, and its loader's
        // warnings: which module failed to load, and why.
        cmd.env_clear()
            .env("HOME", "/root")
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("WINEPREFIX", "/root/.wine")
            .env("WINEDEBUG", "err+all,warn+module")
            .env("WINEDLLOVERRIDES", "mscoree,mshtml=");
        cmd.stdin(Stdio::null());
        // SAFETY: [ffi] only setrlimit, async-signal-safe, between fork and
        // exec.
        unsafe {
            cmd.pre_exec(move || {
                let lim = libc::rlimit { rlim_cur: cap, rlim_max: cap };
                libc::setrlimit(libc::RLIMIT_NPROC, &lim);
                Ok(())
            });
        }
        let limit = Duration::from_secs(1800);
        let out = if vm {
            run_hv_for(cmd, "wine", limit)
        } else {
            let out = run_bounded_for(cmd, &[], limit);
            eprintln!("--- fwe stderr:\n{}", String::from_utf8_lossy(&out.stderr));
            out
        };
        let messages =
            std::fs::read_to_string(root.join(err.trim_start_matches('/'))).unwrap_or_default();
        eprintln!("--- {command} ({}) stdout:\n{}", out.status, stdout(&out));
        eprintln!("--- its messages:\n{messages}");
        if !out.status.success() {
            print_last_calls(&trace);
            let _ = std::fs::copy(&trace, kept.join(format!("step-{step}.trace")));
        }
        out
    };
    let shown = wine("wine --version");
    let boot = wine("wine wineboot --init");
    let prefix = root.join("root/.wine/system.reg").exists();
    let batch = wine("wine cmd /c echo hello from cmd");
    let program = wine("wine /tmp/winprog.exe");
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(stdout(&shown), format!("{version}\n"));
    assert!(boot.status.success() && prefix, "wineboot: {} prefix {prefix}", boot.status);
    assert_eq!(stdout(&batch).replace("\r\n", "\n"), "hello from cmd\n");
    assert_eq!(
        stdout(&program).replace("\r\n", "\n"),
        "arm64: 1\nshared user data: version 1, time moves 1\n\
         file: written by Windows, deleted 1\nthreads: 4000, exit codes 10\n\
         exception: handled\nchild: hello\nchild exited 7\n"
    );
}

/// Alpine's OpenJDK 25 (fetched: `guests/alpine/fetch/jdk.txt`): `javac`
/// compiles the benchmark's multi-threaded application
/// (`tools/bench/workloads/jdk`), and `java` runs it: parallel streams and
/// regular expressions, a thread pool, fork/join, locks and the garbage
/// collector, with HotSpot's JIT compilers at work. It runs only where
/// `FWE_JDK_TESTS` is set (CI's `jdk` job).
#[test]
fn alpine_jdk_compiles_and_runs_a_multithreaded_application() {
    if !fetched_program_tests("FWE_JDK_TESTS") {
        return;
    }
    let cached = alpine_root("jdk");
    let root = std::env::temp_dir().join(format!("fwe-jdk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(&cached).arg(&root));
    let src = repo().join("tools/bench/workloads/jdk");
    let mut sources: Vec<String> = std::fs::read_dir(&src)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".java"))
        .collect();
    sources.sort();
    std::fs::create_dir_all(root.join("tmp/src")).unwrap();
    for n in &sources {
        std::fs::copy(src.join(n), root.join("tmp/src").join(n)).unwrap();
    }
    let _workload = workload();
    let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("jdk-traces");
    let _ = std::fs::remove_dir_all(&kept);
    std::fs::create_dir_all(&kept).unwrap();
    let bin = "/usr/lib/jvm/java-25-openjdk/bin";
    let step = std::cell::Cell::new(0);
    let run = |name: &str, args: &[String]| {
        step.set(step.get() + 1);
        let trace = kept.join(format!("{}-{name}.trace", step.get()));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--strace")
            .arg(format!("--strace-file={}", trace.display()))
            .arg("--root")
            .arg(&root)
            .arg(root.join(format!("{bin}/{name}").trim_start_matches('/')))
            .args(args)
            .env_clear()
            .env("PATH", format!("{bin}:/usr/bin:/bin"))
            .env("HOME", "/tmp")
            // Its marks on stderr: at exit, how translated code crossed
            // into code not translated and back.
            .env("FWE_TIMING", "1")
            .stdin(Stdio::null());
        // HotSpot options for every JVM the test starts, to narrow a failure
        // down (`-Xint`, a GC's verification).
        if let Ok(opts) = std::env::var("FWE_JDK_JAVA_OPTIONS") {
            cmd.env("JAVA_TOOL_OPTIONS", opts);
        }
        let out = run_bounded_for(cmd, &[], Duration::from_secs(600));
        eprintln!("--- {name} ({}) stderr:\n{}", out.status, String::from_utf8_lossy(&out.stderr));
        if !out.status.success() {
            // HotSpot's report of a fatal error: on standard output, and in
            // full in its error file.
            eprintln!("--- {name} stdout:\n{}", stdout(&out));
            for e in std::fs::read_dir(root.join("tmp")).unwrap().flatten() {
                let n = e.file_name().into_string().unwrap_or_default();
                if n.starts_with("hs_err") {
                    let text = std::fs::read_to_string(e.path()).unwrap_or_default();
                    let _ = std::fs::write(kept.join(&n), &text);
                    let head: Vec<&str> = text.lines().take(150).collect();
                    eprintln!("--- {n}:\n{}", head.join("\n"));
                    let _ = std::fs::remove_file(e.path());
                }
            }
            print_last_calls(&trace);
            let text = std::fs::read_to_string(&trace).unwrap_or_default();
            for l in text.lines().filter(|l| l.contains("--- signal") || l.contains("fault")) {
                eprintln!("{l}");
            }
        }
        out
    };
    let errors = "-XX:ErrorFile=/tmp/hs_err_%p.log";
    let mut javac = vec![format!("-J{errors}"), "-d".to_string(), "/tmp/out".to_string()];
    javac.extend(sources.iter().map(|n| format!("/tmp/src/{n}")));
    let out = run("javac", &javac);
    assert!(out.status.success(), "javac failed");
    let out =
        run("java", &[errors.into(), "-cp".into(), "/tmp/out".into(), "Main".into(), "4".into()]);
    assert_eq!(stdout(&out), JDK_WORKLOAD_OUT);
    let _ = std::fs::remove_dir_all(&root);
}

/// Debian's Node.js 20 (fetched: `guests/debian/fetch/node.txt`) runs the
/// Node workload ([`node_runs_the_workload`]).
#[test]
fn debian_node_runs_a_workload() {
    let root = fetched_system("node");
    node_runs_the_workload(&root, "debian-node");
}

/// Alpine's Node.js 24 (fetched: `guests/alpine/fetch/nodejs.txt`), a
/// current V8, runs the Node workload ([`node_runs_the_workload`]).
#[test]
fn alpine_node_runs_a_workload() {
    let root = alpine_root("nodejs");
    node_runs_the_workload(&root, "alpine-node");
}

/// `node` under `root` runs a workload of V8's compilers and Node's
/// libraries: hot recursive code; optimized code that deoptimizes (one
/// object shape, then many, then a getter); regular expressions and
/// WebAssembly, which V8 compiles too; typed arrays, BigInt and closures in
/// hot loops; Intl, hashes, zlib, files, a child process, promises, an HTTP
/// server and client, and a worker thread. The same script for every
/// Node.js, each printing what Linux prints.
fn node_runs_the_workload(root: &Path, name: &str) {
    let _workload = workload();
    let script = format!("/tmp/fwe-node-{}.js", std::process::id());
    let data = format!("/tmp/fwe-node-{}.txt", std::process::id());
    std::fs::write(
        root.join(script.trim_start_matches('/')),
        format!(
            r#"
const crypto = require('crypto');
const zlib = require('zlib');
const fs = require('fs');
const http = require('http');
const {{ execFileSync }} = require('child_process');
const {{ Worker }} = require('worker_threads');

function fib(n) {{ return n < 2 ? n : fib(n - 1) + fib(n - 2); }}
let s = 0; for (let i = 0; i < 2000; i++) s += fib(15);
console.log('fib', fib(25), s);
// Optimized code that deoptimizes: one shape, then many, then a getter.
function getX(o) {{ return o.x; }}
let px = 0;
for (let i = 0; i < 200000; i++) px += getX({{ x: i & 7 }});
for (let i = 0; i < 200000; i++) px += getX(i % 3 ? {{ x: 1, y: i }} : {{ y: 2, x: 3 }});
px += getX({{ get x() {{ return 1000; }} }});
console.log('shapes', px);
// Regular expressions, compiled to machine code once hot.
const text = Array.from({{ length: 5000 }}, (_, i) => `id-${{i * 7}} name${{i % 13}};`).join(' ');
let found = 0;
for (let r = 0; r < 20; r++) found += [...text.matchAll(/id-(\d+) name(1[0-2]);/g)].length;
console.log('regexp', found, text.replace(/name(\d+)/g, (m, d) => d.length).length);
// WebAssembly: (func $add (param i32 i32) (result i32) local.get 0 local.get 1 i32.add)
const wasm = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 1, 7, 1, 96, 2, 127, 127, 1, 127, 3, 2, 1, 0,
  7, 7, 1, 3, 97, 100, 100, 0, 0, 10, 9, 1, 7, 0, 32, 0, 32, 1, 106, 11]);
const {{ add }} = new WebAssembly.Instance(new WebAssembly.Module(wasm)).exports;
let ws = 0; for (let i = 0; i < 1000000; i++) ws = add(ws, i & 255) | 0;
console.log('wasm', add(2, 3), ws);
// Typed arrays, BigInt, closures in a hot loop.
const f64 = new Float64Array(100000);
for (let i = 0; i < f64.length; i++) f64[i] = i * 0.5;
let tsum = 0; for (let k = 0; k < 10; k++) for (let i = 0; i < f64.length; i++) tsum += f64[i];
const adders = Array.from({{ length: 64 }}, (_, k) => v => v + k);
let cs = 0; for (let i = 0; i < 300000; i++) cs = adders[i & 63](cs) % 1000003;
console.log('numbers', tsum, (2n ** 200n % 1000000007n).toString(), cs);
console.log('intl', new Intl.NumberFormat('de-DE').format(1234567.891),
            new Date(0).toLocaleDateString('en-GB', {{ timeZone: 'UTC' }}));
for (const a of ['md5', 'sha1', 'sha256', 'sha512', 'sha3-256'])
  console.log(a, crypto.createHash(a).update('fun-with-emulators').digest('hex').slice(0, 16));
const big = Buffer.alloc(100000, 'abc');
console.log('zlib', zlib.gunzipSync(zlib.gzipSync(big)).equals(big));
fs.writeFileSync('{data}', 'line1\nline2\n');
console.log('fs', fs.readFileSync('{data}', 'utf8').split('\n').length);
console.log('child', execFileSync('/bin/sh', ['-c', 'echo $((6 * 7))']).toString().trim());
(async () => {{
  await new Promise(r => setTimeout(r, 20));
  console.log('promises', (await fs.promises.readFile('{data}', 'utf8')).length);
  fs.unlinkSync('{data}');
  const server = http.createServer((req, res) => res.end('hi ' + req.url));
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const body = await new Promise((resolve, reject) => {{
    http.get({{ host: '127.0.0.1', port: server.address().port, path: '/x' }}, res => {{
      let b = ''; res.on('data', d => b += d); res.on('end', () => resolve(b));
    }}).on('error', reject);
  }});
  console.log('http', body);
  server.close();
  const w = new Worker('require("worker_threads").parentPort.postMessage(21 * 2)', {{ eval: true }});
  w.on('message', m => console.log('worker', m));
  w.on('exit', c => console.log('worker exit', c));
}})();
"#
        ),
    )
    .unwrap();
    // Its calls, for the last of each process if it fails.
    let trace = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.trace"));
    let _ = std::fs::remove_file(&trace);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace")
        .arg(format!("--strace-file={}", trace.display()))
        .arg("--root")
        .arg(root)
        .arg(root.join("usr/bin/node"))
        .arg(&script)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .stdin(Stdio::null());
    let out = run_bounded_for(cmd, &[], Duration::from_secs(120));
    let _ = std::fs::remove_file(root.join(script.trim_start_matches('/')));
    eprintln!("--- {name} ({}) stderr:\n{}", out.status, String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        print_last_calls(&trace);
        // Each signal, with where it was raised.
        let text = std::fs::read_to_string(&trace).unwrap_or_default();
        for l in text.lines().filter(|l| l.contains("--- signal") || l.contains("fault")) {
            eprintln!("{l}");
        }
    }
    // As Node.js prints it natively; the digests are also the host's
    // (`shasum`, `md5`, Python's hashlib).
    assert_eq!(
        stdout(&out),
        "fib 75025 1220000\n\
         shapes 1034334\n\
         regexp 23040 58410\n\
         wasm 5 127493856\n\
         numbers 24999750000 499445072 449461\n\
         intl 1.234.567,891 01/01/1970\n\
         md5 83cce8037da91bde\n\
         sha1 c650da2b9b797302\n\
         sha256 9c3ef3144c6828d9\n\
         sha512 fca8db3fbca619cd\n\
         sha3-256 3bee16617c9f352e\n\
         zlib true\n\
         fs 3\n\
         child 42\n\
         promises 12\n\
         http hi /x\n\
         worker 42\n\
         worker exit 0\n",
        "{name}"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// Alpine's LuaJIT 2.1 (fetched: `guests/alpine/fetch/luajit.txt`) runs Lua
/// its trace compiler compiles: recursion, hot numeric loops, tables and
/// strings, closures, coroutines, errors; and through its FFI, compiled
/// code calling C (`strlen`, `abs` in a hot loop) and C calling back into
/// Lua (`qsort` with a Lua comparator). Each line is what Linux prints.
#[test]
fn alpine_luajit_runs_jit_code() {
    let root = alpine_root("luajit");
    let script = format!("/tmp/fwe-luajit-{}.lua", std::process::id());
    std::fs::write(root.join(script.trim_start_matches('/')), LUAJIT_WORKLOAD).unwrap();
    let trace = Path::new(env!("CARGO_TARGET_TMPDIR")).join("luajit.trace");
    let _ = std::fs::remove_file(&trace);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace")
        .arg(format!("--strace-file={}", trace.display()))
        .arg("--root")
        .arg(&root)
        .arg(root.join("usr/bin/luajit"))
        .arg(&script)
        .env_clear()
        // Its marks on stderr: at exit, how often translated code left
        // through fwe.
        .env("FWE_TIMING", "1")
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null());
    // A bound on a hang; how fast it ran is in the counts it prints.
    let out = run_bounded_for(cmd, &[], Duration::from_secs(300));
    let _ = std::fs::remove_file(root.join(script.trim_start_matches('/')));
    eprintln!("--- luajit ({}) stderr:\n{}", out.status, String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        print_last_calls(&trace);
    }
    // The pure Lua as Lua prints it natively, the C calls' results as
    // Python computes them.
    assert_eq!(
        stdout(&out),
        "fib 75025\n\
         loop 23999989\n\
         tables 389000 1000\n\
         closures 749493\n\
         strings 120000 40000\n\
         coroutines 450000\n\
         errors\tfalse\tboom\n\
         ffi strlen 18\n\
         abs 2500000000\n\
         qsort 0 999 332001\n\
         jit\ttrue\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// A language runtime of Alpine's that makes code as it runs (fetched:
/// `guests/alpine/fetch/<manifest>.txt`): `program` under its root, with
/// `args`, runs `script` (put at `/tmp/<file>`), and checks that it prints
/// `expected`, what Linux prints. Its calls are kept, and their last shown
/// if it fails.
fn alpine_runtime_runs(
    vm: bool,
    manifest: &str,
    program: &str,
    args: &[&str],
    file: &str,
    script: &str,
    expected: &str,
) {
    let root = alpine_root(manifest);
    let path = format!("/tmp/{file}");
    std::fs::write(root.join(path.trim_start_matches('/')), script).unwrap();
    let trace = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{manifest}.trace"));
    let _ = std::fs::remove_file(&trace);
    let mut cmd = if vm {
        let Some(cmd) = hv_command() else { return };
        cmd
    } else {
        Command::new(env!("CARGO_BIN_EXE_fwe"))
    };
    cmd.arg("--strace")
        .arg(format!("--strace-file={}", trace.display()))
        .arg("--root")
        .arg(&root)
        .arg(root.join(program.trim_start_matches('/')))
        .args(args)
        .arg(&path)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .stdin(Stdio::null());
    let out = if vm {
        // The stand-in on a loaded CI runner takes several times as long.
        run_hv_for(cmd, manifest, Duration::from_secs(600))
    } else {
        run_bounded_for(cmd, &[], Duration::from_secs(180))
    };
    eprintln!("--- {manifest} ({}) stderr:\n{}", out.status, String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        print_last_calls(&trace);
    }
    assert_eq!(stdout(&out), expected, "{manifest}");
    assert_eq!(out.status.code(), Some(0), "{manifest}");
}

/// What each runtime below prints of the same computations: recursion,
/// code made from text (`eval`, and compiled from text), cubes summed by
/// compiled code, closures in a hot loop, dispatch on a type, bignums and
/// a hash table. As Python prints it natively, and checked by hand.
const RUNTIME_RESULTS: &str = "fib 75025\n\
         eval 1267650600228229401496703205383\n\
         cubes 250500250000 249500250000\n\
         closures 449461\n\
         classes 314952\n\
         bignum 56888193\n\
         hash 1000\n";

/// Steel Bank Common Lisp compiles each form to machine code as it runs:
/// `compile` at run time, a function redefined, CLOS dispatch. Alpine's
/// `sbcl` is linked at `0x400000` and not movable, so the VM runs it.
#[test]
fn hv_alpine_sbcl_compiles_lisp_as_it_runs() {
    let expected = format!("{RUNTIME_RESULTS}redefined 11 1000\n");
    alpine_runtime_runs(
        true,
        "sbcl",
        "/usr/bin/sbcl",
        &["--script"],
        "fwe.lisp",
        SBCL_SCRIPT,
        &expected,
    );
}

/// Racket (Racket CS, through Chez Scheme) compiles to machine code, `eval`
/// in a namespace included.
#[test]
fn alpine_racket_compiles_as_it_runs() {
    alpine_runtime_runs(
        false,
        "racket",
        "/usr/bin/racket",
        &[],
        "fwe.rkt",
        RACKET_SCRIPT,
        RUNTIME_RESULTS,
    );
}

/// GNU Guile compiles to bytecode, and its JIT the hot procedures to
/// machine code; `eval` and `compile` at run time.
#[test]
fn alpine_guile_compiles_as_it_runs() {
    alpine_runtime_runs(
        false,
        "guile",
        "/usr/bin/guile",
        &[],
        "fwe.scm",
        GUILE_SCRIPT,
        RUNTIME_RESULTS,
    );
}

/// Python's `eval`, `exec` and `compile` make code from text as it runs,
/// and `type()` classes.
#[test]
fn alpine_python_evaluates_code_it_makes() {
    alpine_runtime_runs(
        false,
        "python",
        "/usr/bin/python3",
        &[],
        "fwe.py",
        PYTHON_SCRIPT,
        RUNTIME_RESULTS,
    );
}

const SBCL_SCRIPT: &str = r#"(defun fib (n) (if (< n 2) n (+ (fib (- n 1)) (fib (- n 2)))))
(format t "fib ~d~%" (fib 25))
(format t "eval ~d~%" (eval (read-from-string "(+ 1 (* 2 3) (expt 2 100))")))
(let ((f (compile nil '(lambda (x) (* x x x)))))
  (format t "cubes ~d ~d~%"
          (loop for i from 1 to 1000 sum (funcall f i))
          (funcall (compile nil '(lambda () (loop for i from 0 below 1000 sum (* i i i)))))))
(let ((adders (coerce (loop for k from 0 below 64 collect (let ((k k)) (lambda (v) (+ v k)))) 'vector))
      (cs 0))
  (dotimes (i 300000) (setf cs (mod (funcall (svref adders (mod i 64)) cs) 1000003)))
  (format t "closures ~d~%" cs))
(defclass sq () ((side :initarg :side :reader side)))
(defclass ci () ((r :initarg :r :reader r)))
(defgeneric area (s))
(defmethod area ((s sq)) (* (side s) (side s)))
(defmethod area ((c ci)) (* 3 (r c) (r c)))
(format t "classes ~d~%"
        (loop for i from 1 to 10000
              sum (area (if (evenp i) (make-instance 'sq :side (mod i 10)) (make-instance 'ci :r (mod i 7))))))
(format t "bignum ~d~%" (mod (expt 3 1000) 1000000007))
(let ((h (make-hash-table :test 'equal)))
  (dotimes (i 100000) (setf (gethash (format nil "k~d" (mod (* i 31) 1000)) h) i))
  (format t "hash ~d~%" (hash-table-count h)))
(defun g (x) (+ x 1))
(defvar *before* (g 10))
(defun g (x) (* x 100))
(format t "redefined ~d ~d~%" *before* (g 10))
"#;

const RACKET_SCRIPT: &str = r#"#lang racket/base
(define (fib n) (if (< n 2) n (+ (fib (- n 1)) (fib (- n 2)))))
(printf "fib ~a\n" (fib 25))
(define ns (make-base-namespace))
(printf "eval ~a\n" (eval '(+ 1 (* 2 3) (expt 2 100)) ns))
(define f (eval '(lambda (x) (* x x x)) ns))
(printf "cubes ~a ~a\n"
        (for/sum ([i (in-range 1 1001)]) (f i))
        (eval '(for/sum ([i (in-range 1000)]) (* i i i)) ns))
(define adders (for/vector ([k (in-range 64)]) (lambda (v) (+ v k))))
(printf "closures ~a\n"
        (for/fold ([cs 0]) ([i (in-range 300000)])
          (modulo ((vector-ref adders (modulo i 64)) cs) 1000003)))
(struct sq (side))
(struct ci (r))
(define (area s) (if (sq? s) (* (sq-side s) (sq-side s)) (* 3 (ci-r s) (ci-r s))))
(printf "classes ~a\n"
        (for/sum ([i (in-range 1 10001)]) (area (if (even? i) (sq (modulo i 10)) (ci (modulo i 7))))))
(printf "bignum ~a\n" (modulo (expt 3 1000) 1000000007))
(define h (make-hash))
(for ([i (in-range 100000)]) (hash-set! h (format "k~a" (modulo (* i 31) 1000)) i))
(printf "hash ~a\n" (hash-count h))
"#;

const GUILE_SCRIPT: &str = r#"(use-modules (system base compile))
(define (fib n) (if (< n 2) n (+ (fib (- n 1)) (fib (- n 2)))))
(format #t "fib ~a\n" (fib 25))
(format #t "eval ~a\n" (eval '(+ 1 (* 2 3) (expt 2 100)) (interaction-environment)))
(define f (compile '(lambda (x) (* x x x)) #:to 'value))
(define (sum-to n g) (let loop ((i 0) (s 0)) (if (= i n) s (loop (+ i 1) (+ s (g i))))))
(format #t "cubes ~a ~a\n" (sum-to 1000 (lambda (i) (f (+ i 1)))) (sum-to 1000 f))
(define adders (list->vector (map (lambda (k) (lambda (v) (+ v k))) (iota 64))))
(format #t "closures ~a\n"
        (let loop ((i 0) (cs 0))
          (if (= i 300000) cs (loop (+ i 1) (modulo ((vector-ref adders (modulo i 64)) cs) 1000003)))))
(define (area kind x) (if (eq? kind 'sq) (* x x) (* 3 x x)))
(format #t "classes ~a\n"
        (let loop ((i 1) (s 0))
          (if (> i 10000) s
              (loop (+ i 1) (+ s (if (even? i) (area 'sq (modulo i 10)) (area 'ci (modulo i 7))))))))
(format #t "bignum ~a\n" (modulo (expt 3 1000) 1000000007))
(define h (make-hash-table))
(let loop ((i 0))
  (when (< i 100000)
    (hash-set! h (format #f "k~a" (modulo (* i 31) 1000)) i)
    (loop (+ i 1))))
(format #t "hash ~a\n" (hash-count (const #t) h))
"#;

const PYTHON_SCRIPT: &str = r#"fib_src = "def fib(n):\n    return n if n < 2 else fib(n - 1) + fib(n - 2)\n"
ns = {}
exec(compile(fib_src, "<fib>", "exec"), ns)
print("fib", ns["fib"](25))
print("eval", eval("1 + 2 * 3 + 2 ** 100"))
f = eval("lambda x: x * x * x")
print("cubes", sum(f(i) for i in range(1, 1001)), eval(compile("sum(i ** 3 for i in range(1000))", "<s>", "eval")))
exec("\n".join(f"def g{k}(v):\n    return v + {k}" for k in range(64)), ns)
adders = [ns[f"g{k}"] for k in range(64)]
cs = 0
for i in range(300000):
    cs = adders[i % 64](cs) % 1000003
print("closures", cs)
Shape = type("Shape", (), {"area": lambda self: 0})
Sq = type("Sq", (Shape,), {"__init__": lambda self, s: setattr(self, "s", s), "area": lambda self: self.s * self.s})
Ci = type("Ci", (Shape,), {"__init__": lambda self, r: setattr(self, "r", r), "area": lambda self: 3 * self.r * self.r})
print("classes", sum((Sq(i % 10) if i % 2 == 0 else Ci(i % 7)).area() for i in range(1, 10001)))
print("bignum", pow(3, 1000, 1000000007))
h = {}
for i in range(100000):
    h["k%d" % ((i * 31) % 1000)] = i
print("hash", len(h))
"#;

const LUAJIT_WORKLOAD: &str = r#"
local function fib(n) if n < 2 then return n end return fib(n - 1) + fib(n - 2) end
print(string.format("fib %d", fib(25)))
local acc = 0
for i = 1, 3000000 do acc = (acc + (i * i) % 7 + (i % 13)) % 1000000007 end
print(string.format("loop %d", acc))
local t = {}
for i = 1, 100000 do t[i] = "k" .. (i * 31 % 1000) end
local len = 0
for i = 1, #t do len = len + #t[i] end
local seen, distinct = {}, 0
for i = 1, #t do if not seen[t[i]] then seen[t[i]] = true; distinct = distinct + 1 end end
print(string.format("tables %d %d", len, distinct))
local adders = {}
for k = 1, 64 do adders[k] = function(v) return v + k end end
local cs = 0
for i = 1, 300000 do cs = adders[i % 64 + 1](cs) % 1000003 end
print(string.format("closures %d", cs))
local s = string.rep("ab-cd;", 20000)
local n = select(2, s:gsub("%a+", ""))
print(string.format("strings %d %d", #s, n))
local co = coroutine.wrap(function() for i = 1, 100000 do coroutine.yield(i % 10) end end)
local csum = 0
for _ = 1, 100000 do csum = csum + co() end
print(string.format("coroutines %d", csum))
local ok, err = pcall(function() error("boom", 0) end)
print("errors", ok, err)
local ffi = require("ffi")
ffi.cdef[[
size_t strlen(const char *);
int abs(int);
void qsort(void *base, size_t n, size_t size, int (*cmp)(const void *, const void *));
]]
local C = ffi.C
print(string.format("ffi strlen %d", tonumber(C.strlen("fun-with-emulators"))))
local a = 0
for i = 0, 99999 do a = a + C.abs(i - 50000) end
print(string.format("abs %d", a))
local arr = ffi.new("int[1000]")
for i = 0, 999 do arr[i] = (i * 7919) % 1000 end
local cmp = ffi.cast("int (*)(const void *, const void *)", function(x, y)
  local p, q = ffi.cast("const int *", x)[0], ffi.cast("const int *", y)[0]
  if p < q then return -1 elseif p > q then return 1 else return 0 end
end)
C.qsort(arr, 1000, 4, cmp)
cmp:free()
local w = 0
for i = 0, 999 do w = (w + arr[i] * (i + 1)) % 1000003 end
print(string.format("qsort %d %d %d", arr[0], arr[999], w))
print("jit", (jit.status()))
"#;

/// Debian's Rust toolchain (fetched: `guests/debian/fetch/rust.txt`): Cargo
/// builds a two-crate project offline in release mode — rustc and its LLVM
/// compiling, GNU ld linking — and runs it, then builds and runs a crate's
/// unit tests. Debian's rustc links through `cc`, and Debian's GCC is a
/// non-PIE executable (only the hypervisor backend runs it), so the project
/// has rustc call ld itself with the C runtime's start files.
#[test]
fn debian_cargo_builds_and_tests_a_project() {
    let root = fetched_system("rust");
    let _workload = workload();
    let proj = format!("tmp/fwe-cargo-{}", std::process::id());
    let dir = root.join(&proj);
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["src", "util/src", ".cargo"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"proj\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nutil = { path = \"util\" }\n",
        ),
        (
            "util/Cargo.toml",
            "[package]\nname = \"util\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "util/src/lib.rs",
            "/// The primes below `n`, by a sieve.\n\
             pub fn primes(n: usize) -> Vec<usize> {\n\
             \x20   let mut sieve = vec![true; n];\n\
             \x20   (2..n).filter(|&i| {\n\
             \x20       if sieve[i] { (i * i..n).step_by(i).for_each(|j| sieve[j] = false); }\n\
             \x20       sieve[i]\n\
             \x20   }).collect()\n\
             }\n\n\
             #[cfg(test)]\n\
             mod tests {\n\
             \x20   #[test]\n\
             \x20   fn small_primes() { assert_eq!(super::primes(12), [2, 3, 5, 7, 11]); }\n\
             }\n",
        ),
        (
            "src/main.rs",
            "fn main() {\n\
             \x20   let p = util::primes(100_000);\n\
             \x20   let sums: Vec<_> = p.chunks(p.len() / 4 + 1).map(|c| c.to_vec())\n\
             \x20       .map(|c| std::thread::spawn(move || c.iter().sum::<usize>())).collect();\n\
             \x20   let sum: usize = sums.into_iter().map(|t| t.join().unwrap()).sum();\n\
             \x20   println!(\"{} primes below 100000, the last {}, summing to {sum}\", p.len(), p.last().unwrap());\n\
             }\n",
        ),
    ];
    for (name, text) in files {
        std::fs::write(dir.join(name), text).unwrap();
    }
    // rustc calls GNU ld directly, with what gcc would add around it.
    let (gcc, lib) = ("/usr/lib/gcc/aarch64-linux-gnu/14", "/usr/lib/aarch64-linux-gnu");
    let link = format!(
        "-dynamic-linker /lib/ld-linux-aarch64.so.1 {lib}/Scrt1.o {lib}/crti.o \
         {gcc}/crtbeginS.o -L{gcc} -L{lib} -lgcc_s -lc {gcc}/crtendS.o {lib}/crtn.o"
    );
    std::fs::write(
        dir.join(".cargo/config.toml"),
        format!(
            "[target.aarch64-unknown-linux-gnu]\n\
             linker = \"/usr/bin/aarch64-linux-gnu-ld.bfd\"\n\
             rustflags = [\"-C\", \"linker-flavor=ld\", \"-C\", \"link-args={link}\"]\n"
        ),
    )
    .unwrap();
    let script = format!(
        "set -e\ncd /{proj}\n\
         cargo build --release --offline -q\n\
         ./target/release/proj\n\
         cargo test --offline -q -p util 2>&1\n"
    );
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root")
        .arg(&root)
        .arg(root.join("bin/bash"))
        .args(["-c", &script])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .stdin(Stdio::null());
    // About 20 s alone: each rustc is a fresh fwe that prepares over 140 MB
    // of code (rustc's driver and LLVM) before LLVM compiles the crates.
    let out = run_bounded_for(cmd, &[], Duration::from_secs(120));
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!("--- cargo stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    let text = stdout(&out);
    assert!(
        text.starts_with("9592 primes below 100000, the last 99991, summing to 454396537\n"),
        "{text}"
    );
    assert!(text.contains("running 1 test\n.\n"), "{text}");
    assert!(text.contains("test result: ok. 1 passed; 0 failed"), "{text}");
    assert_eq!(out.status.code(), Some(0), "{text}");
}

/// Debian's apt (fetched: `guests/debian/fetch/apt.txt`) installs a package
/// from a local repository and removes it: `apt-get update` reads the
/// repository's index through its `file` method, `apt-get install` resolves
/// the package against the dpkg database and hands it to dpkg, which
/// unpacks and configures it (talking to apt through a pseudo-terminal);
/// the program then runs, and `apt-get remove` takes it away again. The
/// package, GNU hello, is fetched too (`fetch/apt-repo.txt`) and only
/// served from the repository.
#[test]
fn debian_apt_installs_and_removes_a_package() {
    // A copy of the cached root (an APFS clone, so cheap), as the test
    // changes it.
    let root = std::env::temp_dir().join(format!("fwe-apt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(fetched_system("apt")).arg(&root));
    let _workload = workload();
    let dir = |d: &str| std::fs::create_dir_all(root.join(d)).unwrap();
    for d in [
        "repo",
        "root",
        "var/lib/dpkg/info",
        "var/lib/dpkg/updates",
        "var/lib/dpkg/triggers",
        "var/lib/apt/lists/partial",
        "var/cache/apt/archives/partial",
        "var/log/apt",
        "etc/apt/apt.conf.d",
        "etc/apt/preferences.d",
        "etc/apt/sources.list.d",
        "etc/dpkg/dpkg.cfg.d",
    ] {
        dir(d);
    }
    // The repository: the package and its index stanza, made from its own
    // control file as dpkg-scanpackages would.
    let deb = &fetched_debs("apt-repo")[0];
    let name = deb.file_name().unwrap().to_string_lossy().into_owned();
    std::fs::copy(deb, root.join("repo").join(&name)).unwrap();
    let control = Command::new("sh")
        .arg("-c")
        .arg("ar p \"$0\" control.tar.xz | tar xOf - ./control")
        .arg(deb)
        .output_alone()
        .unwrap();
    assert!(control.status.success());
    let sha = Command::new("shasum").args(["-a", "256"]).arg(deb).output_alone().unwrap();
    let sha = String::from_utf8_lossy(&sha.stdout).split_whitespace().next().unwrap().to_string();
    let size = std::fs::metadata(deb).unwrap().len();
    std::fs::write(
        root.join("repo/Packages"),
        format!(
            "{}Filename: ./{name}\nSize: {size}\nSHA256: {sha}\n",
            String::from_utf8_lossy(&control.stdout)
        ),
    )
    .unwrap();
    std::fs::write(root.join("etc/apt/sources.list"), "deb [trusted=yes] file:/repo ./\n").unwrap();
    // The dpkg database: glibc installed, at the version the root has, as
    // a bootstrapped system has it.
    let libc6 = manifest("apt")
        .1
        .iter()
        .find_map(|(pool, _)| {
            let file = pool.rsplit('/').next()?;
            file.strip_prefix("libc6_")?.strip_suffix("_arm64.deb").map(str::to_string)
        })
        .expect("the apt root's glibc");
    std::fs::write(
        root.join("var/lib/dpkg/status"),
        format!(
            "Package: libc6\nStatus: install ok installed\nPriority: optional\n\
             Maintainer: GNU Libc Maintainers <debian-glibc@lists.debian.org>\n\
             Architecture: arm64\nMulti-Arch: same\nVersion: {libc6}\n\
             Description: GNU C Library: Shared libraries\n\n"
        ),
    )
    .unwrap();
    std::fs::write(root.join("var/lib/dpkg/available"), "").unwrap();
    std::fs::write(
        root.join("etc/passwd"),
        "root:x:0:0:root:/root:/bin/bash\n_apt:x:42:65534::/nonexistent:/usr/sbin/nologin\n",
    )
    .unwrap();
    std::fs::write(root.join("etc/group"), "root:x:0:\nnogroup:x:65534:\n").unwrap();

    let script = r#"
        set -e
        apt-get update -qq
        apt-get install -y -qq hello
        hello
        hello --greeting='hello from a package apt installed'
        dpkg-query -W -f='${Package} ${Version} ${Status}\n' hello
        apt-get remove -y -qq hello
        test ! -e /usr/bin/hello && echo removed
        dpkg-query -W hello 2>/dev/null || echo "no longer known to dpkg"
    "#;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root")
        .arg(&root)
        .arg(root.join("bin/bash"))
        .args(["-c", script])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", "/root")
        .stdin(Stdio::null());
    let out = run_bounded_for(cmd, &[], Duration::from_secs(60));
    let _ = std::fs::remove_dir_all(&root);
    eprintln!("--- apt ({}) stderr:\n{}", out.status, String::from_utf8_lossy(&out.stderr));
    // dpkg's progress, which apt relays, is interleaved; the lines asked for
    // come in order.
    let text = stdout(&out);
    let mut lines = text.lines();
    for want in [
        "Hello, world!",
        "hello from a package apt installed",
        "hello 2.10-5 install ok installed",
        "Removing hello (2.10-5) ...",
        "removed",
        "no longer known to dpkg",
    ] {
        assert!(lines.any(|l| l.ends_with(want)), "{want:?} missing from:\n{text}");
    }
    assert_eq!(out.status.code(), Some(0));
}

/// A running guest server, stopped (`SIGTERM`) and reaped when dropped.
struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        // SAFETY: [ffi] signalling the child this test started.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        let start = Instant::now();
        while self.0.try_wait().ok().flatten().is_none() {
            if start.elapsed() > Duration::from_secs(5) {
                let _ = self.0.kill();
                let _ = self.0.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// One HTTP/1.0 request to `127.0.0.1:port`: the status line and the body.
fn http(port: u16, method: &str, path: &str, body: &str) -> (String, Vec<u8>) {
    use std::io::{Read, Write};
    let fail = |what: &str, e: std::io::Error| -> ! { panic!("{method} {path}: {what}: {e}") };
    let mut s =
        std::net::TcpStream::connect(("127.0.0.1", port)).unwrap_or_else(|e| fail("connecting", e));
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let length =
        if body.is_empty() { String::new() } else { format!("Content-Length: {}\r\n", body.len()) };
    write!(s, "{method} {path} HTTP/1.0\r\nHost: localhost\r\n{length}\r\n{body}")
        .unwrap_or_else(|e| fail("sending", e));
    let mut reply = Vec::new();
    s.read_to_end(&mut reply).unwrap_or_else(|e| fail("reading the reply", e));
    let split = reply.windows(4).position(|w| w == b"\r\n\r\n").expect("no end of headers");
    let head = String::from_utf8_lossy(&reply[..split]).into_owned();
    let status = head.lines().next().unwrap_or("").to_string();
    (status, reply[split + 4..].to_vec())
}

/// Debian's lighttpd: it serves a page, a large file
/// (through `sendfile`), a directory listing from a loaded module and a
/// 404, to clients at once from one `epoll` loop; and through `mod_cgi`
/// runs a bash script per request (fork, exec and pipes) that keeps its
/// state in an SQLite database.
#[test]
fn debian_lighttpd_serves_files_and_cgi() {
    let _workload = workload();
    let root = ProgramRoot::new("lighttpd", &["etc", "usr/lib/lighttpd", "srv/www/sub"]);
    std::fs::copy(debian_bin("lighttpd"), root.path("bin/lighttpd")).unwrap();
    std::fs::copy(debian_bin("sqlite3"), root.path("bin/sqlite3")).unwrap();
    for module in ["mod_cgi.so", "mod_dirlisting.so"] {
        std::fs::copy(
            repo().join("guests/debian/lighttpd").join(module),
            root.path("usr/lib/lighttpd").join(module),
        )
        .unwrap();
    }
    std::fs::write(root.path("srv/www/index.html"), "hello from lighttpd\n").unwrap();
    let big: String = (1..=50_000).map(|i| format!("{i}\n")).collect();
    std::fs::write(root.path("srv/www/big.txt"), &big).unwrap();
    std::fs::write(root.path("srv/www/sub/a.txt"), "a\n").unwrap();
    std::fs::write(
        root.path("srv/www/count.sh"),
        r#"echo "Content-Type: text/plain"
echo
if [ "$REQUEST_METHOD" = POST ]; then
    read -r -n "$CONTENT_LENGTH" body
    sqlite3 /tmp/db "insert into hits(who) values ('$body')"
fi
echo "$REQUEST_METHOD $QUERY_STRING: $(sqlite3 /tmp/db 'select group_concat(who) from hits')"
"#,
    )
    .unwrap();
    let mut init = root.command("/bin/sqlite3");
    init.args(["/tmp/db", "create table hits(who text); insert into hits values ('init')"]);
    assert_eq!(run_bounded(init).status.code(), Some(0));

    // A port free a moment ago, which another test can take before lighttpd
    // binds it: then lighttpd ends, and another is tried.
    let log_path = root.path("tmp/error.log");
    let mut started = None;
    for _ in 0..5 {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        std::fs::write(
            root.path("etc/lighttpd.conf"),
            format!(
                r#"server.document-root = "/srv/www"
server.bind = "127.0.0.1"
server.port = {port}
server.modules = ("mod_dirlisting", "mod_cgi")
server.upload-dirs = ("/tmp")
server.errorlog = "/tmp/error.log"
index-file.names = ("index.html")
dir-listing.activate = "enable"
cgi.assign = (".sh" => "/bin/bash")
mimetype.assign = (".html" => "text/html", ".txt" => "text/plain")
"#
            ),
        )
        .unwrap();
        let _ = std::fs::remove_file(&log_path);
        // Its failed calls on standard error, for a start that fails.
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--strace=failures")
            .arg("--root")
            .arg(&root.0)
            .arg(root.path("bin/lighttpd"))
            .args(["-D", "-f", "/etc/lighttpd.conf", "-m", "/usr/lib/lighttpd"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/tmp")
            .stdin(Stdio::null());
        let mut server =
            Server(cmd.stdout(Stdio::null()).stderr(Stdio::piped()).spawn_alone().unwrap());
        let start = Instant::now();
        // Listening once its log says it started (a connection could reach
        // whoever else holds the port).
        let ended = loop {
            if std::fs::read_to_string(&log_path).is_ok_and(|l| l.contains("server started")) {
                break None;
            }
            if let Some(status) = server.0.try_wait().unwrap() {
                break Some(status);
            }
            assert!(start.elapsed() < Duration::from_secs(20), "lighttpd never listened");
            std::thread::sleep(Duration::from_millis(50));
        };
        let Some(status) = ended else {
            started = Some((server, port));
            break;
        };
        let mut err = String::new();
        if let Some(mut e) = server.0.stderr.take() {
            let _ = std::io::Read::read_to_string(&mut e, &mut err);
        }
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        assert!(
            log.contains("Address already in use") || err.contains("Address already in use"),
            "lighttpd ended ({status}) before it listened:\n{err}\n{log}"
        );
    }
    let (server, port) = started.expect("a free port for lighttpd");
    // On a failure, lighttpd's own account of it.
    let result = std::panic::catch_unwind(|| lighttpd_requests(port, &big));
    if let Err(e) = result {
        let mut server = server;
        let pipe = server.0.stderr.take();
        drop(server);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut err = String::new();
            if let Some(mut p) = pipe {
                let mut buf = [0u8; 65536];
                while let Ok(n) = std::io::Read::read(&mut p, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    err.push_str(&String::from_utf8_lossy(&buf[..n]));
                    let _ = tx.send(err.clone());
                }
            }
        });
        let mut err = String::new();
        while let Ok(e) = rx.recv_timeout(Duration::from_secs(2)) {
            err = e;
        }
        let lines: Vec<&str> = err.lines().collect();
        eprintln!("--- fwe stderr tail:\n{}", lines[lines.len().saturating_sub(120)..].join("\n"));
        eprintln!(
            "--- lighttpd's error log:\n{}",
            std::fs::read_to_string(&log_path).unwrap_or_default()
        );
        std::panic::resume_unwind(e);
    }
    drop(server);
    let log = std::fs::read_to_string(&log_path).unwrap();
    assert!(log.contains("server started") && log.contains("server stopped"), "{log}");
}

/// The requests `debian_lighttpd_serves_files_and_cgi` makes of the server
/// on `port`, which serves `big` as `/big.txt`.
fn lighttpd_requests(port: u16, big: &str) {
    assert_eq!(
        http(port, "GET", "/", ""),
        ("HTTP/1.0 200 OK".into(), b"hello from lighttpd\n".to_vec())
    );
    let (status, body) = http(port, "GET", "/big.txt", "");
    assert_eq!(status, "HTTP/1.0 200 OK");
    assert!(body == big.as_bytes(), "big.txt came back as {} bytes", body.len());
    let (status, body) = http(port, "GET", "/sub/", "");
    assert_eq!(status, "HTTP/1.0 200 OK");
    let listing = String::from_utf8_lossy(&body);
    assert!(listing.contains("Index of /sub/") && listing.contains("a.txt"), "{listing}");
    assert_eq!(http(port, "GET", "/missing", "").0, "HTTP/1.0 404 Not Found");
    // Clients at once.
    let clients: Vec<_> =
        (0..8).map(|_| std::thread::spawn(move || http(port, "GET", "/", "").1)).collect();
    for c in clients {
        assert_eq!(c.join().unwrap(), b"hello from lighttpd\n");
    }
    // CGI, with the database behind it.
    assert_eq!(
        http(port, "POST", "/count.sh", "alice"),
        ("HTTP/1.0 200 OK".into(), b"POST : init,alice\n".to_vec())
    );
    assert_eq!(
        http(port, "GET", "/count.sh?x=1", ""),
        ("HTTP/1.0 200 OK".into(), b"GET x=1: init,alice\n".to_vec())
    );
}

#[test]
fn debian_bash_propagates_exit_status() {
    assert_eq!(run_debian("bash", &["-c", "exit 7"], &[]).status.code(), Some(7));
}

#[test]
fn debian_bash_evaluates_arithmetic() {
    let out = run_debian("bash", &["-c", "x=3; y=4; echo $((x*x + y*y))"], &[]);
    assert_eq!(stdout(&out), "25\n");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn debian_bash_runs_a_loop() {
    let out = run_debian("bash", &["-c", "for w in a b c; do echo -n \"$w\"; done; echo"], &[]);
    assert_eq!(stdout(&out), "abc\n");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn asm_hello() {
    for name in ["hello", "hello-pie"] {
        let out = fwe(&asm_guest(name), &[]);
        assert_eq!(stdout(&out), "hello from linux\n", "{name}");
        assert_eq!(out.status.code(), Some(0), "{name}");
    }
}

/// `svc` with an immediate other than 0 is a system call, as Linux takes
/// any (guests/asm/svcimm.S: `svc #0x80`, `svc #1`).
#[test]
fn svc_with_any_immediate_is_a_system_call() {
    for name in ["svcimm", "svcimm-pie"] {
        let out = fwe(&asm_guest(name), &[]);
        assert_eq!(stdout(&out), "svc imm\n", "{name}");
        assert_eq!(out.status.code(), Some(0), "{name}");
    }
}

#[test]
fn asm_exit_status() {
    for name in ["exit42", "exit42-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(42), "{name}");
    }
}

#[test]
fn asm_unknown_syscall_is_enosys() {
    assert_eq!(fwe(&asm_guest("enosys"), &[]).status.code(), Some(0));
}

#[test]
fn asm_registers_preserved() {
    for name in ["regs", "regs-pie"] {
        let code = fwe(&asm_guest(name), &[]).status.code();
        let meaning = match code {
            Some(0) => "preserved",
            Some(2) => "TPIDR_EL0 lost",
            Some(3) => "a general-purpose register lost",
            _ => "crashed",
        };
        assert_eq!(code, Some(0), "{name}: register state: {meaning}");
    }
}

/// x18 across trapped system calls: guest uses of x18 are rewritten to a
/// per-thread slot, whatever the host does to x18.
#[test]
fn asm_x18_survives_syscalls() {
    assert_eq!(fwe(&asm_guest("x18-pie"), &[]).status.code(), Some(0));
}

/// x18 across preemption alone: the rewrite keeps x18 in a slot, which
/// preemption leaves alone.
#[test]
fn asm_x18_survives_preemption() {
    assert_eq!(fwe(&asm_guest("x18spin-pie"), &[]).status.code(), Some(0));
}

/// x18 spilled to memory (a register-based buffer and a stack slot) and
/// reloaded, across preemption: the x18 load/store rewrite, with its
/// sp-offset adjustment.
#[test]
fn asm_x18_survives_memory_spill() {
    assert_eq!(fwe(&asm_guest("x18mem-pie"), &[]).status.code(), Some(0));
}

/// A jump table through x18 (`adr x18`, an added scaled index, `br x18`)
/// reaches each case with `x16` and `x17` as the code left them, and a
/// call through x18 returns: as clang emits one where x18 is free (V8's
/// in Electron, its table's base in `x16`).
#[test]
fn asm_x18_jump_table_reaches_each_case() {
    assert_eq!(fwe(&asm_guest("x18jump-pie"), &[]).status.code(), Some(0));
}

/// x18 through the wider data-processing classes (extract, conditional select,
/// multiply-add, divide), across preemption.
#[test]
fn asm_x18_survives_data_processing() {
    assert_eq!(fwe(&asm_guest("x18dp-pie"), &[]).status.code(), Some(0));
}

/// x18 through the remaining load/store addressing modes (unscaled, register
/// offset, pre/post-index, and load/store pair including an sp base), across
/// preemption.
#[test]
fn asm_x18_survives_load_store_addressing() {
    assert_eq!(fwe(&asm_guest("x18ldst-pie"), &[]).status.code(), Some(0));
}

/// HotSpot's register saves and restores with x18 in a pair off sp (`stp
/// x18, xzr, [sp, #128]`, `ldp x18, x19, [sp], #96`) keep every register,
/// across preemption and system calls.
#[test]
fn asm_x18_pairs_off_sp_keep_every_register() {
    let code = fwe(&asm_guest("x18pair-pie"), &[]).status.code();
    assert_eq!(code, Some(0), "register {} lost", code.unwrap_or(0) - 1);
}

/// A load through x18 that faults, as a JIT's implicit null check does: its
/// handler sees the fault at the load, with every register and sp as they
/// were, and skips it.
#[test]
fn asm_x18_fault_is_seen_at_its_instruction() {
    let code = fwe(&asm_guest("x18fault-pie"), &[]).status.code();
    assert_eq!(code, Some(0), "exit {code:?}: 1 + a register, 40 pc, 41 sp, 42 no handler");
}

/// x18 read by compare/test branches (cbz/cbnz/tbz/tbnz), across preemption:
/// the branch stub tests the preserved value rather than the hardware x18.
#[test]
fn asm_x18_survives_compare_branches() {
    assert_eq!(fwe(&asm_guest("x18br-pie"), &[]).status.code(), Some(0));
}

/// x18 moved to/from floating-point registers (fmov, scvtf, fcvtzs), across
/// preemption: the form a compiled SIMD scan loop uses.
#[test]
fn asm_x18_survives_fp_moves() {
    assert_eq!(fwe(&asm_guest("x18fp-pie"), &[]).status.code(), Some(0));
}

/// x18 as a PC-relative destination (`adr`) and an indirect-branch target
/// (`blr`/`br`), across preemption.
#[test]
fn asm_x18_pc_relative_and_indirect() {
    assert_eq!(fwe(&asm_guest("x18pc-pie"), &[]).status.code(), Some(0));
}

/// x18 across a signal handler: the handler sees the guest's x18 (which lives
/// in the per-thread slot, not the hardware register) in `uc_mcontext.regs[18]`
/// and the resume pc in `uc_mcontext.pc`, at the arm64 frame offsets; it
/// clobbers x18, and `rt_sigreturn` restores it.
#[test]
fn asm_x18_across_signal_handler() {
    assert_eq!(fwe(&asm_guest("x18sig-pie"), &[]).status.code(), Some(0));
}

/// x18 through the rarer forms (guests/asm/x18rare.S): the thread pointer
/// and system registers, pointer authentication, `casp`, exclusive and
/// atomic accesses on sp, writeback onto sp, and sp written from x18. The
/// exit status names the first check that failed.
#[test]
fn asm_x18_survives_the_rarer_forms() {
    for name in ["x18rare", "x18rare-pie"] {
        let out = fwe(&asm_guest(name), &[]);
        assert_eq!(out.status.code(), Some(0), "{name}");
        // Every x18 use rewritten.
        let err = String::from_utf8_lossy(&out.stderr);
        let prepared: Vec<&str> = err.lines().filter(|l| l.contains("x18 uses left")).collect();
        assert!(!prepared.is_empty(), "{err}");
        assert!(prepared.iter().all(|l| l.contains(" 0 x18 uses left")), "{prepared:?}");
    }
}

/// A word among the code that reads as an `x18` instruction but that no
/// unwind entry covers is data, left alone, in a binary with section
/// headers and in one without (whose unwind table is found through
/// `PT_GNU_EH_FRAME`).
#[test]
fn x18_lookalike_data_is_kept_without_section_headers() {
    let bin = build_asm("x18data", &["-static", "--eh-frame-hdr", IMAGE_BASE]);
    let mut data = std::fs::read(&bin).unwrap();
    // e_shoff, e_shnum and e_shstrndx: no section headers.
    data[0x28..0x30].fill(0);
    data[0x3c..0x40].fill(0);
    let stripped = bin.with_file_name("x18data-noshdr");
    std::fs::write(&stripped, &data).unwrap();
    std::fs::set_permissions(&stripped, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .unwrap();
    for program in [&bin, &stripped] {
        assert_eq!(fwe(program, &[]).status.code(), Some(0), "{}", program.display());
    }
}

/// x18 in code the unwind table does not describe, in a program whose
/// table describes little (as musl's describes only its assembly): code all
/// the same, rewritten, across preemption (guests/asm/x18partial.S).
#[test]
fn x18_in_code_a_sparse_unwind_table_leaves_out_is_rewritten() {
    for name in ["x18partial", "x18partial-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// sp written from x18 while a fast timer's signals arrive: a signal in the
/// last instructions of its stub finishes them before its frame is written
/// (guests/asm/x18spsig.S).
#[test]
fn asm_x18_sp_stub_survives_signals() {
    // Untraced: two trace lines a signal, every 50 us, can take a slow
    // runner longer than the timer's interval, and the loop never ends.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg(asm_guest("x18spsig-pie"));
    let out = run_vm_bounded(cmd);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
}

/// x18 stored and loaded through another register while sp is 8 bytes off
/// alignment (pixman's NEON functions), a thread-pointer write and a
/// faulting store of x18 there, with a fast timer's signals landing
/// throughout (guests/asm/x18spalign.S).
#[test]
fn asm_x18_used_while_sp_is_off_alignment() {
    // Untraced, as the timer's signals come too often for a trace.
    for name in ["x18spalign", "x18spalign-pie"] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg(asm_guest(name));
        let out = run_vm_bounded(cmd);
        assert_eq!(out.status.code(), Some(0), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

/// An sp off alignment: the program's own store through it is a SIGBUS
/// (BUS_ADRALN) at sp, as on Linux, and code made at run time runs with
/// it (guests/asm/spalign.S).
#[test]
fn asm_sp_off_alignment() {
    for name in ["spalign", "spalign-pie"] {
        let out = fwe(&asm_guest(name), &[]);
        assert_eq!(out.status.code(), Some(0), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

/// [`asm_sp_off_alignment`] in the VM: the SIGBUS at sp (the hardware's
/// fault address is unknown for sp), and code made at run time run there.
/// The stand-in has no sp alignment checks (nor has QEMU, under it): there
/// the store goes through and the guest says so (1).
#[test]
fn hv_sp_off_alignment() {
    let Some(out) = fwe_hv(&asm_guest("spalign-low"), &[]) else { return };
    let want = if matches!(hv_mode(), Some(HvMode::Standin)) { 1 } else { 0 };
    assert_eq!(out.status.code(), Some(want), "{}", String::from_utf8_lossy(&out.stderr));
}

/// A program linked past the VM's address space (1 TiB, as far as its
/// tables reach) is refused, saying so, under `--vm`.
#[test]
fn hv_a_program_past_the_vms_address_space_is_refused() {
    let Some(mut cmd) = hv_command() else { return };
    cmd.arg("--vm").arg(asm_guest("hello"));
    let out = run_hv(cmd, "hello --vm");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(126), "{err}");
    assert!(err.contains("past the VM's address space"), "{err}");
}

/// A thread blocked in `read` on a pipe does not hold the kernel lock, or the
/// thread that writes to the pipe could never make its own system call.
#[test]
fn blocking_read_does_not_stall_writer_thread() {
    for name in ["pipethread", "pipethread-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// TPIDR_EL0 (the Linux thread pointer) across trapped system calls.
#[test]
fn asm_tpidr_survives_syscalls() {
    for name in ["tpidr", "tpidr-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

#[test]
fn rust_hello() {
    let out = fwe(&rust_guest("hello"), &[]);
    assert_eq!(stdout(&out), "hello from rust on linux\n");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn rust_args_env_and_exit_status() {
    let out = fwe(&rust_guest("args"), &["one", "two words", "exit=7"]);
    let expected = format!(
        "arg[0]={}\narg[1]=one\narg[2]=two words\narg[3]=exit=7\nFWE_GUEST_VAR=from-host\n",
        rust_guest("args").display()
    );
    assert_eq!(stdout(&out), expected);
    assert_eq!(out.status.code(), Some(7));
}

/// A program starts in the directory fwe was started in (in the root's
/// terms under `--root`), so a relative path, the program's own among
/// them, means what it does on the host.
#[test]
fn a_program_starts_in_the_directory_fwe_was_started_in() {
    let dir = rust_guest("args").parent().unwrap().to_path_buf();
    let run = |root: Option<&Path>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        if let Some(r) = root {
            cmd.arg("--root").arg(r);
        }
        cmd.arg("./args").arg("cwd").current_dir(&dir);
        stdout(&run_bounded(cmd))
    };
    let host = std::fs::canonicalize(&dir).unwrap();
    assert!(run(None).contains(&format!("cwd={}\n./args found: true\n", host.display())));
    // Under a root holding it: the same directory, from the root.
    let root = host.ancestors().nth(2).unwrap();
    let inside = Path::new("/").join(host.strip_prefix(root).unwrap());
    assert!(run(Some(root)).contains(&format!("cwd={}\n./args found: true\n", inside.display())));
}

/// A compiled Rust/musl binary using the heap, sleep, the clock and a large
/// allocation. Its code uses x18 as a scratch register throughout, which
/// the x18 rewrite keeps across preemption and faults.
#[test]
fn rust_runtime_services() {
    let out = fwe(&rust_guest("sysinfo"), &[]);
    assert_eq!(
        stdout(&out),
        "heap ok: 10000 entries, 314616 bytes\nsleep ok: true\nclock ok: true\nlarge allocation ok: true\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// Without the hypervisor entitlement (the plain test build is unsigned), a
/// program linked below 4 GiB is refused with an explanation.
#[test]
fn low_link_address_needs_the_hypervisor() {
    let out = fwe(&asm_guest("hello-low"), &[]);
    assert_eq!(out.status.code(), Some(126));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("below 4 GiB") && err.contains("entitlement"), "{err}");
}

#[test]
fn rejects_non_elf() {
    let this_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/guests.rs");
    let out = Command::new(env!("CARGO_BIN_EXE_fwe")).arg(this_file).output_alone().unwrap();
    assert_eq!(out.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not an ELF file"));
}

/// FP/SIMD state across a signal handler: the frame carries an
/// `fpsimd_context` record with the interrupted registers and FPCR, and what
/// the handler does to them is undone by `rt_sigreturn`.
#[test]
fn fp_state_survives_a_signal_handler() {
    for name in ["fpsig", "fpsig-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// Run one scenario of the `signals` guest and return what it printed.
fn signals(scenario: &str) -> String {
    let out = fwe(&rust_guest("signals"), &[scenario]);
    assert_eq!(out.status.code(), Some(0), "{scenario}: {out:?}");
    stdout(&out)
}

/// `kill` reaches another process: a parent kills a child blocked in
/// `pause`, and `wait4` reports the signal.
#[test]
fn kill_reaches_another_process() {
    assert_eq!(signals("kill-child"), "killed by 15\n");
}

/// A flood of signals, from other processes and between the guest's own
/// threads (as Go's runtime preempts them), while those threads make
/// system calls: fwe's handlers do not nest without bound on the signal
/// stack (one that interrupts fwe's own code only records the signal).
#[test]
fn signal_flood_during_system_calls() {
    // What it checks is that the storm is survived, not how fast: on a
    // small machine running other tests beside it, it takes a while.
    let out = fwe_within(&rust_guest("signals"), &["storm"], Duration::from_secs(60));
    assert_eq!(out.status.code(), Some(0), "storm: {out:?}");
    assert_eq!(stdout(&out), "survived: true calls: true\n");
}

/// A signal from another process reaches a guest handler (through the host),
/// with the sender's pid in `siginfo`, and wakes `sigsuspend`.
#[test]
fn signal_from_child_reaches_parent_handler() {
    assert_eq!(signals("notify-parent"), "SIGUSR1 from child: true\nexited 0\n");
}

/// A signal the guest blocks stays pending with its sender, as on Linux,
/// though macOS forgets the sender of a signal it holds blocked: taken by a
/// handler and by `sigtimedwait` after the sender has exited.
#[test]
fn blocked_signal_keeps_its_sender() {
    assert_eq!(signals("notify-parent-blocked"), "SIGUSR1 from child: true\nexited 0\n");
    assert_eq!(signals("sigwait-from-child"), "took 12 from child: true\nexited 0\n");
}

/// Signals the guest blocks, routed as Linux routes them: one sent with
/// `tgkill` waits for its thread, which blocks it, though another thread
/// accepts it; one with a default action that ends the process stays
/// pending while every thread blocks it; and a stop reports its signal.
#[test]
fn blocked_signals_routed_as_on_linux() {
    assert_eq!(
        signals("tgkill-blocked"),
        "held for the blocking thread: true, then handled on it: true\n"
    );
    assert_eq!(signals("default-blocked"), "still running, pending: true\n");
    assert_eq!(signals("stop-tstp"), "stopped: true, by 20\nkilled by 9\n");
}

/// A child's exit raises `SIGCHLD` in the parent, carrying the child's pid
/// and exit status — also when the signal waited blocked until after the
/// child was gone, which macOS reports with an empty `siginfo`.
#[test]
fn sigchld_reaches_handler_with_status() {
    for scenario in ["sigchld", "sigchld-late"] {
        assert_eq!(
            signals(scenario),
            "SIGCHLD from child: true, status 3\nexited 3\n",
            "{scenario}"
        );
    }
}

/// A timer signal interrupts a blocking `read`: with `SA_RESTART` the read
/// resumes and returns the data that arrives later; without it, `EINTR`.
#[test]
fn interrupted_read_restarts_only_with_sa_restart() {
    assert_eq!(signals("restart"), "read: 1 byte, handler ran 1 time(s)\n");
    assert_eq!(signals("no-restart"), "read: errno 4, handler ran 1 time(s)\n");
}

/// `pause` (a `ppoll` with no descriptors) returns `EINTR` once a handler
/// ran, here for an `ITIMER_REAL` timer.
#[test]
fn pause_returns_after_timer_handler() {
    assert_eq!(signals("pause"), "pause: -1 errno 4, handler ran: true\n");
}

/// Signal masks are per thread: a signal sent to the process is handled on
/// the thread that does not block it.
#[test]
fn process_signal_goes_to_unblocked_thread() {
    assert_eq!(signals("thread-mask"), "handled on the unblocked thread: true\n");
}

/// A process signal sent while every thread blocks it reaches the thread
/// that unblocks it first, not the main thread, which never does.
#[test]
fn signal_blocked_everywhere_goes_to_the_thread_that_unblocks_it() {
    assert_eq!(signals("parked"), "parked signal handled on the unblocked thread: true\n");
}

/// `tgkill` aims at one thread and interrupts its blocking call, both for a
/// signal the host has and for a real-time one it does not.
#[test]
fn tgkill_interrupts_one_thread() {
    assert_eq!(
        signals("tgkill"),
        "signal 12: reader EINTR, handled on it: true\nsignal 40: reader EINTR, handled on it: true\n"
    );
}

/// A signal sent to a thread making system calls back to back is taken as
/// the call it lands in ends, also when it lands as the call returns
/// through the gate: none is left pending until the thread's next call.
#[test]
fn signals_landing_as_calls_end_are_taken() {
    assert_eq!(signals("busy-calls"), "left pending: 0\n");
}

/// A signal handler returns in a program that replaced another in the same
/// process: the way back from it is still there.
#[test]
fn handlers_return_after_exec() {
    assert_eq!(signals("exec-then-handler"), "handled after exec: 3\n");
}

/// A real-time signal (no host equivalent) sent to the process itself.
#[test]
fn realtime_signal_to_self() {
    assert_eq!(signals("rt-self"), "handled: 1, signal 40\n");
}

/// `SIGSEGV`, `SIGFPE` and `SIGTRAP` that a process sends itself reach its
/// handlers (the host cannot tell them from faults, so they are emulated),
/// and an ignored `SIGTRAP` is ignored.
#[test]
fn sent_fault_signals_reach_handlers() {
    assert_eq!(
        signals("raise-faults"),
        "signal 11: handled 1\nsignal 8: handled 1\nsignal 5: handled 1\nignored SIGTRAP: still running\n"
    );
}

/// The fault signals (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGTRAP`)
/// another process sends reach the handlers of the one they are sent to,
/// with their sender, though the host cannot tell them from faults
/// (guests/c/faultsfrom.c), with either C library.
#[test]
fn fault_signals_from_another_process_reach_handlers() {
    for libc in [Libc::Glibc, Libc::Musl] {
        c_guest_prints_on(libc, "faultsfrom", &[], FAULTS_FROM_OTHER);
    }
}

/// A signal that comes while fwe emulates an `mrs` macOS traps, at an
/// instruction naming `x18`, is delivered with the program's registers,
/// not those of fwe's stub for the instruction: its handler's system call
/// leaves the interrupted code's registers as they were
/// (guests/c/mrsx18.c), with either C library.
#[test]
fn a_signal_at_an_emulated_read_of_x18_keeps_the_registers() {
    for libc in [Libc::Glibc, Libc::Musl] {
        c_guest_prints_on(libc, "mrsx18", &["3000"], "signals handled: yes\nreads left wrong: 0\n");
    }
}

/// A fault that ends its process is reported in the trace file
/// (`--strace=failures`), with why no handler took it, whatever the
/// process's standard error leads to, and in the kernel log as Linux's
/// arm64 kernel logs it, which the program reads (guests/c/faultdies.c).
#[test]
fn a_fatal_fault_is_reported_in_the_trace_file() {
    use std::os::unix::process::ExitStatusExt;
    let prog = build_c_dynamic("faultdies", Libc::Musl, true);
    let root = libc_rootfs(Libc::Musl, "faultdies");
    let trace = root.with_extension("trace");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace=failures").arg(format!("--strace-file={}", trace.display()));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    let report = std::fs::read_to_string(&trace).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_file(&trace);
    assert_eq!(out.status.signal(), Some(libc::SIGSEGV), "{report}");
    assert_eq!(stdout(&out), "child's fault logged: yes\n", "{report}");
    let fault = report.lines().find(|l| l.contains("] [fwe] guest fault: signal 11 at pc"));
    assert!(fault.is_some_and(|l| l.contains("address 0x8")), "{report}");
    assert!(report.contains("[fwe] not delivered: signal 11, handler 0x0 flags 0x0"), "{report}");
}

/// A process sharing its address space (`CLONE_VM`) sees a page another
/// replaces with `MAP_FIXED` before the change or after it, never nothing:
/// no fault, no `EFAULT` from a call given it; a `MAP_FIXED_NOREPLACE`
/// over it fails, changing nothing (guests/c/sharedremap.c).
#[test]
fn a_shared_address_space_changes_without_a_hole() {
    c_guest_prints_on(
        Libc::Musl,
        "sharedremap",
        &[],
        "replaced: 3000, refused: 3000\nchild read: yes, ended: 0\nfaults: 0, EFAULT: 0\n",
    );
}

/// What a process's address space holds as it comes to share it
/// (`CLONE_VM`): a futex wait begun before, keyed by the process then, is
/// woken by the partner after; a memfd's private mapping, mapped before or
/// after, holds what the partner reads into it, seen by both, the file
/// unchanged (guests/c/groupformed.c).
#[test]
fn an_address_space_keeps_its_waits_and_views_as_it_is_shared() {
    c_guest_prints_on(
        Libc::Musl,
        "groupformed",
        &[],
        "a waiter from before the clone, woken by the partner: yes\n\
         read into a memfd's private mapping before the clone: partner ok, seen: yes, \
         the file unchanged: yes\n\
         read into a memfd's private mapping after the clone: partner ok, seen: yes, \
         the file unchanged: yes\n",
    );
}

/// A tracer attaching to a child in a job-control stop sees the stop:
/// `PTRACE_ATTACH`'s as its SIGSTOP's, `PTRACE_SEIZE`'s as a group-stop
/// (`PTRACE_EVENT_STOP`), and no continue is reported to the parent, as
/// on Linux (guests/c/stopseize.c).
#[test]
fn a_tracer_sees_a_stopped_child_stop_for_it() {
    c_guest_prints_on(
        Libc::Musl,
        "stopseize",
        &[],
        "attach: stopped 1, signal 19, event 0, a continue reported: no\n\
         seize: stopped 1, signal 19, event 128, a continue reported: no\n",
    );
}

/// guests/c/faultsfrom.c's output, as on Linux.
const FAULTS_FROM_OTHER: &str = "signal 11: handled 11, from its sender: yes\n\
     signal 7: handled 7, from its sender: yes\n\
     signal 4: handled 4, from its sender: yes\n\
     signal 8: handled 8, from its sender: yes\n\
     signal 5: handled 5, from its sender: yes\n\
     the child: killed by 9\n";

/// A real-time signal sent to the process wakes the thread that waits for
/// it.
#[test]
fn realtime_signal_reaches_waiting_thread() {
    assert_eq!(signals("rt-to-waiter"), "waiter took 40\n");
}

/// A signal a signalfd reads gets there even when the host hands it to a
/// thread blocked on a futex rather than to the reader.
#[test]
fn signalfd_gets_signal_landing_on_futex_waiter() {
    assert_eq!(signals("signalfd-join"), "reader got 128 bytes for signal 10\n");
}

/// A SIGTRAP from another process reaches one busy making system calls,
/// whose own traps are SIGTRAPs too (which the host would merge it with).
#[test]
fn sigtrap_from_another_process_is_not_lost() {
    assert_eq!(signals("trap-from-other"), "SIGTRAP from another process: lost 0 of 100\n");
}

/// `ppoll` waits under the mask it is given, so a signal blocked outside it
/// interrupts it and runs the handler.
#[test]
fn ppoll_applies_its_signal_mask() {
    assert_eq!(signals("ppoll-mask"), "ppoll -1 errno 4, handled 1\n");
}

/// The alternate signal stack's modes as Linux takes them: `SS_ONSTACK`
/// and `SS_DISABLE` accepted, and `SS_AUTODISARM` disabling the stack
/// while a handler runs on it.
#[test]
fn the_alternate_stack_takes_linuxs_modes() {
    assert_eq!(
        signals("altstack"),
        "onstack 0, disable 0 disabled true, autodisarm 0: \
         handled true, on it true, disarmed in it true, restored true\n"
    );
}

/// With the default disposition, writing to a pipe without a reader kills
/// the writer with `SIGPIPE`, as on Linux.
#[test]
fn sigpipe_kills_writer_by_default() {
    use std::os::unix::process::ExitStatusExt;
    let out = fwe(&rust_guest("signals"), &["sigpipe"]);
    assert_eq!(out.status.signal(), Some(libc::SIGPIPE), "{out:?}");
    assert_eq!(stdout(&out), "");
}

/// A signal ignored by whoever started fwe stays ignored in the guest, as an
/// ignored disposition survives a Linux `execve` (`nohup`, background jobs).
#[test]
fn ignored_signals_are_inherited() {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg(rust_guest("signals")).arg("inherited");
    // SAFETY: [ffi] only async-signal-safe calls between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_IGN);
            libc::signal(libc::SIGHUP, libc::SIG_DFL);
            Ok(())
        });
    }
    let out = run_bounded(cmd);
    assert_eq!(stdout(&out), "signal 1: default\nsignal 2: ignored\n", "{out:?}");
}

/// `sigtimedwait` takes a blocked pending signal without running a handler,
/// then times out with `EAGAIN`.
#[test]
fn sigtimedwait_takes_pending_then_times_out() {
    assert_eq!(signals("sigtimedwait"), "took 12, code 0\nthen -1 errno EAGAIN\n");
}

/// `std::process::Command` spawns through musl's `posix_spawn`, a
/// `CLONE_VM | CLONE_VFORK` clone that execs the same fixed-address binary:
/// it needs the vfork form of `clone` and an `execve` that discards the old
/// address space. Both with piped and with inherited standard I/O.
#[test]
fn command_spawns_a_child_program() {
    assert_eq!(
        signals("spawn"),
        "child said: hello from the spawned child\nchild exit status: 0\n"
    );
    assert_eq!(signals("spawn-status"), "hello from the spawned child\nchild exit status: 0\n");
}

/// `vfork` then `execve` in the child, and `execve` of the running binary
/// itself: the new image is loaded where the old one was.
#[test]
fn exec_replaces_the_address_space() {
    assert_eq!(signals("vfork-exec"), "hello from the spawned child\nexited 0\n");
    // Threads that vfork at once: none waits for another's child.
    assert_eq!(signals("vfork-concurrent"), "each vfork returned once its child exec'd: true\n");
    // A vfork child that forks and exits: the grandchild holds nothing
    // the vfork waits on.
    assert_eq!(
        signals("vfork-fork-exit"),
        "vfork child exited: exited 0\nthe vfork returned at its child's exit: true\n"
    );
    assert_eq!(signals("exec-self"), "hello from the spawned child\n");
}

/// Writable and executable memory, as JIT compilers use it (macOS never maps
/// memory so): code written there runs, runs again after being rewritten in
/// place, and can make system calls; `mrs ctr_el0`, which macOS traps at
/// EL0, reads a cache type.
#[test]
fn jit_code_runs_from_writable_executable_memory() {
    assert_eq!(signals("jit"), JIT);
}

/// What the `jit` scenario prints.
const JIT: &str = "jit: 42 7, getpid matches: true\nctr_el0 has cache lines: true\n";

/// `fork` from a process with a second thread running: the child has just
/// the forking thread and runs normally.
#[test]
fn fork_from_a_threaded_process() {
    assert_eq!(signals("threaded-fork"), "child of a threaded parent\nexited 5\n");
}

/// A fork child reading a pipe sees its end once the parent closes its
/// write end.
#[test]
fn fork_child_sees_the_end_of_a_pipe() {
    assert_eq!(signals("fork-pipe"), "child read 5 bytes, then the end\nexited 0\n");
}

/// A fork while another thread writes sees one instant of the process: the
/// threads running guest code are stopped while the host fork copies memory.
#[test]
fn fork_sees_one_instant_of_a_threaded_process() {
    assert_eq!(signals("fork-snapshot"), "consistent snapshots: 8 of 8\n");
}

/// What a vfork child writes the parent sees: glibc's `posix_spawn` reports
/// a failed exec through the memory it shares with its child (so it returns
/// `ENOENT`), and a plain `vfork` child's writes to a global and to the
/// parent's stack are there once it exits.
#[test]
fn vfork_child_shares_memory() {
    let prog = build_c_dynamic("dynspawn", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "glibc-spawn");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    eprintln!("--- dynspawn stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(stdout(&out), VFORK_SHARES);
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// What `dynspawn` prints when the vfork child shares memory.
const VFORK_SHARES: &str =
    "posix_spawn of a missing program: 2\nvfork child's writes seen: 42 7, status 0\n";

/// A fork child sees the parent's memory as it was at the fork, and neither
/// side sees the other's later private writes; shared memory stays shared.
/// It can use the `epoll` and `timerfd` descriptors it inherited, which on
/// macOS are kqueues that a child does not inherit and fwe rebuilds.
#[test]
fn fork_copies_memory_and_keeps_descriptors() {
    assert_eq!(
        signals("fork-cow"),
        "child sees the fork-time memory: true\nparent's later writes unseen: true\n\
         child's writes unseen: true\nshared memory shared: true\nexited 0\n"
    );
    assert_eq!(
        signals("fork-epoll"),
        "child's epoll: 1 event(s), data 42\nchild's timer fired: true\nexited 0\n"
    );
    assert_eq!(signals("fork-timerfd"), FORK_TIMERFD);
}

/// What `signals fork-timerfd` prints.
const FORK_TIMERFD: &str = "parent read its expiration: true\n\
                            child reads the unread expiration: true\n\
                            child finds the read one empty: true\nexited 0\n";

/// `clone3` in its fork form, and `execveat` relative to a directory, of the
/// open file itself, and refusing a symbolic link under
/// `AT_SYMLINK_NOFOLLOW`.
#[test]
fn clone3_fork_and_execveat() {
    assert_eq!(signals("clone3-fork"), "clone3 child\nexited 3\n");
    assert_eq!(
        signals("execveat"),
        "hello from the spawned child\nrelative to a directory: exited 0\n\
         hello from the spawned child\nthe open file itself: exited 0\n\
         symlink with AT_SYMLINK_NOFOLLOW: -1, errno 40\nunknown flag: -1, errno 22\n"
    );
}

/// `execve` keeps the virtual credentials (the saved IDs becoming the
/// effective ones), `RLIMIT_NOFILE` and the umask, both when the program is
/// replaced in place and when fwe re-executes itself (another thread alive).
#[test]
fn exec_keeps_credentials_and_limits() {
    let want = "uids [10, 11, 11] gids [20, 21, 21] groups [7] nofile [300, 400] umask 27\n";
    assert_eq!(signals("exec-keeps-ids"), want);
    let out = fwe(&rust_guest("signals"), &["exec-keeps-ids", "threaded"]);
    assert_eq!(stdout(&out), want);
}

/// `waitid` reports an exit and a kill as `siginfo`.
#[test]
fn waitid_reports_exit_and_kill() {
    assert_eq!(
        signals("waitid"),
        "exited: true, status 6, pid matches: true\nkilled: true, signal 9\n"
    );
}

/// `wait4` and `getrusage` report resource usage in Linux units.
#[test]
fn rusage_in_linux_units() {
    assert_eq!(
        signals("rusage"),
        "child used cpu: true\nchild maxrss plausible: true\nown maxrss plausible: true\n"
    );
}

/// Real Debian bash: `kill` on a background job, and a `trap` handler for a
/// signal the shell sends itself.
#[test]
fn debian_bash_kills_a_background_job() {
    let out = run_debian(
        "bash",
        &["-c", "f() { while :; do :; done; }; f & p=$!; kill $p; wait $p; echo status=$?"],
        &[],
    );
    assert_eq!(stdout(&out), "status=143\n");
}

/// Real Debian bash, interactive on a terminal: Ctrl-C ends the program
/// it runs in the foreground (`cat`, waiting for input), the prompt comes
/// back with status 130, and a Ctrl-C at the prompt leaves bash running,
/// as on Linux.
#[test]
fn debian_bash_ctrl_c_ends_the_foreground_program() {
    let root = libc_rootfs(Libc::Glibc, "debian-ctrlc");
    for entry in std::fs::read_dir(repo().join("guests/debian/lib")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), root.join("lib").join(entry.file_name())).unwrap();
    }
    std::fs::create_dir_all(root.join("bin")).unwrap();
    for name in ["bash", "cat"] {
        std::fs::copy(debian_bin(name), root.join("bin").join(name)).unwrap();
    }
    // fwe's trace of every process, shown should the test fail.
    let trace = root.with_extension("trace");
    let _shown = TraceOnFailure(trace.clone());
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace").arg(format!("--strace-file={}", trace.display()));
    cmd.arg("--root").arg(&root).arg(root.join("bin/bash")).args(["--norc", "--noprofile", "-i"]);
    cmd.env_clear()
        .env("LD_LIBRARY_PATH", "/lib")
        .env("HOME", "/")
        .env("PATH", "/bin")
        .env("TERM", "dumb")
        .env("PS1", "prompt> ");
    let mut pty = OnAPty::start(cmd);
    pty.expect("prompt> ");
    pty.type_keys(b"cat\n");
    // `cat`, bash's job in front, sleeps in its read.
    waits_in_a_call(pty.job_in_front(), "cat");
    pty.type_keys(b"\x03");
    pty.expect("prompt> ");
    pty.type_keys(b"echo status=$?\n");
    pty.expect("status=130");
    pty.expect("prompt> ");
    // A line half typed, then Ctrl+C once bash waits for more (it echoed
    // the line and sleeps in its read): one that comes before (the
    // terminal dropping the line before bash read it, or between the echo
    // and the wait) bash takes outside its wait, with no new prompt until
    // the next key, as on Linux, whose readline prompts again only when
    // the interrupt ends the wait.
    pty.type_keys(b"half a line");
    pty.expect("half a line");
    waits_in_a_call(pty.child.id(), "bash");
    pty.type_keys(b"\x03");
    pty.expect("prompt> ");
    pty.type_keys(b"echo still here\n");
    pty.expect("still here\r\n");
    pty.type_keys(b"exit\n");
    let st = pty.ended();
    assert_eq!(st.code(), Some(0), "{}", pty.seen);
    let _ = std::fs::remove_dir_all(&root);
}

/// A Wayland program's window is the Mac's, on fwe's display
/// (`fwe-display`, which fwe starts): the program's toplevel, drawn from
/// a pool of a memfd grown past the first extent of its data in fwe's
/// store, is shown, its contents are the program's, and a key and a close
/// asked through the display's test interface reach the program
/// (guests/c/wlclient.c), which finds the display as a Linux session's
/// program does, by the environment fwe gives it, as root and as another
/// user.
#[test]
fn display_wayland_window_is_the_macs() {
    if !fetched_program_tests("FWE_DISPLAY_TESTS") {
        return;
    }
    let command = display_command;
    // Each C library's client, and one run as another user than root
    // (`nobody`): the display serves every user of the session.
    for (lc, user) in [(Libc::Glibc, None), (Libc::Musl, None), (Libc::Musl, Some("65534"))] {
        let prog = build_c_dynamic("wlclient", lc, true);
        let root = libc_rootfs(lc, "wlclient");
        std::fs::copy(&prog, root.join("wlclient")).unwrap();
        let title = format!("fwe-wl-{}-{lc:?}-{}", std::process::id(), user.unwrap_or("root"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_fwe"))
            .arg("--root")
            .arg(&root)
            .arg(root.join("wlclient"))
            .arg(&title)
            .args(user)
            // (The display's: fwe gives it the guest, `XDG_RUNTIME_DIR`
            // and `WAYLAND_DISPLAY`, as a Linux session does.)
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("WAYLAND_DISPLAY")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let out = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let next = || rx.recv_timeout(Duration::from_secs(30)).unwrap_or_default();
        let drawn = next();
        assert_eq!(drawn, "drawn", "{lc:?}: the client said {drawn:?}");

        // The window, shown at the program's size.
        let deadline = Instant::now() + Duration::from_secs(30);
        let id = loop {
            let windows = command("windows");
            let ours = windows.lines().find(|l| l.ends_with(&format!(" 64x48 shown [] {title}")));
            if let Some(line) = ours {
                break line.split(' ').next().unwrap().to_string();
            }
            assert!(
                Instant::now() < deadline,
                "{lc:?}: no window shown; the display has:\n{windows}"
            );
            std::thread::sleep(Duration::from_millis(100));
        };
        let image = root.join("window.ppm");
        assert_eq!(command(&format!("capture {id} {}", image.display())), "ok\n");
        let ppm = std::fs::read(&image).unwrap();
        let header = b"P6\n64 48\n255\n";
        assert!(ppm.starts_with(header), "{lc:?}: {:?}", &ppm[..ppm.len().min(16)]);
        let pixels = &ppm[header.len()..];
        assert_eq!(pixels.len(), 64 * 48 * 3);
        assert!(
            pixels.chunks(3).all(|p| p == [0x40, 0xc0, 0x20]),
            "{lc:?}: the window shows {:02x?}, not the second buffer's colour",
            &pixels[..3]
        );

        // A key, and the close, reach the program.
        assert_eq!(command(&format!("key {id} 30")), "ok\n");
        assert_eq!((next(), next()), ("key 30 1".to_string(), "key 30 0".to_string()), "{lc:?}");
        assert_eq!(command(&format!("close {id}")), "ok\n");
        assert_eq!(next(), "closed", "{lc:?}");
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{lc:?}: {}", String::from_utf8_lossy(&out.stderr));
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// fwe's display's directory (its sockets and its log), checking that the
/// add-on is built beside fwe.
fn display_dir_of_fwe() -> PathBuf {
    let addon = Path::new(env!("CARGO_BIN_EXE_fwe")).with_file_name("fwe-display");
    assert!(addon.is_file(), "the test needs fwe-display beside fwe: cargo build -p fwe-display");
    let socket = PathBuf::from(<std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(
        fwe_kernel::display::socket().expect("fwe's directory for the user"),
    ));
    socket.parent().unwrap().to_path_buf()
}

/// A command of fwe's display's test interface, and its answer (none if
/// the display does not run).
fn display_command(line: &str) -> String {
    use std::io::{Read, Write};
    let control = display_dir_of_fwe().join("control");
    let mut s = match std::os::unix::net::UnixStream::connect(&control) {
        Ok(s) => s,
        // Said, for a failure's report; no command's answer is this.
        Err(e) => return format!("(no display at {}: {e})", control.display()),
    };
    s.write_all(format!("{line}\n").as_bytes()).unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    answer
}

/// The end of fwe's display's log (what it and the Xwayland it starts
/// said), for a failure's report.
fn display_log() -> String {
    let log = std::fs::read_to_string(display_dir_of_fwe().join("log")).unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();
    let mut said = lines[lines.len().saturating_sub(60)..].join("\n");
    // Xwayland's last calls, where they are traced (FWE_DISPLAY_TRACE).
    let trace = std::fs::read(display_dir_of_fwe().join("xwayland.trace")).unwrap_or_default();
    if !trace.is_empty() {
        // The whole of it with the job's artifacts.
        let _ = std::fs::write(display_dir().join("xwayland.trace"), &trace);
        let trace =
            String::from_utf8_lossy(&trace[trace.len().saturating_sub(64 << 10)..]).into_owned();
        let lines: Vec<&str> = trace.lines().collect();
        said += "\n--- Xwayland's last calls:\n";
        said += &lines[lines.len().saturating_sub(80)..].join("\n");
    }
    // Where Xwayland's threads are, where it is still there: a second's
    // sample of its stacks (fwe's code and the guest's, by address).
    let xwayland = log
        .rsplit("(Xwayland's is ")
        .next()
        .and_then(|rest| rest.split(')').next().and_then(|n| n.parse::<u32>().ok()));
    if let Some(pid) = xwayland.filter(|_| log.contains("(Xwayland's is "))
        && let Ok(out) = Command::new("sample").args([&pid.to_string(), "1"]).output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let graph: Vec<&str> =
            text.lines().skip_while(|l| !l.starts_with("Call graph:")).take(150).collect();
        said += &format!("\n--- Xwayland ({pid}) sampled:\n{}", graph.join("\n"));
    }
    said
}

/// fwe's display's X server: a guest's X client of its own
/// (`guests/c/xwindow.c`) connects to `:0`, which starts the display's
/// Xwayland under fwe (in the userland the display keeps for it,
/// `~/Library/Caches/fwe/xwayland`: here a clone of the display tests'
/// Alpine root); its window is a Mac window, titled as the program titles
/// it and showing its background's colour; a key typed into it and the
/// user's close reach the program. Its `CLIPBOARD` is the Mac's
/// pasteboard (`pbpaste` reads what it copied), and what the Mac's
/// pasteboard holds (`pbcopy`'s) it pastes.
#[test]
fn display_x_window_is_the_macs() {
    if !fetched_program_tests("FWE_DISPLAY_TESTS") {
        return;
    }
    place_xwayland_root();
    let prog = build_c("xwindow", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "xwindow");
    let title = format!("fwe-x-{}", std::process::id());
    let mut child = Command::new(env!("CARGO_BIN_EXE_fwe"))
        .arg("--root")
        .arg(&root)
        .arg(&prog)
        .args([":0", &title])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let out = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let next = |secs| rx.recv_timeout(Duration::from_secs(secs)).unwrap_or_default();
    // Xwayland starts under fwe first.
    let mapped = next(180);
    assert_eq!(
        mapped,
        "mapped",
        "the client said {mapped:?}; the display's log:\n{}",
        display_log()
    );

    let deadline = Instant::now() + Duration::from_secs(60);
    let id = loop {
        let windows = display_command("windows");
        let ours =
            windows.lines().find(|l| l.ends_with(&format!(" 64x48 shown [xwindow] {title}")));
        if let Some(line) = ours {
            break line.split(' ').next().unwrap().to_string();
        }
        assert!(
            Instant::now() < deadline,
            "no window shown; the display has:\n{windows}\nits log:\n{}",
            display_log()
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let image = root.join("window.ppm");
    // The server draws the background as the window is mapped.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        assert_eq!(display_command(&format!("capture {id} {}", image.display())), "ok\n");
        let ppm = std::fs::read(&image).unwrap();
        let header = b"P6\n64 48\n255\n";
        assert!(ppm.starts_with(header), "{:?}", &ppm[..ppm.len().min(16)]);
        let pixels = &ppm[header.len()..];
        if pixels.chunks(3).all(|p| p == [0x40, 0xc0, 0x20]) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the window shows {:02x?}, not its background's colour",
            &pixels[..3]
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    // A key, once the window has the keyboard, and the close: the display
    // holds a key for an X window until X's input focus is on it.
    assert_eq!(display_command(&format!("focus {id}")), "ok\n");
    assert_eq!(display_command(&format!("key {id} 30")), "ok\n");
    assert_eq!((next(30), next(30)), ("key 30 1".to_string(), "key 30 0".to_string()));

    // The program copies (C): the Mac's pasteboard has its text.
    assert_eq!(display_command(&format!("key {id} 46")), "ok\n");
    let said: Vec<String> = (0..3).map(|_| next(30)).collect();
    assert_eq!(said, ["key 46 1", "owned", "key 46 0"]);
    let pasteboard = || {
        let out = Command::new("pbpaste").stdin(Stdio::null()).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while pasteboard() != "copied in an X window" {
        assert!(
            Instant::now() < deadline,
            "the Mac's pasteboard has {:?}; the display's log:\n{}",
            pasteboard(),
            display_log()
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    // The Mac copies, and the program pastes (V) what it copied: once the
    // display has read the pasteboard (as a window of its becoming key
    // does), the program's paste is the Mac's.
    let mut copy = Command::new("pbcopy").stdin(Stdio::piped()).spawn().unwrap();
    {
        use std::io::Write;
        copy.stdin.take().unwrap().write_all(b"copied on the Mac").unwrap();
    }
    assert!(copy.wait().unwrap().success());
    assert_eq!(display_command("pasteboard"), "ok\n");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        assert_eq!(display_command(&format!("key {id} 47")), "ok\n");
        let pasted = loop {
            let line = next(30);
            if line.is_empty() || line.starts_with("pasted") {
                break line;
            }
        };
        if pasted == "pasted copied on the Mac" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the program pasted {pasted:?}; the display's log:\n{}",
            display_log()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    // (The paste's key release, said before or after it.)
    while let Ok(line) = rx.recv_timeout(Duration::from_millis(500)) {
        assert!(line.starts_with("key 47 "), "{line:?}");
    }
    assert_eq!(display_command(&format!("close {id}")), "ok\n");
    assert_eq!(next(30), "closed");
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&root);
}

/// An X client of fwe's (`guests/c/xwindow.c`) on fwe's display, its
/// window titled `title`: what it says, a line at a time, and its window.
struct XWindowClient {
    child: std::process::Child,
    said: std::sync::mpsc::Receiver<String>,
    id: String,
}

impl XWindowClient {
    /// The client started in `root` (with `prog` in it), once its window
    /// is shown.
    fn start(root: &Path, prog: &Path, title: &str) -> XWindowClient {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fwe"))
            .arg("--root")
            .arg(root)
            .arg(prog)
            .args([":0", title])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, said) = std::sync::mpsc::channel();
        let out = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let mut client = XWindowClient { child, said, id: String::new() };
        let mapped = client.next(180);
        assert_eq!(
            mapped,
            "mapped",
            "{title} said {mapped:?}; the display's log:\n{}",
            display_log()
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        client.id = loop {
            let windows = display_command("windows");
            let ours =
                windows.lines().find(|l| l.ends_with(&format!(" 64x48 shown [xwindow] {title}")));
            if let Some(line) = ours {
                break line.split(' ').next().unwrap().to_string();
            }
            assert!(
                Instant::now() < deadline,
                "no window {title} shown; the display has:\n{windows}\nits log:\n{}",
                display_log()
            );
            std::thread::sleep(Duration::from_millis(100));
        };
        client
    }

    /// Its next line, or "" if none comes in `secs` seconds.
    fn next(&self, secs: u64) -> String {
        self.said.recv_timeout(Duration::from_secs(secs)).unwrap_or_default()
    }

    /// Key `code` typed into its window, and what it says of it.
    fn typed(&self, code: u32) -> (String, String) {
        assert_eq!(display_command(&format!("key {} {code}", self.id)), "ok\n");
        (self.next(30), self.next(30))
    }

    /// Its window closed, and it ended.
    fn close(mut self) {
        assert_eq!(display_command(&format!("close {}", self.id)), "ok\n");
        assert_eq!(self.next(30), "closed");
        let status = self.child.wait().unwrap();
        assert!(status.success());
    }
}

/// Keys typed into one X window on fwe's display, then into another, then
/// into the first again reach each in turn: the keyboard's going to a
/// window takes it from the one that had it, whose X input focus goes,
/// so the first asks for it again and its keys are not held for a focus
/// that never comes (`guests/c/xwindow.c`).
#[test]
fn display_keys_reach_each_x_window_typed_into() {
    if !fetched_program_tests("FWE_DISPLAY_TESTS") {
        return;
    }
    place_xwayland_root();
    let prog = build_c("xwindow", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "xkeys");
    let title = |w: &str| format!("fwe-xkeys-{}-{w}", std::process::id());
    let first = XWindowClient::start(&root, &prog, &title("first"));
    let second = XWindowClient::start(&root, &prog, &title("second"));
    let pressed = |code: u32| (format!("key {code} 1"), format!("key {code} 0"));
    assert_eq!(first.typed(30), pressed(30), "first; the display's log:\n{}", display_log());
    assert_eq!(second.typed(31), pressed(31), "second; the display's log:\n{}", display_log());
    assert_eq!(first.typed(32), pressed(32), "first again; the display's log:\n{}", display_log());
    first.close();
    second.close();
    let _ = std::fs::remove_dir_all(&root);
}

/// A trace file of fwe's, printed (its terminal's reads and writes, and
/// its terminal and signal calls) if the test panics, and removed.
struct TraceOnFailure(PathBuf);

impl Drop for TraceOnFailure {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let text = std::fs::read_to_string(&self.0).unwrap_or_default();
            // The terminal's reads and writes (with their bytes), and the
            // calls that wait on it, set it or signal.
            let wanted = [
                "read(0x0,",
                "read(0xff,",
                "write(0x0,",
                "write(0x1,",
                "write(0x2,",
                "write(0xff,",
                "pselect",
                "rt_sig",
                "ioctl",
                "kill",
                "wait",
                "execve",
                "--- SIG",
            ];
            eprintln!("--- fwe's trace ({}):", self.0.display());
            for line in text.lines().filter(|l| wanted.iter().any(|w| l.contains(w))) {
                eprintln!("{line}");
            }
        }
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn debian_bash_runs_trap_handlers() {
    let out = run_debian(
        "bash",
        &[
            "-c",
            "trap 'echo trapped' USR1; kill -USR1 $$; trap 'echo reaped' CHLD; (exit 0); echo end",
        ],
        &[],
    );
    assert_eq!(stdout(&out), "trapped\nreaped\nend\n");
}

/// Run one scenario of the `namespaces` guest in a root filesystem of its
/// own (`/mnt`, `/tmp`, and `/newroot` with `etc/marker` and `proc`) and
/// return its output.
fn namespaces(scenario: &str) -> String {
    let root = std::env::temp_dir().join(format!("fwe-ns-{}-{scenario}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["dev", "mnt", "tmp", "newroot/etc", "newroot/proc", "newroot/oldroot"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::write(root.join("newroot/etc/marker"), "new\n").unwrap();
    std::fs::copy(rust_guest("namespaces"), root.join("namespaces")).unwrap();
    // The reaper's notes (whom it follows, who ended, what it reported)
    // go to a file, shown with the output.
    let trace =
        std::env::temp_dir().join(format!("fwe-ns-{}-{scenario}.trace", std::process::id()));
    let _ = std::fs::remove_file(&trace);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace=failures")
        .arg(format!("--strace-file={}", trace.display()))
        .arg("--root")
        .arg(&root)
        .arg(root.join("namespaces"))
        .arg(scenario);
    let out = run_bounded(cmd);
    eprintln!("--- namespaces {scenario} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    let notes = std::fs::read_to_string(&trace).unwrap_or_default();
    let reaper: Vec<&str> =
        notes.lines().filter(|l| l.contains("reaper") || l.contains("SIGCHLD")).collect();
    eprintln!("--- its reaper's notes:\n{}", reaper.join("\n"));
    let _ = std::fs::remove_file(&trace);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(out.status.code(), Some(0), "{scenario}: {}", stdout(&out));
    stdout(&out)
}

/// A UTS namespace has its own host name; the initial one's is the host's,
/// which the guest cannot change.
#[test]
fn uts_namespace_has_its_own_name() {
    assert_eq!(
        namespaces("uts"),
        "inside: box\nproc: box\nchild exited 0, outside unchanged: true\n\
         outside sethostname: -1 errno 1\n"
    );
}

/// A pid namespace numbers its processes from 1: its init has parent 0,
/// its children are numbered and reaped there, and its parent sees it by
/// a pid of its own. `/proc/<pid>/status` lists a process's pid in each
/// namespace from the reader's down to its own (`NSpid` and its kin).
#[test]
fn pid_namespace_numbers_from_one() {
    assert_eq!(namespaces("pid"), PID_NAMESPACE);
}

/// What the `namespaces` guest's `pid` scenario prints, natively and in
/// the VM.
const PID_NAMESPACE: &str = "child: pid 1 ppid 0\nits status: Tgid 1 Pid 1 NSpid 1\n\
    parent sees its status: Tgid as its pid true, NSpid its pid then 1 true, NSsid 2 long true\n\
    grandchild: pid 2 ppid 1\nforked 2\nits child's status: Tgid 2 NSpid 2\nkill: 0\n\
    reaped 2, killed by 9\nno such pid: -1 errno 3\n\
    parent: child true reaped as itself, exited 7\n";

/// A mount made in a mount namespace is seen there only; a read-only bind
/// mount refuses writes.
#[test]
fn mounts_stay_in_their_namespace() {
    assert_eq!(
        namespaces("mount"),
        "mount tmpfs: 0\ninside: in tmpfs true\nthrough the bind: in tmpfs\n\
         write there: EROFS true\numount: 0\nchild exited 0, outside: false false\n"
    );
}

/// A procfs mounted elsewhere than `/proc`, as gVisor's Sentry mounts one in
/// its chroot: `self` and `thread-self` are links there as in `/proc`, read,
/// resolved and listed as Linux has them.
#[test]
fn procfs_self_is_a_link_wherever_procfs_is_mounted() {
    let mut want = String::from("mount proc: 0\n");
    for dir in ["/proc", "/mnt"] {
        want += &format!(
            "{dir}/self: a link true, to its pid true, resolves to {dir}/<pid> true, \
             listed as a link true\n{dir}/thread-self: to <pid>/task/<tid> true\n"
        );
    }
    want += "child exited 0\n";
    assert_eq!(namespaces("procself"), want);
}

/// A process in pid and user namespaces of its own reaches its directory
/// through a `/proc` opened before its clone and since gone from its
/// mount tree, as bubblewrap does to write its maps once it has pivoted
/// into its new root (glycin's image loaders, which GTK's programs use,
/// run in it): a descriptor keeps its mount.
#[test]
fn procfs_self_through_a_proc_opened_before_a_pid_namespace() {
    assert_eq!(
        namespaces("procself-pidns"),
        "as nobody: true\nmapped: true\n/proc detached: true\n\
         in the child, pid 1: a user namespace inside: true, its directory through /proc \
         opened before: opened, mapped through it: true, uid 65534\nchild exited 0\n"
    );
}

/// The root a container runtime makes: `pivot_root(".", ".")` onto a bind
/// mount of the new root, then the old root unmounted.
#[test]
fn pivot_root_makes_a_container_root() {
    assert_eq!(
        namespaces("pivot"),
        "pivot: 0\numount old root: 0\nmarker: new\nold root gone: true\nproc: true\n\
         mounts: / /proc\nchild exited 0\n"
    );
}

/// A sandbox's root, as bubblewrap makes it: `pivot_root` into a new root
/// keeping the old one under it, whose standard devices are still there,
/// and bound into the new root (by path or descriptor) and remounted.
#[test]
fn pivot_root_keeps_the_old_roots_devices() {
    assert_eq!(
        namespaces("pivot-old"),
        "pivot: 0\nmarker: new\nold root's /dev/null: opened\n\
         old root's /dev/zero opened: true\n\
         null by path: bound 0, remounted 0, a device there true\n\
         zero by descriptor: bound 0, remounted 0, a device there true\n\
         full by descriptor: bound 0, remounted 0, a device there true\nchild exited 0\n"
    );
}

/// A network namespace has a loopback interface, down until brought up,
/// and ports of its own: a stream within it works, a port is taken once,
/// other addresses are unreachable, and a port the host holds is free in
/// it.
#[test]
fn network_namespace_has_its_own_loopback() {
    assert_eq!(
        namespaces("net"),
        "lo down: true\nlo up: true\nbound: 127.0.0.1:18080\nclient's peer: 127.0.0.1:18080\n\
         served: ping\ntaken: true\nelsewhere: true\nnobody there: true\nchild exited 0\n"
    );
    assert_eq!(namespaces("net-outside"), "inside: bound true\noutside too: true\n");
}

/// Network namespaces joined by veth pairs and a bridge (guests/c/veth.c):
/// made through rtnetlink as `ip link` makes them, the other end of a pair
/// moved by pid; a namespace reaches another through the bridge, and the
/// hub through a direct pair, by stream and datagram, each side seeing the
/// other's address on the link; an unbound port and a port bound to the
/// loopback alone are refused, an address nothing has is unreachable, a
/// network no route goes to is too, and an address the namespace does not
/// have takes no bind; deleting one end deletes the other, and `lo` is not
/// deleted; a peer goes to a namespace by the descriptor of a file a
/// thread bound its own to, and another process finds it through a socket
/// it made there, as netavark sends and finds a container's; the pair
/// lasts while a mount or a descriptor holds that namespace.
#[test]
fn veth_pairs_and_a_bridge_join_namespaces() {
    c_guest_prints_on(
        Libc::Glibc,
        "veth",
        &[],
        "hub: veth to A 0, to B 0, direct 0, bridge 0\n\
         hub: name taken -17\n\
         hub: ports 0 0, bridge up 0\n\
         hub: direct 0 0\n\
         hub: MTU set 0, of no link -19\n\
         A setup: 0 0 0 0 0\n\
         A eth0 running: 1\n\
         A connected to 10.1.0.2:7000 from 10.1.0.1:0: pong\n\
         A datagram back from 10.1.0.2:7001: u2\n\
         A reached the hub at 10.2.0.1:7100: hub\n\
         unbound port: -111\n\
         loopback-only server: -111\n\
         no such host: -113\n\
         no route: -101\n\
         bind to an address not here: -1 errno 99\n\
         hub accepted 10.2.0.2:0\n\
         hub: deleted pa 0, lo -95\n\
         A eth0 after the hub's end went: index 0\n\
         A exited 0\n\
         B setup: 0 0 0 0, lo-only server 1\n\
         B accepted 10.1.0.1:0 at 10.1.0.2:7000: ping\n\
         B datagram from 10.1.0.1:0: u1\n\
         B exited 0\n\
         hub: namespace bound to a file 0\n\
         netavark: joined 0, back 0, made 0, peer there 1, here 0\n\
         hub: pc while bound 1, held by a descriptor 1, held by nothing 0\n",
    );
}

/// A thread's own root, mounts and network namespace: a thread that
/// unshares `CLONE_FS` and the mount namespace mounts and changes its root
/// alone; one that unshares the network namespace binds a port there that
/// the process binds too, until it joins the process's again; what a
/// thread that shares them sets (working directory, umask), the others
/// have; and the mount namespace is not joined while the root is shared.
#[test]
fn threads_have_their_own_root_and_namespaces() {
    assert_eq!(
        namespaces("threads"),
        "thread: unshare 0 private 0 tmpfs 0 true chroot 0 marker new new\n\
         others: root kept true, /mnt not mounted true\nshared: umask 77 cwd /tmp\n\
         net: thread bound true, process too true\nback: 0, port taken true\n\
         setns mnt with threads: -1 errno 22\n"
    );
}

/// A network namespace kept by a bind mount of its file, as Docker keeps
/// a container's: made on a thread, bound by the thread's
/// `/proc/<pid>/task/<tid>/ns/net`, shown as nsfs, its inode the
/// namespace's; the process and a child join it through the file and share
/// its ports; unmounted, the path is the plain file again.
#[test]
fn namespace_file_bound_to_a_path() {
    assert_eq!(
        namespaces("nsbind"),
        "bind: 0, back 0\ninode is the namespace's: true\nmountinfo: true\n\
         joined: 0, bound true\nchild joined: 0, port taken true\nchild exited 0\n\
         umount: 0, a plain file again: -1 errno 22\n"
    );
}

/// A directory of a bind mount of an overlay, opened, reaches what is
/// mounted below the bind: runc makes `dev/pts` this way in the tmpfs it
/// put on a container's `dev`, the root a bind of an overlay (BuildKit's).
#[test]
fn overlay_bind_directory_reaches_mounts_below() {
    assert_eq!(
        namespaces("ovlbind"),
        "mounts: 0 0 0\nmkdir: 0, in the tmpfs true, not the overlay's true\nchild exited 0\n"
    );
}

/// A user namespace: unmapped until its maps are written, once, under
/// Linux's rules (the process itself its own id only, setgroups denied
/// first; its parent, privileged outside, anything), with every capability
/// inside.
#[test]
fn user_namespace_maps_ids() {
    assert_eq!(
        namespaces("user"),
        "unmapped: 65534 65534\nCapEff:\t000001ffffffffff\n\
         gid_map before setgroups: Err(1)\nsetgroups: Ok(())\n\
         uid_map, more than one's own: Err(1)\nuid_map: Ok(())\ngid_map: Ok(())\nagain: Err(1)\n\
         mapped: 0 0\nsetuid to an unmapped id: -1 errno 22\n\
         map:          0          0          1\nchild exited 0\n\
         parent wrote the map: true\nin child: uid 0, setuid(5) 0, uid 5\n"
    );
}

/// `chroot` confines paths; a `clone` makes the namespaces it asks for.
#[test]
fn chroot_and_clone_namespaces() {
    assert_eq!(
        namespaces("chroot"),
        "chroot: 0\nmarker: new\ncannot leave: new\nchild exited 0\nnew namespaces: true\n\
         own: uts:[4026531838] pid:[4026531836]\n"
    );
}

/// Run one scenario of the `sysvipc` guest and return its output.
fn sysvipc(scenario: &str) -> String {
    let out = fwe(&rust_guest("sysvipc"), &[scenario]);
    assert_eq!(out.status.code(), Some(0), "{scenario}: {out:?}");
    stdout(&out)
}

/// System V IPC between processes, as on Linux: a segment a child writes
/// is what its parent reads (and counts the parent's attachment), a
/// semaphore a child posts ends its parent's wait (whose operation is the
/// last on it), a child's `SEM_UNDO` post is undone as it ends, and
/// messages go both ways by type.
#[test]
fn sysv_ipc_between_processes() {
    assert_eq!(
        sysvipc("processes"),
        "shm: written by the child, attached 1\n\
         sem: waited for the child's post: true, last by this process: true\n\
         sem: after the child's undo: 0\n\
         msg: got ping (type 3)\n\
         msg: left on the queue: 1\n"
    );
}

/// A semaphore one thread waits on and another posts: the wait holds
/// nothing the post needs.
#[test]
fn sysv_semaphore_between_threads() {
    assert_eq!(sysvipc("threads"), "thread: waited for the other thread's post: true\n");
}

/// What the `maps` guest observes of its own mappings.
const MAPS: &str = "program: listed with its code executable: true\n\
    stack: rw-p\n\
    file: r--p /memfd:maps-test (deleted), from page 1, 2 pages\n\
    merge: a duplicate's 1 1, received twice 1, opened twice 2, opened again 2\n\
    merge: beside an inherited mapping 1\n\
    shared: rw-s r--s rw-s\n\
    mlock: 0, locked pages resident: true, smaps Locked true, Rss true\n\
    status: VmLck covers it: true\n\
    query: 0, the program's code: true, executable: true\n\
    query: build ID of 20 bytes, the file's: true\n\
    query: a short build ID buffer: -1 true\n\
    unmapped: listed 0\n\
    other: an idle fork child lists what it inherited: true\n\
    other: r--p /memfd:maps-other (deleted), from page 1\n\
    other: its filled memory resident: true\n\
    other: query 0: /memfd:maps-other (deleted), offset 1 pages\n\
    other: gone with it: true\n";

/// `/proc/self/maps` and `smaps` list the program, its stack, a file
/// mapped from an offset, protections changed in the middle of a mapping
/// and locked memory; `mincore`, `VmLck` and `PROCMAP_QUERY` agree, an
/// unmapped range is gone, and mappings side by side of a file are one
/// line only through one open file, as Linux merges them.
#[test]
fn proc_maps_lists_the_mappings() {
    let out = fwe(&rust_guest("maps"), &[]);
    assert_eq!(stdout(&out), MAPS, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// What the `calls` guest prints.
const CALLS: &str = "splice: 5, offset 7, position 10\n\
    tee: 3; first pipe 23456, second 234\n\
    vmsplice: 8, read vmsplice\n\
    splice from an empty pipe: true\n\
    splice between files: true\n\
    personality: was 0, now 0x20000, release 2.6: true\n\
    sched: set 0, get 0, policy 2, priority 10\n\
    child's policy: 2\n\
    clock: read 0, set refused true\n\
    pipe's filesystem: 0, pipefs true; statx reserved bit refused true\n\
    working directory renamed: followed true\n\
    a /proc link's O_PATH descriptor: a link true, reads it true; unknown fstatat flag refused true\n";

/// Data moved through pipes (`splice` from a file's offset, `tee`,
/// `vmsplice`), the personality, a scheduling policy a fork child
/// inherits, and a clock that is read but not set.
#[test]
fn kernel_calls_move_data_and_keep_settings() {
    let out = fwe(&rust_guest("calls"), &[]);
    assert_eq!(stdout(&out), CALLS, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// What the `mqueue` guest prints.
const MQUEUE: &str = "open: true, maxmsg 4, msgsize 32, mode 100640, close-on-exec true\n\
    status: QSIZE:14         NOTIFY:0     SIGNO:0     NOTIFY_PID:0\n\
    position: then 0, duplicate 0, rewound 0, read again true\n\
    epoll: added 0, ready 1, events 0x5, data 7\n\
    listed: true, file the same: true\n\
    received: high/9 mid/5 low/1 low2/1\n\
    empty: true\n\
    signal: registered 0, shown true, came true, mesgq true, from the sender true, value 0x5eed\n\
    real-time signal: registered 0, came true, mesgq true, from the sender true, value 0x7e47\n\
    thread: registered 0, came true, value 0x7ead\n\
    unlinked: name gone true, still sends 0, receives kept\n\
    made again: true, empty true\n\
    held by a child: still works true\n";

const PIDFD: &str = "self: cloexec true, link anon_inode:[pidfd], fdinfo pid true\n\
    errors: -1 true, flags true, none true\n\
    child: nonblock true, ended early false, waitid EAGAIN, info 0 pid true exit asked false\n\
    ended: readable true, waitid 0 status 7, info 0 exit true code 0x700, without exit ESRCH, signal ESRCH\n\
    signal: sent 0, another number EINVAL, child saw the value true\n\
    clone3: pidfd true, cloexec true, epoll 1 data 9, waitid 0 status 5\n\
    inherited: the fork child saw its sibling end true, reaped 0\n\
    thread: without PIDFD_THREAD EINVAL, ended while running false, ended after true\n\
    getfd: got true, cloexec true, file \"from the child, and the parent\", not open EBADF, flags EINVAL, not a pidfd EBADF\n\
    namespaces: uts descriptor true, setns joined it true\n\
    not a pidfd: signal EBADF, waitid EBADF\n";

/// Process descriptors: opened, polled and waited for, signalled through,
/// made by `clone3`, inherited by a fork child, of a thread, taken a
/// descriptor from, and a way into a process's namespaces.
#[test]
fn process_descriptors_name_processes() {
    let out = fwe(&rust_guest("pidfd"), &[]);
    assert_eq!(stdout(&out), PIDFD, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// The `identity` guest's output for check `check` with `args`, checked to
/// exit 0.
fn identity(args: &[&str]) -> String {
    let out = fwe(&rust_guest("identity"), args);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    stdout(&out)
}

/// A host process fwe did not start (one this test starts) can be named
/// by a guest, but nothing that needs an fwe process to answer reaches
/// it: fwe's internal wake signal, whose host default action would end
/// it, is never sent to it. (`/proc/<pid>` of such a process holds only
/// `stat`.)
#[test]
fn host_processes_never_get_fwes_internal_signals() {
    let mut sleeper = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let pid = sleeper.id().to_string();
    let text = identity(&["host-process", &pid]);
    let alive = sleeper.try_wait().unwrap().is_none();
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    assert_eq!(
        text,
        "pidfd_open: ok\npidfd_getfd: EPERM\nprocess_vm_readv: EPERM\n/proc/<pid>/mem: ENOENT\n\
         kill real-time: EINVAL\npidfd_send_signal real-time: EINVAL\n"
    );
    assert!(alive, "the host process was ended");
}

/// `RLIMIT_STACK` sizes the main thread's stack of a program `execve`
/// runs, natively.
#[test]
fn rlimit_stack_sizes_the_main_stack() {
    assert_eq!(
        identity(&["stack-limit"]),
        "limit 32 MiB, 20 MiB used: exit 0; limit 1 MiB, 4 MiB used: killed\n"
    );
}

/// `RLIMIT_NPROC` counts a user's threads at `fork`, as Linux counts its
/// tasks.
#[test]
fn fork_counts_threads_against_rlimit_nproc() {
    assert_eq!(
        identity(&["nproc-threads"]),
        "two more threads: fork at the least limit refused true, two more allowed true\n"
    );
}

/// `prlimit` of another process reads its limits, and a limit set takes
/// effect in it at once.
#[test]
fn prlimit_reaches_another_process_at_once() {
    assert_eq!(
        identity(&["prlimit-other"]),
        "set 0: it reads (64, 64), the caller's own 128\nits highest descriptor 63\n\
         after its execve: (4321, 4321)\n"
    );
}

/// CPU affinity is per process and reaches across processes: one set on
/// another process is what it reads; a fork child inherits it.
#[test]
fn affinity_is_kept_per_process() {
    assert_eq!(
        identity(&["affinity"]),
        "set another's 0: it reads 0x2, own unchanged true\n\
         child reads its own 0x2, getcpu 1\n\
         own 0x4, getcpu 2, a fork child's exit 4\n"
    );
}

/// `madvise` controls what a fork child is given (`MADV_DONTFORK`), makes
/// guard pages, frees a shared file's pages (`MADV_REMOVE`) and discards
/// locked memory (`MADV_DONTNEED_LOCKED`), as Linux does.
#[test]
fn madvise_controls_fork_guards_and_removal() {
    assert_eq!(
        identity(&["madvise"]),
        "dontfork 0: child has it unmapped exit 1; dofork: child reads exit 7\n\
         guard 0: access killed by 11, neighbours 2, after mprotect killed by 11; removed 0: reads 0\n\
         locked: guard EINVAL, dontneed EINVAL, dontneed_locked 0 reads 0\n\
         remove: private anonymous EINVAL, shared anonymous 0 reads 0, private file EACCES, \
         shared file 0 file reads 0\n"
    );
}

/// `RLIMIT_MEMLOCK` bounds locked mappings as it bounds `mlock`:
/// `MAP_LOCKED` and mappings made after `mlockall(MCL_FUTURE)`.
#[test]
fn locked_mappings_are_bounded_by_rlimit_memlock() {
    assert_eq!(
        identity(&["memlock"]),
        "limit 0: MAP_LOCKED EPERM\n\
         limit 64 KiB: MAP_LOCKED 32 KiB ok, then 48 KiB EAGAIN\n\
         mlockall(MCL_FUTURE) 0: 48 KiB EAGAIN, 16 KiB ok\n\
         unlocked: 48 KiB mapped true, mlock of 16 KiB 0\n"
    );
}

/// Nice values: per thread, as Linux keeps them, a thread's set and read
/// by another process too, and the process's given to the host process
/// (which lets it be raised, not lowered); `PRIO_USER` names a user of
/// the caller's user namespace.
#[test]
fn nice_values_reach_the_host_and_name_threads() {
    use std::io::{BufRead, Write};
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg(rust_guest("identity")).arg("priorities");
    cmd.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut text = String::new();
    let mut host_nice = None;
    loop {
        let mut line = String::new();
        if out.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if let Some(pid) = line.strip_prefix("pid ") {
            let pid: libc::id_t = pid.trim().parse().unwrap();
            // SAFETY: [ffi] reading a process's priority; it waits on its
            // input.
            host_nice = Some(unsafe { libc::getpriority(libc::PRIO_PROCESS, pid) });
            break;
        }
        text.push_str(&line);
    }
    child.stdin.take().unwrap().write_all(b"g").unwrap();
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut out, &mut rest).unwrap();
    text.push_str(&rest);
    let status = child.wait().unwrap();
    // A process starts with its parent's nice value, as on Linux: this
    // test's (CI's runner starts it at -10).
    // SAFETY: [ffi] reading this process's own priority.
    let start = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
    assert_eq!(
        text,
        format!(
            "process: start {start}, set 5 0 reads 5, lowered to 2 0 reads 2\n\
             thread: starts 2, set 9 0, reads 9, main thread's 2\n\
             main thread: 2\n\
             another process's thread: set 7 0, reads 7, its own 7\n\
             user namespace: user 500 (43211 outside) 2, user 43211 ESRCH\n"
        )
    );
    assert_eq!(host_nice, Some(5), "the host process keeps the highest nice value it was given");
    assert!(status.success());
}

/// `RLIMIT_SIGPENDING` bounds the signals queued: a `sigqueue` past it
/// fails with `EAGAIN`, as does `timer_create`, and none is dropped.
#[test]
fn queued_signals_are_bounded_by_rlimit_sigpending() {
    assert_eq!(
        identity(&["sigpending"]),
        "own: queued 10, then EAGAIN, timer refused true, kill 0, taken 10 in order true\n\
         timer once there is room: true\n\
         another: then EAGAIN, past its limit true, all taken in order true\n"
    );
}

/// Each signal names its sender's pid and guest user, as Linux's
/// `siginfo` does; `rt_sigqueueinfo` delivers the caller's own.
#[test]
fn signals_name_their_senders_guest_ids() {
    assert_eq!(
        identity(&["sender-ids"]),
        "own kill: true\nown sigqueueinfo: Some((4242, 77))\n\
         from uid 1000: true, si_code 0 to another refused true\n\
         child's SIGCHLD: true, waitid: true\n"
    );
}

/// A pid namespace's init takes only the signals it handles, from
/// inside its namespace or its parent's; `SIGKILL` from outside ends it.
#[test]
fn pid_namespace_init_takes_only_handled_signals() {
    assert_eq!(
        identity(&["init-signals"]),
        "init 1: own SIGTERM 0, SIGTSTP 0, child's sent true\nparent's SIGTERM: 0\n\
         init lives, handled SIGUSR1 1\ninit killed by 9\n"
    );
}

/// A signal to a process group reaches each member the sender can
/// signal and no other, as Linux's `kill_pgrp` sends it.
#[test]
fn group_kills_check_each_member() {
    assert_eq!(
        identity(&["group-kill"]),
        "own group: sent true, sender took it true, uid 1000 took it true, root took it false, \
         parent took it false\nroot's group: EPERM true, its member took it false\n"
    );
}

/// What the `ptrace` guest prints.
const PTRACE: &str = "stop: signal 19\n\
    peek: true\n\
    regs: 272 bytes, pc near the code true\n\
    thread pointer: set true\n\
    poke: exit 7\n\
    syscalls: write stopped at entry true, its result -9\n\
    fork: events 1, new child stopped 1, exit events 2, exits 2\n\
    thread: events 1, new thread stopped 1, its end 1, exit 5\n\
    waitid: signal true, trapped true, status 19\n\
    step: exit 21, stepped true\n\
    attach: listed true, tgkill true, attached true, signal 19, pc true, detached true\n\
    robust lists: process true, thread true\n\
    breakpoint: signal 5, at work true, argument 10, exit 21\n\
    CLONE_PTRACE: first stop Some(19), parent events 0, exit 5\n\
    CLONE_UNTRACED: events 0, others traced 0, exit 6\n\
    attach when stopped: job stop 19, attached true, stop 19, regs true, exit 4\n";

/// ptrace: a traced child stops for a signal, has its memory read and
/// written and its registers read, stops at a system call's entry and
/// exit, has a fork and a thread it makes followed, is reported by
/// `waitid`, runs one instruction at a time to its end and stops at a
/// breakpoint.
#[test]
fn ptrace_traces_a_child() {
    let out = fwe(&rust_guest("ptrace"), &[]);
    assert_eq!(stdout(&out), PTRACE, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// What the `debugger` guest prints.
const DEBUGGER: &str = "exec: alternate true, entry then event then exit true\n\
    seize: 0, running true\n\
    interrupt: 0, stopped true, event stop true\n\
    sigmask: get 0, SIGUSR1 blocked true, set 0, now true\n\
    mem: read true, write true\n\
    auxv: entry true\n\
    syscall info: size true, entry true, number 173, exit true\n\
    group stop: delivery true, event true, listen 0, stays true, continued true\n\
    killed: true\n\
    stopped then seized: stopped true, seize 0, calls seen true, exit 0\n";

/// What debuggers ask of ptrace beyond its basics: a seized child runs
/// on until interrupted, which stops it with an event stop; the system
/// call it stops at is described; its signal mask is read and set; a
/// group-stop is an event stop, listened to until `SIGCONT`; and its
/// memory is read and written through `/proc/<pid>/mem`.
#[test]
fn ptrace_serves_debuggers() {
    let out = fwe(&rust_guest("debugger"), &[]);
    assert_eq!(stdout(&out), DEBUGGER, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// What the `robust` guest prints.
const ROBUST: &str = "exited holder: owner dead true, recovered true\n\
    killed holder: signal 15, owner dead true, recovered true\n\
    ended by SIGKILL in a call: signal 9, owner dead true, recovered true\n\
    ended by SIGKILL running: signal 9, owner dead true, recovered true\n\
    ended by SIGKILL, another thread holding: signal 9, owner dead true, recovered true\n\
    ended by a fault: signal 11, owner dead true, recovered true\n\
    thread holder: started true, owner dead true, recovered true\n";

/// Robust mutexes whose holder ends without unlocking: a process that
/// exits or is killed (by a signal it sends itself; by `SIGKILL` while it
/// waits in a call, runs its own code, or holds the mutex on another
/// thread; by a fault), and a thread that ends with the raw `exit` call,
/// a waiter woken. The next to lock each learns its owner died.
#[test]
fn robust_mutexes_report_a_dead_owner() {
    let out = fwe(&rust_guest("robust"), &[]);
    assert_eq!(stdout(&out), ROBUST, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// Threads making system calls at once while others change what those
/// calls read (the working directory), fork and take signals: each call
/// of the kernel lock's shared side gets an answer the process could give,
/// and every thread finishes. Run untraced, so the calls overlap.
#[test]
fn threads_make_calls_side_by_side() {
    let dir = std::env::temp_dir().join(format!("fwe-parallel-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg(rust_guest("parallel")).arg(&dir);
    let out = run_vm_bounded(cmd);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        stdout(&out),
        "forks: 40 of 40 saw their parent\nreaders: 0 wrong answers\nsignals handled: true\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// POSIX message queues: messages by priority, the status line, a queue
/// that outlives its name, and the notifications another process's
/// message sets off (a signal with the value and sender, and the C
/// library's notification thread, through a netlink socket).
#[test]
fn message_queues_deliver_and_notify() {
    let out = fwe(&rust_guest("mqueue"), &[]);
    assert_eq!(stdout(&out), MQUEUE, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// What the `mountapi` guest prints.
const MOUNTAPI: &str = "fsopen: config 0, bogus -1, logged \"e tmpfs: Unknown parameter 'bogus'\", create 0, attached 0\n\
    mounted: options rw,noexec,relatime\n\
    statmount: 0, same id true, type tmpfs, point true\n\
    listmount: listed true\n\
    beneath: 0, top first true, then the copy true\n\
    fspick: 0, read-only true, then rw\n\
    fspick size: 0 0, holds 2048 KiB\n\
    mount_setattr: 0, nodev true, shared true\n\
    propagation: into the copied namespace true, unmount too true\n\
    enforced: nodev true, noexec true (mprotect too true), nosymfollow true\n\
    unmount: busy refused true, expire marks true, then unmounts true\n\
    atime: noatime keeps true, strictatime moves true, remount keeps the mode true\n\
    device bind: 0, a device true, reads empty true\n";

/// The new mount API: a tmpfs made through a filesystem context and
/// attached from a detached mount, a detached copy attached beneath
/// another mount, `fspick` (a flag, and a tmpfs's size, which it holds
/// to), `mount_setattr`, `statx`, `statmount` and `listmount` agreeing on
/// the mount, a mount under a shared one propagating into a copied
/// namespace, the `nodev`, `noexec` and
/// `nosymfollow` flags acted on, and a busy mount refused.
#[test]
fn the_new_mount_api_makes_and_attaches_mounts() {
    let out = fwe(&rust_guest("mountapi"), &[]);
    assert_eq!(stdout(&out), MOUNTAPI, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// A binary run again through a read-only clone of its own mount
/// (`open_tree`, `mount_setattr`, `execveat`), as crun and runc protect
/// themselves, finds itself on a read-only mount (`fstatfs` of
/// `/proc/self/exe`), so it does not clone itself again.
#[test]
fn a_binary_run_through_a_read_only_clone_sees_it() {
    let out = fwe(&rust_guest("mountapi"), &["selfclone"]);
    assert_eq!(
        stdout(&out),
        "cloned: read-only true, re-ran true\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// `/proc` reached through a descriptor of a procfs instance, as crun
/// reaches it: one made with `fsmount`, and a clone of `/proc`; files fwe
/// makes from the process's state (`self/status`, `mounts`) too. Attached
/// (in a directory, and in an overlay bound onto itself, as a container's
/// root), the mount is remounted through a descriptor of its mount point
/// and by path, its flags set through the descriptor it was attached
/// with, its files opened with `openat2`, and one masked with `/dev/null`
/// as crun masks it (a clone of `/dev/null`, and a bind through
/// descriptors); a sysfs the same way, its flags set through its
/// descriptor again after `pivot_root` into that root.
#[test]
fn proc_is_read_through_a_detached_mount() {
    let want = "fsmount proc: cap_last_cap 40\nmounts: read\nself/mountinfo: read\nself/status: read\n\
         self/cgroup: read\nopen_tree /proc: cap_last_cap 40\n\
         proc attached 0; remount through fd 0 (0), by path 0 (0); setattr through its descriptor 0\n\
         keys under it: openat true, openat2 true (0)\n\
         in an overlay: mounted 0, proc attached 0; keys: openat true, openat2 true (0)\n\
         masked: open_tree of /dev/null true (0), bound 0; again true (0), reads 0\n\
         sysfs attached 0, setattr 0 (0); clone of /sys true (0), setattr 0 (0)\n\
         pivoted 0 (0); setattr through the sysfs's descriptor after 0 (0)\n";
    // On the host's files, and in a root filesystem, whose `/dev/null` is
    // the host's device served from outside it, as a container engine's.
    let out = fwe(&rust_guest("mountapi"), &["procfd"]);
    assert_eq!(stdout(&out), want, "{}", String::from_utf8_lossy(&out.stderr));
    let root = std::env::temp_dir().join(format!("fwe-procfd-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["tmp", "proc", "dev", "sys"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::copy(rust_guest("mountapi"), root.join("mountapi")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(root.join("mountapi")).arg("procfd");
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(stdout(&out), want, "in a root: {}", String::from_utf8_lossy(&out.stderr));
}

/// What the `nsfd` guest prints.
const NSFD: &str = "open: true, inode is the link's true, read refused true\n\
    seek refused true, poll 1 revents 0x5, epoll refused true\n\
    nstype 0x4000000, parent of a UTS namespace refused true\n\
    setns: 0, own name true, back true\n\
    wrong type refused true\n\
    own user namespace: -1 errno 22\n\
    without CAP_SYS_ADMIN: -1 errno 22, capabilities kept true\n\
    unshare pid 0, setns into its own active one 0\n\
    child: the namespace above refused, its own joined true\n";

/// Namespace descriptors: `/proc/self/ns/uts` opened as nsfs shows it,
/// the `NS_GET_*` requests, and `setns` back into the namespace it names.
#[test]
fn namespace_descriptors_name_and_join_namespaces() {
    let out = fwe(&rust_guest("nsfd"), &[]);
    assert_eq!(stdout(&out), NSFD, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// What the `inotify` guest prints.
const INOTIFY: &str = "watch: true, nothing yet true\n\
    ready true: create a, open a, modify a, close_write a, moved_from a, moved_to b, delete b\n\
    move cookies paired true\n\
    exit closes: create c, open c, modify c, close_write c\n\
    exchange: moved_from c, moved_to d, moved_from d, moved_to c\n\
    fdinfo lists the watch true\n\
    removed 0: ignored true\n";

/// What the `filectl` guest prints.
const FILECTL: &str = "created: 1, then 0\n\
    ofd: locked 0, other open refused true, released through a duplicate 0, then 0\n\
    io signal: the chosen one, for the descriptor true\n\
    io signal of another thread: taken by it true, at once true\n\
    lease: set 0, broken true, to read, downgraded 0, the other open done true\n\
    lease kept: set 0, the other open interrupted true, at once true\n";

/// `fcntl` on open files: open-file-description locks, `F_CREATED_QUERY`,
/// an `F_SETSIG` signal for `SIGIO` (one another thread owns among them,
/// which takes it at once), a lease another process's open breaks, and an
/// open waiting on a lease kept, which a signal ends with `EINTR`.
#[test]
fn file_control_locks_signals_and_leases() {
    let out = fwe(&rust_guest("filectl"), &[]);
    assert_eq!(stdout(&out), FILECTL, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// The same in the VM (see [`file_control_locks_signals_and_leases`]).
#[test]
fn hv_file_control_locks_signals_and_leases() {
    let Some(out) = fwe_hv(&rust_low_guest("filectl"), &[]) else { return };
    assert_eq!(stdout(&out), FILECTL, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// What the `procsig` guest prints.
const PROCSIG: &str = "queued to -1: true\n\
    real-time to another: sent 0, taken with its value true\n\
    signal 16 at once: (16, false)\n\
    signal 8 at once: (8, false)\n\
    signal 4 at once: (4, false)\n\
    core of a fault: (11, true), an ELF core true\n\
    core of SIGABRT: (6, true), an ELF core true\n\
    end told with: SIGUSR2, reaped true\n\
    exit signal 100: reaped true, status 0\n\
    blocked SIGCHLD kept: true\n\
    memory shared: true\n\
    cpu limit: SIGXCPU true, then true\n\
    timer slack: 70000, shown 70000, the child's true\n\
    parent-death signal: the orphan ended true\n\
    and not before: (0, false)\n\
    CLONE_PARENT: lives on as its maker ends true, reaped by its parent true (-3, false)\n";

/// Signals between processes and how processes end: a queued real-time
/// signal, `rt_sigqueueinfo` to -1 refused, signals the moment a child is
/// forked, core dumps, a clone's own exit signal, a blocked `SIGCHLD` kept
/// pending at its default action, a child sharing the memory, the hard
/// CPU limit and an inherited timer slack. (The CPU limit
/// waits for its child to have run 2 s, which a machine busy with other
/// tests gives it slowly.)
#[test]
fn process_signals_and_ends() {
    let out = fwe_within(&rust_guest("procsig"), &[], Duration::from_secs(60));
    assert_eq!(stdout(&out), PROCSIG, "{:?} {}", out.status, String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// The same in the VM (see [`process_signals_and_ends`]), where the child
/// sharing the memory is a VM process of its own in the parent's group.
#[test]
fn hv_process_signals_and_ends() {
    let Some(out) = fwe_hv(&rust_low_guest("procsig"), &[]) else { return };
    assert_eq!(stdout(&out), PROCSIG, "{:?} {}", out.status, String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// What the `calls2` guest prints.
const CALLS2: &str = "openat2: plain true, beneath ../ true, no symlinks true, in root true\n\
    openat2: /proc's thread-self/fd from /proc true, its link to /proc true, \
    reopened as a directory true\n\
    epoll_pwait2: none 0 after the timeout true, then 1 with 7\n\
    mseal: 0, munmap refused true, mprotect refused true\n\
    futex_waitv: woken on 1\n\
    remap_file_pages: 0, first page showed 0, now 3\n";

/// Newer calls: `openat2`'s resolve rules (from a directory of `/proc`
/// too), `epoll_pwait2`, `mseal`, `futex_waitv` and `remap_file_pages`.
#[test]
fn newer_calls() {
    let out = fwe(&rust_guest("calls2"), &[]);
    assert_eq!(stdout(&out), CALLS2, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// The same in the VM (see [`newer_calls`]).
#[test]
fn hv_newer_calls() {
    let Some(out) = fwe_hv(&rust_low_guest("calls2"), &[]) else { return };
    assert_eq!(stdout(&out), CALLS2, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// What the `calls3` guest prints.
const CALLS3: &str = "aio: setup 0, submitted 1 1, events 2, wrote 12 read 12, same true\n\
    aio poll: before 0, after 1 with data 3 res 1, eventfd 1\n\
    aio destroy: 0, again refused true\n\
    acct: on 0, off 0, record true, version 3, exit status 0x300, forked true; killed: record true, exit status 0x9\n\
    dnotify: 2 signals, parent's true, inner's true\n\
    real-time queue: [1, 2, 3]\n\
    file attributes: set 0, get 0, no-dump true\n\
    lsm: 3 modules, ids 100 110, size 24\n\
    sync: 0, syncfs 0, file/ ENOTDIR\n\
    msg_next_id: id true, then -1\n\
    process_vm: read 8 bytes 0x1234, wrote 8, child saw 0x99\n\
    landlock: abi 6, restricted true, inside read true, outside EACCES true\n\
    landlock ruleset: named true, mode 0600 true, read refused true\n\
    low port: named true, reached true true, accepted true, bound again true\n";

/// More calls: native AIO (a poll that waits, an eventfd signalled),
/// process accounting, dnotify, queued real-time signals, file attributes,
/// the security modules, `sync`, a trailing slash on a file,
/// `kernel.msg_next_id`, `process_vm_readv`/`writev`, Landlock, and a
/// port below 1024 on loopback addresses, which the host keeps for root.
#[test]
fn more_calls() {
    let out = fwe(&rust_guest("calls3"), &[]);
    assert_eq!(stdout(&out), CALLS3, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// The same in the VM (see [`more_calls`]): AIO's buffers and the ring
/// through the guest's translated memory.
#[test]
fn hv_more_calls() {
    let Some(out) = fwe_hv(&rust_low_guest("calls3"), &[]) else { return };
    assert_eq!(stdout(&out), CALLS3, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// `MADV_DONTNEED_LOCKED` discards locked memory in the VM as natively.
#[test]
fn hv_discards_locked_memory() {
    let want = "locked 0: dontneed EINVAL, dontneed_locked 0, reads 0\n";
    assert_eq!(identity(&["dontneed-locked"]), want);
    let Some(out) = fwe_hv(&rust_low_guest("identity"), &["dontneed-locked"]) else { return };
    assert_eq!(stdout(&out), want, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// What the `keys` guest prints.
const KEYS: &str = "session true, key read true, described true\n\
    child shares the session true, its key here true\n\
    request refused true, negative key true\n\
    revoked true\n\
    listed true\n\
    after exec: session key true, process keyring gone true\n";

/// Keys and keyrings: a session keyring a fork child shares and adds to,
/// a negative key from a request no helper answers, a revoked key,
/// `/proc/keys`, and the keyrings `execve` keeps and drops.
#[test]
fn keys_are_kept_across_processes() {
    let out = fwe(&rust_guest("keys"), &[]);
    assert_eq!(stdout(&out), KEYS, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// inotify: a watched directory hears what another process does in it,
/// in Linux's order, `poll` sees the events, fdinfo lists the watch, and a
/// removed watch reports `IN_IGNORED`.
#[test]
fn inotify_reports_another_process_s_changes() {
    let out = fwe(&rust_guest("inotify"), &[]);
    assert_eq!(stdout(&out), INOTIFY, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// What the `loopdev` guest prints.
const LOOPDEV: &str = "free: true\n\
    node: 0, block device: true, 7:N: true\n\
    unattached: status true, size 0, read 0\n\
    attach: 0\n\
    busy: true\n\
    size: 65536, sector size 512\n\
    sys size: 128\n\
    sys backing file: true\n\
    read: 100, the file's: true\n\
    read at the end: 84, the file's: true\n\
    set status: 0\n\
    size: 32768\n\
    read at 0: 16, the file's at the offset: true\n\
    write: 3\n\
    written to the file after the offset: true\n\
    write past the end: true\n\
    seek: end 32768, past it true\n\
    status: number true, offset 16384, limit 32768, name test\n\
    mapped: true\n\
    fork: child read true, position shared true\n\
    remove attached: true\n\
    detach: 0\n\
    detached: again true, status true, size 0\n\
    run down: held true, closed true\n\
    added: true, shown true\n\
    removed: 0, gone true\n\
    control read: true\n";

/// A loop device set up and used as a program does: a free one from
/// `/dev/loop-control`, a file attached and read, written and mapped
/// through it from an offset within a size limit, its position shared
/// with a fork child, `/sys/block` showing it, then detached (run down,
/// so another process cannot attach it, until closed); and a device added
/// and removed.
#[test]
fn loop_devices_show_a_file() {
    let out = fwe(&rust_guest("loopdev"), &[]);
    assert_eq!(stdout(&out), LOOPDEV, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// Run one scenario of the `memfd` guest and return its output.
fn memfd(scenario: &str) -> String {
    let out = fwe(&rust_guest("memfd"), &[scenario]);
    eprintln!("--- memfd {scenario} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "{scenario}");
    stdout(&out)
}

/// A shared mapping of a memfd, its descriptor closed, grows by mremap
/// into the file grown since, moving past a neighbour; and a page of it
/// is remapped to another page of the file: the mapping holds its file,
/// which has no name, as Linux's holds it.
#[test]
fn a_mapping_of_a_memfd_grows_and_remaps_from_its_file() {
    assert_eq!(
        memfd("grow"),
        "neighbour: true\ngrown: true\nmoved: true\nkept: a\n\
         grown part is the file: c\nwritten to the file: d\nremapped: 0 c\n"
    );
}

/// A memfd grown well past what it first held lies in several host
/// objects (its extents, sized to it so that the host's memory compressor
/// keeps a small index of each): read across their boundaries, mapped
/// whole (one line in `/proc/self/maps`, as on Linux), written through the
/// mapping, by a fork child too, mapped privately, grown into by `mremap`
/// and remapped by `remap_file_pages`, every byte where the file has it.
#[test]
fn a_memfd_larger_than_its_first_extent_reads_maps_and_grows_as_one() {
    assert_eq!(
        memfd("extents"),
        "read across: .xy.\nmapped: a xy z f\nlines in maps: 1\n\
         written through the mapping: m\nfrom a child: k (status 0)\n\
         privately: y P file f\ngrown: y ar\nremapped: 0 a\n"
    );
}

/// A memfd opened again read-only through `/proc/self/fd`, as Chromium
/// makes read-only shared memory, is read-only as Linux's new description
/// is: `F_GETFL` says so; writes, writable shared mappings, resizing and
/// sealing are refused; it reads what the memfd holds; and it stays so
/// passed to another process and after an exec. The memfd stays writable.
#[test]
fn a_memfd_opened_again_read_only_is_read_only() {
    let line = |what: &str| {
        format!(
            "{what}: access 0 write -1 EBADF writable mapping -1 EACCES reads hello \
             through a mapping hello made writable -1 EACCES truncate -1 EINVAL\n"
        )
    };
    assert_eq!(
        memfd("read-only"),
        format!(
            "{}sealing it: -1 EPERM\nthe memfd: access 2\n{}{}",
            line("reopened"),
            line("passed"),
            line("after an exec")
        )
    );
}

/// What the `memfd` guest's `locks` scenario prints.
const MEMFD_LOCKS: &str = "\
flock: 0
another description: -1 EAGAIN
a duplicate: 0
unlocked: 0
the child took it: true
held by the shared description: -1 EAGAIN
that description closed: 0
unlock: 0
record lock: 0
  child sees: 0 type 1 start 0 len 10 parent's true
  child in the way: -1 EAGAIN
  child beside it: 0
closing a duplicate let the child in: true
the child's went as it ended: 0 type 2
deadlock: -1 EDEADLK
unlocked: 0
the child took it: true
ofd lock: 0
another description: -1 EAGAIN
a duplicate: 0
the process's: -1 EAGAIN
seen: 0 type 1 start 1 len 4 pid -1
";

/// A memfd's locks, kept by fwe's file store, hold between processes as
/// Linux's: `flock` locks are an open file description's (shared by its
/// duplicates and a fork child, gone with its last descriptor), a
/// process's record locks conflict with others', show their holder, go
/// when the process closes any descriptor of the file or ends, and a wait
/// that would never end is refused; a description's record locks conflict
/// with another description's and with the process's own.
#[test]
fn memfd_locks_hold_between_processes() {
    assert_eq!(memfd("locks"), MEMFD_LOCKS);
}

/// `FIONBIO`, `FIOCLEX` and `FIONCLEX` set what `fcntl` reads back on a
/// descriptor of every kind, fwe's stand-ins included (Zed makes its X
/// connection non-blocking so), as on Linux.
#[test]
fn fionbio_and_fioclex_work_on_every_descriptor() {
    let ok = "FIONBIO 0 0, nonblocking set and cleared; FIOCLEX 0 0, close-on-exec set and cleared";
    let want: String = ["pipe", "unix socket", "eventfd", "memfd", "timerfd", "epoll", "/dev/null"]
        .iter()
        .map(|k| format!("{k}: {ok}\n"))
        .collect();
    c_guest_prints("fionbio", &[], &want);
}

/// A sealed memfd, and a read-only descriptor of it opened through
/// `/proc/self/fd`, passed over Unix sockets to other processes (one in
/// new namespaces, one reading a stream after children of the sender's
/// ended or started a program) keep the file's seals and size there
/// (Firefox maps only memory whose size is sealed), and the read-only one
/// maps only to read; as on Linux.
#[test]
fn memfd_seals_hold_in_a_process_it_is_passed_to() {
    c_guest_prints(
        "memfdpass",
        &[],
        "noexec memfd: seals 0x20, reopened read-only: yes\n\
         size sealed: 0\n\
         reopened read-only: yes\n\
         read-only, here: seals 0x6, size 65536\n\
         frozen: 0\n\
         writable, here: seals 0x17, size 65536\n\
         writable, there: seals 0x17, size 65536\n\
         read-only, there: seals 0x17, size 65536\n\
         read there: fwe\n\
         mapped to write through the read-only one: no\n\
         writable, in new namespaces: seals 0x17, size 65536\n\
         read-only, in new namespaces: seals 0x17, size 65536\n\
         in new namespaces: exit 0\n\
         child: exit 0\n\
         a child ended, another ran a program: exit 0\n\
         read 3000 bytes with 2 descriptors, seals 0x17 0x17\n\
         read 3000 bytes with 2 descriptors, seals 0x17 0x17\n\
         read 3000 bytes with 2 descriptors, seals 0x17 0x17\n\
         reader: exit 0\n",
    );
}

/// What the `memfd` guest's `seals` scenario prints: a memfd named as
/// Linux names it, and each seal holding.
const MEMFD_SEALS: &str = "\
link: /memfd:plain (deleted)
seals: 1
sealing it: -1 EPERM
not a memfd: -1 EINVAL
sealable: 0
shrink: -1 EPERM
grow: -1 EPERM
same size: 0
write: -1 EPERM
writable mapping: -1 EPERM
read-only mapping: true
still open for writing: true
seals now: 15
more: -1 EPERM
reopened: true seals 15
";

/// A memfd's seals hold as on Linux: against resizing, writing and
/// writable shared mappings, through every descriptor of it.
#[test]
fn memfd_seals_hold() {
    assert_eq!(memfd("seals"), MEMFD_SEALS);
}

/// What the copy of the `memfd` guest run from a sealed memfd prints.
fn memfd_child(how: &str) -> String {
    format!("running {how} as copy\nexe: /memfd:self (deleted)\nexe sealed: true\n")
}

/// A program runs from a sealed memfd, as crun re-executes itself: by
/// descriptor (`execveat` with `AT_EMPTY_PATH`), by its `/proc/self/fd`
/// path, and from a process with another thread (where fwe re-executes
/// itself); `/proc/self/exe` then opens the memfd, seals and all.
#[test]
fn program_runs_from_a_sealed_memfd() {
    assert_eq!(memfd("exec"), memfd_child("by-descriptor"));
    assert_eq!(memfd("exec-path"), memfd_child("by-path"));
    assert_eq!(memfd("exec-threaded"), memfd_child("from-a-thread"));
}

/// Run one scenario of the `fds` guest from inside a root filesystem (so
/// path resolution depends on fwe's handle on it) and return its output.
fn fds(scenario: &str) -> String {
    let root = std::env::temp_dir().join(format!("fwe-fds-{}-{scenario}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::copy(rust_guest("fds"), root.join("fds")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace").arg("--root").arg(&root).arg(root.join("fds")).arg(scenario);
    let out = run_bounded(cmd);
    eprintln!("--- fds {scenario} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(out.status.code(), Some(0), "{scenario}");
    stdout(&out)
}

/// A guest that closes every descriptor from 3 up to its limit, as daemons
/// and spawn helpers do, leaves fwe's own descriptors (the rootfs handle,
/// the pipes behind eventfd and signalfd) untouched: paths still resolve and
/// both emulated descriptors still work.
#[test]
fn closing_every_descriptor_spares_fwes_own() {
    assert_eq!(
        fds("close-all"),
        "soft limit 1024\nread own binary: true\neventfd: 8 bytes, value 3\nsignalfd: 128 bytes, signal 10\n"
    );
}

/// `close_range(3, ~0)` closes the guest's descriptors and nothing of fwe's.
#[test]
fn close_range_closes_only_the_guests() {
    assert_eq!(fds("close-range"), "close_range 0, file closed: true\nread own binary: true\n");
}

/// `/proc/self/fd` lists exactly the guest's open descriptors; each entry
/// links to the file's guest path or names a pipe, and opening one gives a
/// working descriptor.
#[test]
fn proc_self_fd_lists_and_links_descriptors() {
    assert_eq!(
        fds("proc-fd"),
        "lists the open ones: true\nand nothing else: true\nfile link is its path: true\n\
         pipe link: true\nreopened pipe reads: 1 z\n"
    );
}

/// `RLIMIT_NOFILE` is virtual: its hard limit starts where fwe's own range
/// begins, so `dup2` there fails with `EBADF`; root can raise it as far as
/// `fs.nr_open`, not past it.
#[test]
fn descriptor_limit_bounds_the_guest() {
    assert_eq!(fds("limits"), FDS_LIMITS);
}

/// Another process's `/proc/<pid>/fd` lists its own descriptors, none of
/// fwe's (its root directory's among them), whatever limit it set itself:
/// a forked child's are its parent's own (with any that whatever started
/// the test passed down to both).
#[test]
fn another_process_lists_only_its_own_descriptors() {
    assert_eq!(fds("others"), "the child's descriptors beyond the parent's: []\n");
}

/// The numbers past the guest's soft `RLIMIT_NOFILE` are none of its
/// own, and once the limit is raised are the guest's, given in turn, with
/// fwe's root directory descriptor out of their way: paths still resolve,
/// in the process and in a child it forks.
#[test]
fn raising_the_descriptor_limit_gives_the_numbers_past_it() {
    assert_eq!(
        fds("raised"),
        "close at the soft limit: -1 EBADF\nF_GETFD there: -1 EBADF\nraised by 64: 0\n\
         dup stopped at the new limit: -1 EMFILE\npast the old limit: 64 in turn true\n\
         own binary read through the root: true\nand by a child: true\n"
    );
}

/// What the `fds` guest's `limits` scenario prints: the guest's soft
/// `RLIMIT_NOFILE` held as Linux holds it.
const FDS_LIMITS: &str = "\
hard limit above soft: true
dup2 at the soft limit: -1 EBADF
dup2 just below it: true
F_DUPFD from it: -1 EINVAL
raising past fs.nr_open: -1 EPERM
raising to it: 0, hard limit now fs.nr_open true
soft limit now 32
dup stopped at 32: EMFILE
eventfd: -1 EMFILE
pipe with one free: -1 EMFILE
eventfd with one free: true
and counts: 8 8 7
";

/// A bad pointer makes a system call fail with `EFAULT` instead of crashing
/// fwe: pointers the kernel layer copies through itself (`uname`, `openat`,
/// `rt_sigaction`, `getrandom`, `pipe2`, `getcwd`, `execve`, `sigaltstack`,
/// `newfstatat`, including a write into read-only code) and those the host
/// checks (`clock_gettime`, `write`).
#[test]
fn bad_pointers_fail_with_efault() {
    for name in ["efault", "efault-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

// --- The hypervisor backend ------------------------------------------------
//
// By default these run on the software stand-in for Hypervisor.framework
// (`fwe --hv-standin`, which needs Unicorn), with the unsigned `fwe`, which
// cannot create a real VM at all. Only with `FWE_HV_TESTS=1` do they use the
// real framework, where it works: a bare-metal Apple Silicon Mac (not
// GitHub's hosted runners, which are VMs themselves), with `fwe` copied and
// signed with the hypervisor entitlement. Where neither can run, the tests
// report that they were skipped and pass.

/// The name of a running process that uses the hypervisor itself (a VM
/// manager), if any.
fn other_hypervisor_client() -> Option<String> {
    const CLIENTS: &[&str] = &[
        "krunkit",
        "vfkit",
        "qemu-system-aarch64",
        "com.apple.Virtualization.VirtualMachine",
        "limactl",
        "UTM",
        "VirtualBoxVM",
        "prl_vm_app",
    ];
    let ps = Command::new("ps").args(["-axco", "comm="]).output_alone().ok()?;
    String::from_utf8_lossy(&ps.stdout)
        .lines()
        .map(str::trim)
        .find(|name| CLIENTS.contains(name))
        .map(str::to_string)
}

/// How the VM tests run their programs.
enum HvMode {
    /// On the real framework, with this signed copy of `fwe`.
    Real(PathBuf),
    /// On the stand-in, with the unsigned `fwe`.
    Standin,
}

/// Where Unicorn is, for the stand-in (as `fwe` looks for it).
fn unicorn_present() -> bool {
    let named = std::env::var_os("FWE_UNICORN").map(PathBuf::from);
    named
        .into_iter()
        .chain(
            ["/opt/homebrew/lib/libunicorn.2.dylib", "/usr/local/lib/libunicorn.2.dylib"]
                .map(PathBuf::from),
        )
        .any(|p| p.exists())
}

/// How this host runs the VM tests, if it can.
fn hv_mode() -> Option<&'static HvMode> {
    static MODE: OnceLock<Option<HvMode>> = OnceLock::new();
    MODE.get_or_init(|| {
        // The real framework only on request: misusing it can bring the
        // machine down (the safety rules in docs/hypervisor.md), so a
        // plain `cargo test` never starts a VM. Only a machine whose crash
        // costs nothing (the self-hosted runner) sets this.
        if std::env::var_os("FWE_HV_TESTS").is_none_or(|v| v != "1") {
            if cfg!(all(target_os = "macos", target_arch = "aarch64")) && unicorn_present() {
                // A second guard besides the stand-in itself: this fwe MUST
                // be unable to create a real VM.
                let sig = Command::new("codesign")
                    .args(["-d", "--entitlements", "-", env!("CARGO_BIN_EXE_fwe")])
                    .output_alone()
                    .unwrap();
                let sig =
                    String::from_utf8_lossy(&sig.stdout) + String::from_utf8_lossy(&sig.stderr);
                assert!(
                    !sig.contains("com.apple.security.hypervisor"),
                    "{} carries the hypervisor entitlement; the stand-in tests need one that \
                     cannot create a VM (rebuild it, or sign a copy instead)",
                    env!("CARGO_BIN_EXE_fwe")
                );
                return Some(HvMode::Standin);
            }
            eprintln!(
                "skipped: the VM tests need Unicorn for the stand-in (`brew install unicorn`), \
                 or FWE_HV_TESTS=1 for the real framework"
            );
            return None;
        }
        real_fwe().map(HvMode::Real)
    })
    .as_ref()
}

/// `fwe` signed with the hypervisor entitlement, if this host can run a VM.
fn real_fwe() -> Option<PathBuf> {
    // The VM tests MUST NOT run alongside another hypervisor client, such as
    // Podman's krunkit (the safety rules in docs/hypervisor.md).
    if let Some(other) = other_hypervisor_client() {
        eprintln!(
            "skipped: another hypervisor client is running ({other}); \
             stop it (for Podman: `podman machine stop`) to run the VM tests"
        );
        return None;
    }
    let support = Command::new("sysctl").args(["-n", "kern.hv_support"]).output_alone().ok()?;
    if String::from_utf8_lossy(&support.stdout).trim() != "1" {
        return None;
    }
    let signed = out_dir().join("fwe-hv");
    std::fs::create_dir_all(out_dir()).unwrap();
    let mut ok = false;
    made_whole(&signed, |part| {
        std::fs::copy(env!("CARGO_BIN_EXE_fwe"), part).unwrap();
        ok = Command::new("codesign")
            .args(["--sign", "-", "--force", "--entitlements"])
            .arg(repo().join("hypervisor.entitlements"))
            .arg(part)
            .status_alone()
            .is_ok_and(|s| s.success());
    });
    // A host that has the hypervisor but refuses the VM (no
    // entitlement honoured) also counts as unavailable.
    let _one = ONE_VM.lock().unwrap_or_else(|e| e.into_inner());
    let mut spike = Command::new(&signed);
    spike.arg("--hv-spike");
    let spike = run_vm_bounded(spike);
    (ok && spike.status.success()).then_some(signed)
}

/// A command running `fwe` as the VM tests do, or `None` (test skipped)
/// when this host can run neither the stand-in nor a VM.
fn hv_command() -> Option<Command> {
    let Some(mode) = hv_mode() else {
        eprintln!("skipped: no hypervisor on this host");
        return None;
    };
    let mut cmd = match mode {
        HvMode::Real(fwe) => Command::new(fwe),
        HvMode::Standin => {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
            cmd.arg("--hv-standin");
            cmd
        }
    };
    // The flight recorder, for runs on real hardware (the `hypervisor` CI
    // job sets it); passed as an option, so a test that clears the
    // environment is recorded too.
    if let Some(spec) = std::env::var_os("FWE_HV_RECORD").filter(|s| !s.is_empty()) {
        cmd.arg("--hv-record").arg(spec);
    }
    Some(cmd)
}

/// Run a VM test's command: one at a time on the real framework, and
/// failing on any rule the stand-in saw broken.
fn run_hv(cmd: Command, what: &str) -> Output {
    let limit =
        if matches!(hv_mode(), Some(HvMode::Standin)) { STANDIN_TIMEOUT } else { GUEST_TIMEOUT };
    run_hv_for(cmd, what, limit)
}

/// [`run_hv`] for a workload that can fail far from its cause (a loader
/// saying only that a segment could not be mapped): `args` adds the
/// command's arguments to [`hv_command`]'s. The run is traced with
/// `--strace=failures`, which leaves its timing much as it is; the guest's
/// own standard error is echoed, and when the output is not `expected` the
/// failed memory calls and fwe's notes (why code could not be prepared,
/// say) are printed too.
fn run_hv_explained(args: impl Fn(&mut Command), what: &str, expected: &str) -> Option<Output> {
    let mut cmd = hv_command()?;
    cmd.arg("--strace=failures");
    args(&mut cmd);
    let limit =
        if matches!(hv_mode(), Some(HvMode::Standin)) { STANDIN_TIMEOUT } else { GUEST_TIMEOUT };
    let out = run_hv_quietly(cmd, what, limit);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let (trace, guest): (Vec<&str>, Vec<&str>) =
        stderr.lines().partition(|l| l.starts_with("[fwe] "));
    eprintln!("--- hv {what} stderr:\n{}", guest.join("\n"));
    if stdout(&out) != expected || !out.status.success() {
        let memory = ["mmap(", "mprotect(", "munmap(", "mremap("];
        let telling: Vec<&str> = trace
            .into_iter()
            .filter(|l| {
                let line = &l["[fwe] ".len()..];
                // A note, or a memory call that failed.
                !line.contains(") = ") || memory.iter().any(|m| line.starts_with(m))
            })
            .collect();
        eprintln!("--- {what}: failed memory calls and fwe's notes:\n{}", telling.join("\n"));
    }
    Some(out)
}

/// [`run_hv`] with a time limit of its own, for a long workload.
fn run_hv_for(cmd: Command, what: &str, limit: Duration) -> Output {
    let out = run_hv_quietly(cmd, what, limit);
    eprintln!("--- hv {what} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// [`run_hv_for`] without echoing the standard error, for a traced run.
/// A run the stand-in found breaking a rule of the framework fails the
/// test, its `--strace-file` kept first in `test-traces/hv-violations`
/// for CI (the stand-in's note gives the process and the time of day,
/// which its calls there line up with).
fn run_hv_quietly(cmd: Command, what: &str, limit: Duration) -> Output {
    let _one = matches!(hv_mode(), Some(HvMode::Real(_)))
        .then(|| ONE_VM.lock().unwrap_or_else(|e| e.into_inner()));
    let trace = cmd
        .get_args()
        .find_map(|a| a.to_str().and_then(|a| a.strip_prefix("--strace-file=")).map(PathBuf::from));
    let out = run_vm_bounded_for(cmd, limit);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if let Some(line) = stderr.lines().find(|l| l.contains("fwe hv stand-in: VIOLATION")) {
        if let Some(trace) = trace {
            let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-traces/hv-violations");
            let _ = std::fs::create_dir_all(&kept);
            let name = format!("{}-{}.trace", what.replace(' ', "-"), std::process::id());
            let _ = std::fs::copy(&trace, kept.join(&name));
            eprintln!("--- {what}: its trace kept as test-traces/hv-violations/{name}");
        }
        panic!("{what}: {line}");
    }
    out
}

/// The Rust guests linked at the toolchain's default (low) address, which
/// only the hypervisor backend can run.
fn rust_low_guest(name: &str) -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let dir = DIR.get_or_init(|| {
        build_guests();
        // RUSTFLAGS replaces the config's flags, dropping its high image
        // base.
        cargo_guests(
            &out_dir().join("rust-low"),
            Some(
                "-C linker-flavor=ld.lld -C link-self-contained=yes -C target-feature=+crt-static \
                 -C link-arg=--build-id",
            ),
        )
    });
    dir.join(name)
}

/// Held while one of the big workloads runs (a Debian program suite, natively
/// or in the VM), so they run one at a time: each is bounded by a time limit
/// that is meant to catch a hang, and beside the others on a busy runner
/// each takes several times as long. Taken once a test's files are fetched,
/// and before [`ONE_VM`].
static WORKLOAD: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn workload() -> std::sync::MutexGuard<'static, ()> {
    WORKLOAD.lock().unwrap_or_else(|e| e.into_inner())
}

/// Held while a VM process runs, so the tests never run more than one at a
/// time: Hypervisor.framework is shared with whatever else on the machine
/// uses it, and the tests MUST NOT stress it.
static ONE_VM: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Run `program` in the VM backend (see [`hv_command`]), or `None` (test
/// skipped) when this host cannot.
fn fwe_hv(program: &Path, args: &[&str]) -> Option<Output> {
    let mut cmd = hv_command()?;
    cmd.arg("--strace").arg(program).args(args).env("FWE_GUEST_VAR", "from-host");
    Some(run_hv(cmd, &program.display().to_string()))
}

/// Assembly guests linked below 4 GiB run in the VM: system calls, the
/// thread pointer, x18 (the guest's own register there), signal
/// handlers with their frames and FP state, the event descriptors, sockets,
/// /proc, credentials and bad pointers.
#[test]
fn hv_runs_low_assembly_guests() {
    let cases = [
        ("hello", 0),
        ("exit42", 42),
        ("enosys", 0),
        ("regs", 0),
        ("tpidr", 0),
        ("x18", 0),
        ("x18spin", 0),
        ("x18mem", 0),
        ("x18dp", 0),
        ("x18ldst", 0),
        ("x18br", 0),
        ("x18jump", 0),
        ("x18fp", 0),
        ("x18pc", 0),
        ("x18sig", 0),
        ("x18rare", 0),
        ("sigtest", 0),
        ("fpsig", 0),
        ("signalfdtest", 0),
        ("epolltest", 0),
        ("eventfdtest", 0),
        ("timerfdtest", 0),
        ("socketpairtest", 0),
        ("procread", 0),
        ("procdir", 0),
        ("credtest", 0),
        ("sigmap", 0),
        ("hvsys", 0),
    ];
    for (name, code) in cases {
        let low = format!("{name}-low");
        let Some(out) = fwe_hv(&asm_guest(&low), &[]) else { return };
        assert_eq!(out.status.code(), Some(code), "{low}");
    }
    let out = fwe_hv(&asm_guest("hello-low"), &[]).unwrap();
    assert_eq!(stdout(&out), "hello from linux\n");
}

/// An executable linked below 4 GiB whose link kept no relocations runs in
/// the VM, and `--strace` says why it could not be moved.
#[test]
fn hv_runs_a_low_linked_executable_without_relocations_and_says_why() {
    let Some(mut cmd) = hv_command() else { return };
    cmd.arg("--strace").arg(build_lowlinked(false));
    let out = run_vm_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "one two alpha beta target ctor ran below\n", "{err}");
    assert!(
        err.contains(
            "runs in the VM: linked at 0x200000, below 4 GiB, which macOS reserves, \
                      and not movable: it keeps no relocations for its own addresses"
        ),
        "{err}"
    );
}

/// Rust programs linked at the default low address (std's runtime, heap,
/// threads-free sleep, clock, a large allocation, arguments) run in the VM.
#[test]
fn hv_runs_low_rust_programs() {
    let Some(out) = fwe_hv(&rust_low_guest("hello"), &[]) else { return };
    assert_eq!(stdout(&out), "hello from rust on linux\n");
    let out = fwe_hv(&rust_low_guest("sysinfo"), &[]).unwrap();
    assert_eq!(
        stdout(&out),
        "heap ok: 10000 entries, 314616 bytes\nsleep ok: true\nclock ok: true\nlarge allocation ok: true\n"
    );
    let out = fwe_hv(&rust_low_guest("args"), &["one", "two words"]).unwrap();
    assert!(
        stdout(&out).ends_with("arg[1]=one\narg[2]=two words\nFWE_GUEST_VAR=from-host\n"),
        "{out:?}"
    );
    // Writable and executable memory: the VM maps it so, the host never.
    let out = fwe_hv(&rust_low_guest("signals"), &["jit"]).unwrap();
    assert_eq!(stdout(&out), JIT);
}

/// The VM's mappings as `/proc/self/maps` lists them (see
/// [`proc_maps_lists_the_mappings`]).
#[test]
fn hv_lists_the_mappings() {
    let Some(out) = fwe_hv(&rust_low_guest("maps"), &[]) else { return };
    assert_eq!(stdout(&out), MAPS, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// The same calls in the VM (see [`kernel_calls_move_data_and_keep_settings`]):
/// their buffers and offsets are the guest's memory, translated.
#[test]
fn hv_kernel_calls_move_data_and_keep_settings() {
    let Some(out) = fwe_hv(&rust_low_guest("calls"), &[]) else { return };
    assert_eq!(stdout(&out), CALLS, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// Message queues in the VM (see [`message_queues_deliver_and_notify`]):
/// the messages, attributes and notification values are the guest's
/// memory, translated, and a forking guest's processes each have a VM.
#[test]
fn hv_message_queues_deliver_and_notify() {
    let Some(out) = fwe_hv(&rust_low_guest("mqueue"), &[]) else { return };
    assert_eq!(stdout(&out), MQUEUE, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// Process descriptors in the VM (see
/// [`process_descriptors_name_processes`]).
#[test]
fn hv_process_descriptors_name_processes() {
    let Some(out) = fwe_hv(&rust_low_guest("pidfd"), &[]) else { return };
    assert_eq!(stdout(&out), PIDFD, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// ptrace in the VM (see [`ptrace_traces_a_child`]): a fork child is a
/// fresh process that learns from its snapshot to be traced, and code a
/// tracer writes is fetched afresh.
#[test]
fn hv_ptrace_traces_a_child() {
    let Some(out) = fwe_hv(&rust_low_guest("ptrace"), &[]) else { return };
    assert_eq!(stdout(&out), PTRACE, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// What debuggers ask of ptrace, in the VM (see [`ptrace_serves_debuggers`]).
#[test]
fn hv_ptrace_serves_debuggers() {
    let Some(out) = fwe_hv(&rust_low_guest("debugger"), &[]) else { return };
    assert_eq!(stdout(&out), DEBUGGER, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// Robust mutexes in the VM (see [`robust_mutexes_report_a_dead_owner`]):
/// the futex words are released through the guest's translated memory.
#[test]
fn hv_robust_mutexes_report_a_dead_owner() {
    let Some(out) = fwe_hv(&rust_low_guest("robust"), &[]) else { return };
    assert_eq!(stdout(&out), ROBUST, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// The new mount API in the VM (see
/// [`the_new_mount_api_makes_and_attaches_mounts`]): its structures are
/// the guest's memory, translated.
#[test]
fn hv_the_new_mount_api_makes_and_attaches_mounts() {
    let Some(out) = fwe_hv(&rust_low_guest("mountapi"), &[]) else { return };
    assert_eq!(stdout(&out), MOUNTAPI, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// Namespace descriptors in the VM (see
/// [`namespace_descriptors_name_and_join_namespaces`]).
#[test]
fn hv_namespace_descriptors_name_and_join_namespaces() {
    let Some(out) = fwe_hv(&rust_low_guest("nsfd"), &[]) else { return };
    assert_eq!(stdout(&out), NSFD, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// Keys in the VM (see [`keys_are_kept_across_processes`]): payloads and
/// descriptions copied through guest memory, a forking and re-executing
/// guest.
#[test]
fn hv_keys_are_kept_across_processes() {
    let Some(out) = fwe_hv(&rust_low_guest("keys"), &[]) else { return };
    assert_eq!(stdout(&out), KEYS, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// inotify in the VM (see [`inotify_reports_another_process_s_changes`]):
/// a forking guest, its events read into guest memory, translated.
#[test]
fn hv_inotify_reports_another_process_s_changes() {
    let Some(out) = fwe_hv(&rust_low_guest("inotify"), &[]) else { return };
    assert_eq!(stdout(&out), INOTIFY, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// A loop device in the VM (see [`loop_devices_show_a_file`]): its
/// mapping is of the attached file.
#[test]
fn hv_loop_devices_show_a_file() {
    let Some(out) = fwe_hv(&rust_low_guest("loopdev"), &[]) else { return };
    assert_eq!(stdout(&out), LOOPDEV, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// Signals in the VM: handlers for timers, real-time and sent fault signals,
/// sigtimedwait, default SIGPIPE, and a timer that interrupts a guest
/// computing without system calls (the backend stops the vCPU).
#[test]
fn hv_delivers_signals() {
    let run = |scenario: &str| fwe_hv(&rust_low_guest("signals"), &[scenario]);
    let Some(out) = run("busy-alarm") else { return };
    assert_eq!(stdout(&out), "busy loop interrupted: true\n");
    for (scenario, want) in [
        ("pause", "pause: -1 errno 4, handler ran: true\n"),
        ("rt-self", "handled: 1, signal 40\n"),
        ("sigtimedwait", "took 12, code 0\nthen -1 errno EAGAIN\n"),
        ("notify-parent-blocked", "SIGUSR1 from child: true\nexited 0\n"),
        ("sigwait-from-child", "took 12 from child: true\nexited 0\n"),
        ("tgkill-blocked", "held for the blocking thread: true, then handled on it: true\n"),
        ("default-blocked", "still running, pending: true\n"),
        ("stop-tstp", "stopped: true, by 20\nkilled by 9\n"),
        (
            "raise-faults",
            "signal 11: handled 1\nsignal 8: handled 1\nsignal 5: handled 1\nignored SIGTRAP: still running\n",
        ),
    ] {
        let out = run(scenario).unwrap();
        assert_eq!(stdout(&out), want, "{scenario}");
    }
    use std::os::unix::process::ExitStatusExt;
    let out = run("sigpipe").unwrap();
    assert_eq!(out.status.signal(), Some(libc::SIGPIPE));
}

/// A child in a new user namespace, made by a raw `clone` from a second
/// thread (as Go makes one), sets its parent-death signal, asks for its
/// parent and ends: natively and in the VM, whose fork child starts from
/// the snapshot the cloning thread's registers are in.
#[test]
fn userns_clone_from_a_thread() {
    let want = "child's parent ours: true, its namespace seen: true, killed by 9\n";
    assert_eq!(namespaces("userns-thread-clone"), want);
    let Some(out) = fwe_hv(&rust_low_guest("namespaces"), &["userns-thread-clone"]) else { return };
    assert_eq!(stdout(&out), want);
    // Killed as soon as it is made, before it has run.
    let out = fwe_hv(&rust_low_guest("namespaces"), &["kill-at-once"]).unwrap();
    assert_eq!(stdout(&out), "killed at once: 20 of 20\n");
}

/// Namespaces in the VM, whose fork child starts from a snapshot of the
/// namespaces made for it: a pid namespace numbering from 1, a UTS
/// namespace's own name, a user namespace's maps.
#[test]
fn hv_namespaces() {
    let run = |scenario: &str| fwe_hv(&rust_low_guest("namespaces"), &[scenario]);
    let Some(out) = run("pid") else { return };
    assert_eq!(stdout(&out), PID_NAMESPACE);
    let out = run("uts").unwrap();
    assert!(
        stdout(&out)
            .starts_with("inside: box\nproc: box\nchild exited 0, outside unchanged: true\n"),
        "{}",
        stdout(&out)
    );
    let out = run("user").unwrap();
    assert!(
        stdout(&out).ends_with("parent wrote the map: true\nin child: uid 0, setuid(5) 0, uid 5\n"),
        "{}",
        stdout(&out)
    );
}

/// memfds in the VM: seals hold, and a program runs from a sealed memfd,
/// which the VM process hands to the fwe it re-executes by descriptor.
#[test]
fn hv_runs_a_program_from_a_sealed_memfd() {
    let run = |scenario: &str| fwe_hv(&rust_low_guest("memfd"), &[scenario]);
    let Some(out) = run("seals") else { return };
    assert_eq!(stdout(&out), MEMFD_SEALS);
    for (scenario, how) in [("exec", "by-descriptor"), ("exec-path", "by-path")] {
        let out = run(scenario).unwrap();
        assert_eq!(stdout(&out), memfd_child(how), "{scenario}");
    }
}

/// The kernel's view of guest memory in the VM: /proc/self/fd and the
/// descriptor limit, and pointers into the translated image (static
/// buffers) passed to the host.
#[test]
fn hv_descriptors_and_translated_pointers() {
    let Some(out) = fwe_hv(&rust_low_guest("fds"), &["proc-fd"]) else { return };
    assert_eq!(
        stdout(&out),
        "lists the open ones: true\nand nothing else: true\nfile link is its path: true\n\
         pipe link: true\nreopened pipe reads: 1 z\n"
    );
    let out = fwe_hv(&rust_low_guest("fds"), &["limits"]).unwrap();
    assert_eq!(stdout(&out), FDS_LIMITS);
}

/// A dynamically linked, non-PIE glibc program at a low address (the shape
/// of Debian's `python3.13`) runs in the VM: the image at its link address
/// (translated), glibc's dynamic linker and `libc.so.6` mapped by the guest
/// at the same addresses as in the host, relocations and RELRO applied by
/// the guest's own `ld.so`.
#[test]
fn hv_runs_dynamic_non_pie_glibc_program() {
    let prog = build_c("dynhello", Libc::Glibc, true, false);
    let root = libc_rootfs(Libc::Glibc, "glibc-nopie");
    let Some(out) = fwe_hv_in(&root, &prog, &["fun-with-emulators"]) else { return };
    assert_eq!(stdout(&out), "dynamic hello, fun-with-emulators\n");
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// Named POSIX semaphores in the VM, as Debian's `python3`'s
/// `multiprocessing` makes them ([`named_semaphores_live_in_dev_shm`]).
#[test]
fn hv_named_semaphores_live_in_dev_shm() {
    let prog = build_c("semopen", Libc::Glibc, true, false);
    let root = libc_rootfs(Libc::Glibc, "glibc-semopen-nopie");
    let Some(out) = fwe_hv_in(&root, &prog, &[]) else { return };
    assert_eq!(stdout(&out), SEMOPEN);
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// [`fwe_hv`] with a root filesystem.
fn fwe_hv_in(root: &Path, program: &Path, args: &[&str]) -> Option<Output> {
    let mut cmd = hv_command()?;
    cmd.arg("--strace").arg("--root").arg(root).arg(program).args(args);
    Some(run_hv(cmd, &program.display().to_string()))
}

/// Debian's Python 3.13 (fetched: `guests/debian/fetch/python.txt`), a
/// non-PIE executable linked at `0x400000`, so the VM runs it: the standard
/// library's C modules (sqlite3, hashlib on OpenSSL, zlib, bz2, lzma,
/// decimal, unicodedata), threads, a socket pair, an asyncio server and
/// client, ctypes calling into libc and libffi's closures called back, a
/// signal handler, `fork`, a shell run by `subprocess` (the native backend,
/// by `execve`), and a process pool, whose locks are POSIX semaphores in
/// `/dev/shm` shared by the processes.
#[test]
fn hv_debian_python_runs_a_workload() {
    let root = fetched_system("python");
    let _workload = workload();
    let script = format!("/tmp/fwe-python-{}.py", std::process::id());
    std::fs::write(root.join(script.trim_start_matches('/')), PYTHON_WORKLOAD).unwrap();
    let Some(mut cmd) = hv_command() else { return };
    cmd.arg("--root")
        .arg(&root)
        .arg(root.join("usr/bin/python3.13"))
        .arg("-B")
        .arg(&script)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .stdin(Stdio::null());
    // The stand-in on a loaded CI runner takes several times as long.
    let out = run_hv_for(cmd, "python3.13", Duration::from_secs(600));
    let _ = std::fs::remove_file(root.join(script.trim_start_matches('/')));
    assert_eq!(
        stdout(&out),
        "executable /usr/bin/python3.13\n\
         json {\"a\": [1, 2, {\"b\": null}]}\n\
         re host at user and there at me\n\
         sqlite (100, 4950, '9801')\n\
         sha256 9c3ef3144c6828d97a4c2d6a1e7d07ba9f68b8ba2354dfa1f0717fb29023c10b\n\
         compress 6000 6000 6000\n\
         threads 4 418819\n\
         socket b'ping'\n\
         asyncio b'ASYNCIO ECHO\\n'\n\
         decimal 0.1428571428571428571428571428571428571429\n\
         ctypes 12 [1, 2, 3, 4, 5]\n\
         signal [10]\n\
         unicode LATIN SMALL LETTER E WITH ACUTE STRASSE\n\
         fork 7\n\
         subprocess from-sh 42\n\
         processes [1024, 59049, 1048576]\n\
         shm True\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// Debian's GCC 14 (fetched: `guests/debian/fetch/gcc.txt`), whose driver,
/// `cc1` and `collect2` are non-PIE executables the VM runs, while GNU `as`
/// and `ld` run natively: a program with a thread and libm compiled and
/// linked, and one built from a static library made with `ar`, linked as a
/// PIE (run natively), a non-PIE and a static executable (both run in the
/// VM). A shell script drives it, so every compiler stage is an `execve`
/// between the backends.
#[test]
fn hv_debian_gcc_builds_c_programs() {
    let root = fetched_system("gcc");
    let _workload = workload();
    let proj = format!("tmp/fwe-gcc-{}", std::process::id());
    let dir = root.join(&proj);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let files = [
        (
            "hello.c",
            r#"#include <math.h>
#include <pthread.h>
#include <stdio.h>
static void *work(void *arg) {
    long n = (long)arg, s = 0;
    for (long i = 0; i < n; i++) s += i;
    return (void *)s;
}
int main(int argc, char **argv) {
    pthread_t t;
    void *r;
    pthread_create(&t, 0, work, (void *)1000);
    pthread_join(t, &r);
    printf("hello from gcc: %s %ld %.4f\n", argc > 1 ? argv[1] : "-", (long)r, sqrt(2.0));
    return 0;
}
"#,
        ),
        ("util.c", "int triple(int x) { return 3 * x; }\n"),
        (
            "main.c",
            "#include <stdio.h>\nint triple(int);\n\
             int main(void) { printf(\"triple %d\\n\", triple(14)); return 0; }\n",
        ),
        (
            "build.sh",
            "set -e\n\
             cc=aarch64-linux-gnu-gcc-14\n\
             $cc -O2 -Wall -o hello hello.c -lm\n\
             ./hello world\n\
             $cc -c -O2 util.c\n\
             ar rcs libutil.a util.o\n\
             $cc -O2 -o pie main.c -L. -lutil\n\
             $cc -O2 -no-pie -o nopie main.c -L. -lutil\n\
             $cc -O2 -static -o static main.c -L. -lutil\n\
             ./pie\n./nopie\n./static\n",
        ),
    ];
    for (name, text) in files {
        std::fs::write(dir.join(name), text).unwrap();
    }
    let expected = "hello from gcc: world 499500 1.4142\ntriple 42\ntriple 42\ntriple 42\n";
    let args = |cmd: &mut Command| {
        cmd.arg("--root")
            .arg(&root)
            .arg("--cwd")
            .arg(format!("/{proj}"))
            .arg(root.join("bin/bash"))
            .arg("build.sh")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null());
    };
    let Some(out) = run_hv_explained(args, "gcc", expected) else { return };
    assert_eq!(stdout(&out), expected);
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Debian's clang 19 (fetched: `guests/debian/fetch/clang.txt`) with LLVM's
/// libraries and GNU `ld`, all PIEs: a C program using libm and a C++ one
/// using the standard library (libstdc++), each compiled, linked and run.
#[test]
fn debian_clang_builds_c_and_cpp() {
    let root = fetched_system("clang");
    let _workload = workload();
    let proj = format!("tmp/fwe-clang-{}", std::process::id());
    let dir = root.join(&proj);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("a.c"),
        "#include <math.h>\n#include <stdio.h>\n\
         int main(void) { printf(\"clang %.3f\\n\", sqrt(2.0)); return 0; }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("b.cpp"),
        "#include <iostream>\n#include <numeric>\n#include <vector>\n\
         int main() { std::vector<int> v{1, 2, 3};\n\
         std::cout << \"c++ \" << std::accumulate(v.begin(), v.end(), 0) << \"\\n\"; }\n",
    )
    .unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root")
        .arg(&root)
        .arg("--cwd")
        .arg(format!("/{proj}"))
        .arg(root.join("bin/bash"))
        .args(["-c", "set -e; clang -O2 -o a a.c -lm; ./a; clang++ -O2 -o b b.cpp; ./b"])
        .env_clear()
        .env("PATH", "/usr/lib/llvm-19/bin:/usr/bin:/bin")
        .stdin(Stdio::null());
    let out = run_bounded_for(cmd, &[], Duration::from_secs(300));
    assert_eq!(stdout(&out), "clang 1.414\nc++ 6\n", "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Debian's Go 1.24 (fetched: `guests/debian/fetch/go.txt`): the `go`
/// command and its `compile` and `link` tools, all executables linked low
/// that the VM runs, build a module (goroutines, `crypto/sha256`) and run
/// it (a static executable, in the VM too), then build and run its tests.
/// The `go` command starts its tools with `vfork`, mapping many files
/// meanwhile, and the linker preallocates its output with `fallocate`.
#[test]
fn hv_debian_go_builds_and_tests_a_module() {
    let root = fetched_system("go");
    let _workload = workload();
    let proj = format!("tmp/fwe-go-{}", std::process::id());
    let dir = root.join(&proj);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let files = [
        ("go.mod", "module example.com/hello\n\ngo 1.24\n"),
        (
            "main.go",
            r#"package main

import (
	"crypto/sha256"
	"fmt"
	"sync"
)

func sums() []int {
	var wg sync.WaitGroup
	s := make([]int, 8)
	for i := range s {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 100000; j++ {
				s[i] += j % (i + 1)
			}
		}(i)
	}
	wg.Wait()
	return s
}

func main() {
	fmt.Printf("hello from go %v %x\n", sums(), sha256.Sum256([]byte("fun-with-emulators")))
}
"#,
        ),
        (
            "main_test.go",
            r#"package main

import "testing"

func TestSums(t *testing.T) {
	if s := sums(); s[1] != 50000 {
		t.Fatalf("got %v", s)
	}
}
"#,
        ),
        ("build.sh", "set -e\ngo build -o hello .\n./hello\ngo test -count=1 .\n"),
    ];
    for (name, text) in files {
        std::fs::write(dir.join(name), text).unwrap();
    }
    let Some(mut cmd) = hv_command() else { return };
    cmd.arg("--root")
        .arg(&root)
        .arg("--cwd")
        .arg(format!("/{proj}"))
        .arg(root.join("bin/bash"))
        .arg("build.sh")
        .env_clear()
        .env("PATH", "/usr/lib/go-1.24/bin:/usr/bin:/bin")
        .env("HOME", format!("/{proj}"))
        .env("GOCACHE", format!("/{proj}/cache"))
        .env("GOPROXY", "off")
        .env("GOTOOLCHAIN", "local")
        .env("CGO_ENABLED", "0")
        .stdin(Stdio::null());
    // The stand-in on a loaded CI runner takes up to twice as long.
    let out = run_hv_for(cmd, "go", Duration::from_secs(1800));
    let text = stdout(&out);
    assert_eq!(
        text.lines().next(),
        Some(
            "hello from go [0 50000 99999 150000 200000 249996 299995 350000] \
             9c3ef3144c6828d97a4c2d6a1e7d07ba9f68b8ba2354dfa1f0717fb29023c10b"
        ),
        "{text}"
    );
    assert!(
        text.lines().nth(1).is_some_and(|l| l.starts_with("ok  \texample.com/hello\t")),
        "{text}"
    );
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The script [`hv_debian_python_runs_a_workload`] runs.
const PYTHON_WORKLOAD: &str = r#"
import asyncio, bz2, concurrent.futures, ctypes, decimal, hashlib, json, lzma, os
import re, signal, socket, sqlite3, subprocess, sys, threading, unicodedata, zlib
print("executable", sys.executable)
print("json", json.dumps({"a": [1, 2, {"b": None}]}))
print("re", re.sub(r"(\w+)@(\w+)", r"\2 at \1", "user@host and me@there"))
db = sqlite3.connect(":memory:")
db.execute("create table t(x integer, y text)")
db.executemany("insert into t values (?, ?)", [(i, str(i * i)) for i in range(100)])
print("sqlite", db.execute("select count(*), sum(x), max(y) from t").fetchone())
print("sha256", hashlib.sha256(b"fun-with-emulators").hexdigest())
data = b"hello " * 1000
print("compress", len(zlib.decompress(zlib.compress(data))),
      len(bz2.decompress(bz2.compress(data))), len(lzma.decompress(lzma.compress(data))))
total, lock = [], threading.Lock()
def work(n):
    s = sum(i * i for i in range(n))
    with lock:
        total.append(s)
ts = [threading.Thread(target=work, args=(10000 + i,)) for i in range(4)]
for t in ts: t.start()
for t in ts: t.join()
print("threads", len(total), sum(total) % 1000003)
a, b = socket.socketpair()
a.sendall(b"ping")
print("socket", b.recv(4))
async def echo():
    async def handle(r, w):
        w.write((await r.readline()).upper())
        await w.drain()
        w.close()
    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    r, w = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
    w.write(b"asyncio echo\n")
    await w.drain()
    line = await r.readline()
    w.close()
    srv.close()
    await srv.wait_closed()
    return line
print("asyncio", asyncio.run(echo()))
decimal.getcontext().prec = 40
print("decimal", decimal.Decimal(1) / decimal.Decimal(7))
libc = ctypes.CDLL("libc.so.6")
CMP = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int))
arr = (ctypes.c_int * 5)(5, 3, 1, 4, 2)
libc.qsort(arr, 5, ctypes.sizeof(ctypes.c_int), CMP(lambda x, y: x[0] - y[0]))
print("ctypes", libc.strlen(b"twelve chars"), list(arr))
got = []
signal.signal(signal.SIGUSR1, lambda s, f: got.append(s))
os.kill(os.getpid(), signal.SIGUSR1)
print("signal", got)
print("unicode", unicodedata.name("é"), "straße".upper())
pid = os.fork()
if pid == 0:
    os._exit(7)
print("fork", os.waitpid(pid, 0)[1] >> 8)
sh = subprocess.run(["/bin/sh", "-c", "echo from-sh $((6*7))"], capture_output=True, text=True)
print("subprocess", sh.stdout.strip())
with concurrent.futures.ProcessPoolExecutor(2) as ex:
    print("processes", list(ex.map(pow, [2, 3, 4], [10, 10, 10])))
print("shm", os.path.isdir("/dev/shm"))
"#;

/// Pointer authentication and BTI in the VM, as Linux gives them to a
/// program: keys of its own (kept by a fork child, changed by
/// `PR_PAC_RESET_KEYS`), its code mapped guarded when it is built for BTI,
/// and SIGILL for an indirect branch to no landing pad. The stand-in's CPU
/// offers both; on a real VM a feature it lacks is reported as such.
#[test]
fn hv_pointer_authentication_and_bti() {
    let Some(out) = fwe_hv(&asm_guest("pacbti-low"), &[]) else { return };
    let text = stdout(&out);
    let pac = "pac: a signed pointer authenticates\n\
               pac: a fork child has its parent's keys\n\
               pac: new keys sign differently\n";
    let bti = "bti: a branch to a landing pad goes on\n\
               bti: a branch to no landing pad raises SIGILL\n";
    if matches!(hv_mode(), Some(HvMode::Standin)) {
        assert_eq!(text, format!("{pac}{bti}"));
    } else {
        let pac_ok = text.starts_with(pac) || text.starts_with("pac: not offered\n");
        let bti_ok = text.ends_with(bti) || text.ends_with("bti: not offered\n");
        assert!(pac_ok && bti_ok, "{text}");
    }
    assert_eq!(out.status.code(), Some(0), "{text}");
}

/// Part of a file mapped executable, none of its code sections in it (a
/// loader mapping part of a binary).
#[test]
fn a_file_mapped_executable_past_its_code() {
    let out = fwe(&rust_guest("maps"), &["exec-tail"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "past the code, mapped executable: true\n", "{err}");
    assert_eq!(out.status.code(), Some(0), "{err}");
}

/// What `maps view` prints: see [`a_private_mapping_of_a_memfd_follows_the_file`].
const VIEW: &str = "view: follows the file B, its own write C, the file kept B, later file write unseen\n\
                    writable view: follows EF, written page G, its neighbour J, read into H, file I\n";

/// A private mapping of a memfd follows the file in each page until that
/// page is written (by the program, or by a system call for it), made
/// writable later too.
#[test]
fn a_private_mapping_of_a_memfd_follows_the_file() {
    let out = fwe(&rust_guest("maps"), &["view"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), VIEW, "{err}");
    assert_eq!(out.status.code(), Some(0), "{err}");
}

/// MAP_FIXED over mapped memory replaces it, keeping the rest; a buffer
/// across old and new is one buffer to the kernel; a widened page takes a
/// write; a mapping over the program's own data (linked low, backed
/// elsewhere in the VM) reads as zero and takes writes.
#[test]
fn hv_map_fixed_replaces_mapped_memory() {
    let Some(out) = fwe_hv(&asm_guest("mapfixed-low"), &[]) else { return };
    let text = stdout(&out);
    let want = format!(
        "{}{}\nmap_fixed: replaces, and a buffer across both is one\n\
         mprotect: a widened page takes the write\n\
         map_fixed: over the program's own data\n",
        "A".repeat(4096),
        "B".repeat(4096)
    );
    assert_eq!(text, want);
    assert_eq!(out.status.code(), Some(0));
    // The same with another thread running guest code meanwhile.
    let out = fwe_hv(&asm_guest("mapfixedmt-low"), &[]).unwrap();
    assert_eq!(stdout(&out), "ok\n");
    assert_eq!(out.status.code(), Some(0));
    // A private mapping of a memfd follows the file in each page until that
    // page is written (by the program, or by a system call for it).
    let out = fwe_hv(&rust_low_guest("maps"), &["view"]).unwrap();
    assert_eq!(stdout(&out), VIEW);
    // Gigabytes reserved and mapped over take memory only where touched.
    let out = fwe_hv(&rust_low_guest("maps"), &["reserve"]).unwrap();
    assert_eq!(
        stdout(&out),
        "reserved 4 GiB, mapped over twice: zero true, under 256 MiB resident true\n"
    );
}

/// The stand-in's watcher reports a process that ended with its VM alive,
/// and stays quiet about one that destroyed it first.
#[test]
fn hv_standin_watcher_reports_a_vm_left_alive() {
    if !matches!(hv_mode(), Some(HvMode::Standin)) {
        return;
    }
    for (life, reported) in [(&b"C"[..], true), (b"CD", false), (b"", false)] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.args(["--hv-standin-watch", "4242"]).stdin(Stdio::null());
        let out = run_bounded_with_stdin(cmd, life);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stderr.contains("VIOLATION: process 4242 ended or exec'd with its VM alive"),
            reported,
            "{life:?}: {stderr}"
        );
    }
}

/// The flight recorder follows a VM process and the vfork child it starts
/// through the child's `execve`: every framework call that changes a VM is
/// recorded before and after, and each process's start and end.
#[test]
fn hv_records_the_vm_calls() {
    let Some(mut cmd) = hv_command() else { return };
    let log = out_dir().join(format!("hv-record-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&log);
    cmd.arg("--hv-record").arg(format!("file:{}", log.display()));
    cmd.arg(rust_low_guest("signals")).arg("spawn-status");
    let out = run_hv(cmd, "recorded spawn-status");
    assert_eq!(stdout(&out), "hello from the spawned child\nchild exit status: 0\n");
    let record = std::fs::read_to_string(&log).unwrap();
    let _ = std::fs::remove_file(&log);
    let lines: Vec<&str> = record.lines().collect();
    assert!(lines.iter().all(|l| l.starts_with("fwe-hv ")), "{record}");
    let what = |l: &&str| l.splitn(7, ' ').nth(6).unwrap_or("").to_string();
    let pid = |l: &&str| l.split(' ').nth(3).unwrap_or("").to_string();
    let parent = pid(&lines[0]);
    let has = |p: &str, w: &str| lines.iter().any(|l| pid(l) == p && what(l).starts_with(w));
    assert!(has(&parent, "start "), "{record}");
    let child = lines
        .iter()
        .find_map(|l| what(l).strip_prefix("vfork child ").map(str::to_string))
        .expect("the vfork child is recorded");
    for p in [&parent, &child] {
        for w in
            ["> hv_vm_create", "< hv_vm_create = 0x0", "> hv_vm_destroy", "< hv_vm_destroy = 0x0"]
        {
            assert!(has(p, w), "{p}: {w}\n{record}");
        }
    }
    assert!(has(&child, "fork child starts"), "{record}");
    assert!(has(&child, "execve "), "{record}");
    assert!(has(&parent, "exit 0"), "{record}");
    // A guest that closes every descriptor it can leaves the record's
    // alone: they are fwe's, out of its reach.
    let mut cmd = hv_command().unwrap();
    cmd.arg("--hv-record").arg(format!("file:{}", log.display()));
    cmd.arg(rust_low_guest("fds")).arg("close-all-hard");
    let out = run_hv(cmd, "recorded close-all-hard");
    assert_eq!(out.status.code(), Some(0));
    let closer = std::fs::read_to_string(&log).unwrap();
    let _ = std::fs::remove_file(&log);
    assert!(closer.contains("< hv_vm_destroy = 0x0"), "{closer}");
    assert!(closer.lines().last().is_some_and(|l| l.ends_with(" exit 0")), "{closer}");
    // Every call recorded as begun is recorded as ended, in each process.
    for p in [&parent, &child] {
        let begun = lines.iter().filter(|l| pid(l) == *p && what(l).starts_with("> ")).count();
        let ended = lines.iter().filter(|l| pid(l) == *p && what(l).starts_with("< ")).count();
        assert_eq!(begun, ended, "{p}\n{record}");
    }
}

/// A program with hundreds of file mappings, which fwe's VM backend each
/// keeps a descriptor for: they stay out of the program's reach (a `vfork`
/// child taking over descriptors 3-399 still reaches its parent's memory),
/// and a shared mapping of a file opened read-only follows the file and
/// cannot be made writable.
#[test]
fn hv_many_file_mappings() {
    let prog = build_c("manymaps", Libc::Glibc, true, false);
    let root = libc_rootfs(Libc::Glibc, "glibc-manymaps-nopie");
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    let Some(out) = fwe_hv_in(&root, &prog, &[]) else { return };
    assert_eq!(
        stdout(&out),
        "300 read-only shared mappings; a later write seen: 1 1\n\
         made writable: -1, errno 13\n\
         vfork child after taking descriptors 3-399: exit 10\n"
    );
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// What `fwe --probe hv-map-rules` says on the stand-in: its inferred rule
/// for the host memory `hv_vm_map` takes. The self-hosted `hypervisor` CI
/// job compares the real framework's answers with these.
const STANDIN_MAP_RULES: &str = "\
RW, at most RWX, as RWX: mapped
RW, at most RWX, as R: mapped
R, at most RWX, as RX: mapped
R, at most RW, as RX: mapped
RW, at most RW, as RWX: mapped
R, at most R, as RX: refused
R, at most R, as R: refused
RX, at most RX, as RX: refused
shared entry of read-only memory, as RX: refused
a read-only file, shared, as RX: refused
a read-only file, private, as RX: mapped
unmapped, as R: refused
";

#[test]
fn hv_standin_map_rules() {
    if !matches!(hv_mode(), Some(HvMode::Standin)) {
        return;
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.args(["--hv-standin", "--probe", "hv-map-rules"]);
    let out = run_hv(cmd, "hv-map-rules");
    assert_eq!(stdout(&out), STANDIN_MAP_RULES);
}

/// A panic in fwe on a thread other than the main one ends the whole
/// process, of `SIGABRT`, with the panic shown: a process that lost a
/// helper thread to one would leave the processes waiting on it waiting
/// for good.
#[test]
fn a_panic_on_any_thread_ends_the_process() {
    use std::os::unix::process::ExitStatusExt;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.args(["--probe", "panic-on-thread"]);
    let out = run_vm_bounded_for(cmd, GUEST_TIMEOUT);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.signal(), Some(libc::SIGABRT), "{out:?}");
    assert!(err.contains("the probe's panic on a helper thread"), "{err}");
}

/// A signal blocked while its handler runs is delivered as soon as the
/// handler returns, even to a program that then makes no system calls; and
/// MAP_FIXED over the program's own .bss works.
#[test]
fn signal_unblocked_by_sigreturn_and_fixed_mapping() {
    for name in ["sigmap", "sigmap-pie"] {
        assert_eq!(fwe(&asm_guest(name), &[]).status.code(), Some(0), "{name}");
    }
}

/// Threads in the VM, each on a vCPU of its own: creation and join,
/// per-thread signal masks, `tgkill` to one thread (a host signal and a
/// real-time one), and a timer interrupting one thread's blocking read.
#[test]
fn hv_runs_threads() {
    for name in ["threadtest-low", "pipethread-low", "clone3test-low"] {
        let Some(out) = fwe_hv(&asm_guest(name), &[]) else { return };
        assert_eq!(out.status.code(), Some(0), "{name}");
    }
    for (scenario, want) in [
        ("thread-mask", "handled on the unblocked thread: true\n"),
        (
            "tgkill",
            "signal 12: reader EINTR, handled on it: true\nsignal 40: reader EINTR, handled on it: true\n",
        ),
        ("restart", "read: 1 byte, handler ran 1 time(s)\n"),
    ] {
        let out = fwe_hv(&rust_low_guest("signals"), &[scenario]).unwrap();
        assert_eq!(stdout(&out), want, "{scenario}");
    }
}

/// `execve` re-executes fwe, which picks the backend the new program needs:
/// from the VM to the VM (a low program execs itself), from the VM to the
/// native backend (with close-on-exec honoured), and from the native backend
/// to the VM (real bash runs a low-linked program, from another directory).
#[test]
fn hv_execve_between_backends() {
    let Some(out) = fwe_hv(&rust_low_guest("signals"), &["exec-self"]) else { return };
    assert_eq!(stdout(&out), "hello from the spawned child\n");

    let root = std::env::temp_dir().join(format!("fwe-hv-exec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::copy(asm_guest("execee"), root.join("execee")).unwrap();
    let out = fwe_hv_in(&root, &asm_guest("execer-low"), &[]).unwrap();
    assert_eq!(stdout(&out), "exec target ran\n");
    let _ = std::fs::remove_dir_all(&root);

    let root = debian_root();
    std::fs::copy(asm_guest("hello-low"), root.join("hello-low")).unwrap();
    let mut cmd = hv_command().unwrap();
    cmd.arg("--strace")
        .arg("--root")
        .arg(root)
        .arg(debian_bin("bash"))
        .args(["-c", "cd /lib && /hello-low; echo status=$? cwd=$PWD"])
        .env_clear()
        .env("LD_LIBRARY_PATH", "/lib")
        .env("PATH", "/bin");
    let out = run_hv(cmd, "bash -> vm");
    assert_eq!(stdout(&out), "hello from linux\nstatus=0 cwd=/lib\n");
}

/// `fork` and `vfork` in the VM: the child is a fresh fwe process with a VM
/// of its own, given the parent's memory copy-on-write and its state. The
/// fork scenarios the native backend passes pass here too: fork and wait,
/// signals between parent and child, a fork from a threaded process,
/// resource usage, `posix_spawn` and `vfork` with `execve`, copy-on-write
/// isolation, a snapshot taken at one instant while another thread writes,
/// inherited `epoll` and `timerfd` descriptors, `waitid`, whose child the
/// guest ends with `SIGKILL` (relayed, so the child's VM is torn down before
/// it dies; see docs/hypervisor.md), and a `vfork` child sharing its
/// parent's memory.
#[test]
fn hv_fork_and_vfork() {
    let Some(out) = fwe_hv(&asm_guest("forktest-low"), &[]) else { return };
    assert_eq!(out.status.code(), Some(7));
    for (scenario, want) in [
        ("kill-child", "killed by 15\n"),
        ("notify-parent", "SIGUSR1 from child: true\nexited 0\n"),
        ("sigchld", "SIGCHLD from child: true, status 3\nexited 3\n"),
        ("threaded-fork", "child of a threaded parent\nexited 5\n"),
        (
            "rusage",
            "child used cpu: true\nchild maxrss plausible: true\nown maxrss plausible: true\n",
        ),
        ("spawn", "child said: hello from the spawned child\nchild exit status: 0\n"),
        ("spawn-status", "hello from the spawned child\nchild exit status: 0\n"),
        ("vfork-exec", "hello from the spawned child\nexited 0\n"),
        (
            "fork-cow",
            "child sees the fork-time memory: true\nparent's later writes unseen: true\n\
             child's writes unseen: true\nshared memory shared: true\nexited 0\n",
        ),
        ("fork-epoll", "child's epoll: 1 event(s), data 42\nchild's timer fired: true\nexited 0\n"),
        ("fork-timerfd", FORK_TIMERFD),
        ("fork-snapshot", "consistent snapshots: 8 of 8\n"),
        ("waitid", "exited: true, status 6, pid matches: true\nkilled: true, signal 9\n"),
        ("fork-pipe", "child read 5 bytes, then the end\nexited 0\n"),
    ] {
        let out = fwe_hv(&rust_low_guest("signals"), &[scenario]).unwrap();
        assert_eq!(stdout(&out), want, "{scenario}");
        assert_eq!(out.status.code(), Some(0), "{scenario}");
    }
    let prog = build_c("dynspawn", Libc::Glibc, true, false);
    let root = libc_rootfs(Libc::Glibc, "glibc-spawn-nopie");
    let out = fwe_hv_in(&root, &prog, &[]).unwrap();
    assert_eq!(stdout(&out), VFORK_SHARES);
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// Children made with `CLONE_PARENT` are the creator's parent's: it is
/// told when each ends and reaps each, though it is no subreaper and they
/// are not its children on the host (runc makes a container's init so, in
/// new namespaces, two levels down).
#[test]
fn clone_parent_children_are_their_parents() {
    assert_eq!(
        namespaces("fosters"),
        "then: ECHILD true\nreaped: 3 children, first true, second true, init exited 7\n\
         init's SIGCHLD: true\n"
    );
}

/// A child subreaper adopts the orphans below it: it is their parent, it
/// is sent `SIGCHLD` when one ends, and it reaps it, also one killed
/// outright; a child of its own is not a subreaper.
#[test]
fn subreaper_adopts_orphans() {
    assert_eq!(
        namespaces("subreaper"),
        "subreaper: 1\nchild exited 0\nchild is not a subreaper: true\n\
         orphan's parent is the subreaper: true\nreaped the orphan: true, exited 7\n\
         SIGCHLD from the orphan: true\nthen: -1 errno true\n"
    );
    assert_eq!(
        namespaces("subreaper-kill"),
        "child exited 0\nchild is not a subreaper: true\nproc shows the subreaper: true\n\
         not ended yet: true\nreaped the orphan: true, killed by 9\n"
    );
    // Its SIGCHLD reaches the thread that takes it, while the main thread,
    // also waiting, blocks it.
    assert_eq!(
        namespaces("subreaper-thread"),
        "child exited 0\nchild is not a subreaper: true\norphan adopted: true\n\
         the worker took its SIGCHLD: true\nreaped: true\n"
    );
    // Blocked and read from a signalfd, it ends a `ppoll` that watches a
    // named FIFO too (conmon's wait), which reports its other descriptors
    // as any other wait does.
    assert_eq!(
        namespaces("subreaper-signalfd-fifo"),
        "child exited 0\nchild is not a subreaper: true\norphan adopted: true\n\
         ppoll woke for its SIGCHLD: true\nreaped: true\n\
         with the FIFO, an eventfd writable: true\n"
    );
}

/// A process that becomes a subreaper does not adopt an orphan below it
/// that had its adopter already, unless that adopter is a subreaper below
/// it which then ends; an orphan it adopted that stops and
/// continues is reported to its `wait` (`WUNTRACED`, `WCONTINUED`) and
/// with `SIGCHLD`, once each, as a child's stop and continue are.
#[test]
fn subreaper_adoption_and_stops() {
    assert_eq!(
        namespaces("subreaper-late"),
        "child exited 0\nchild is not a subreaper: true\norphan's parent is another: true\n\
         and stays so: true\nnothing to wait for: true\n"
    );
    assert_eq!(
        namespaces("subreaper-handover"),
        "adopted below: true\nhanded up: true\nreaped: true, killed by 9\n"
    );
    assert_eq!(
        namespaces("subreaper-stop"),
        "child exited 0\nchild is not a subreaper: true\nnothing yet: true\n\
         stopped: true, by 19\nSIGCHLD for the stop: true\nreported once: true\n\
         continued: true\nSIGCHLD for the continue: true\nreaped: true, killed by 9\n"
    );
}

/// A child killed outright while its parent lives is that parent's zombie;
/// once the parent ends, the subreaper is sent `SIGCHLD` for it and reaps
/// it as killed.
#[test]
fn subreaper_adopts_a_killed_zombie() {
    assert_eq!(
        namespaces("subreaper-zombie"),
        "SIGCHLD for the killed orphan: true\nreaped it: true, killed by 9\n"
    );
}

/// A pid namespace's init cannot be killed with `SIGKILL` from inside its
/// namespace, by itself or a child, as Linux shields it.
#[test]
fn pid_namespace_init_is_unkillable_from_inside() {
    assert_eq!(
        namespaces("init-unkillable"),
        "init kills itself: 0\nchild kills init: 0\ninit lives\ninit exited 4\n"
    );
}

/// A pid namespace's init adopts the orphans in it, and when it ends, or
/// is killed, the rest of its namespace is killed, before its parent's
/// `wait` reports it.
#[test]
fn pid_namespace_init_reaps_and_ends_its_namespace() {
    assert_eq!(
        namespaces("pid-orphan"),
        "child exited 0\nchild is not a subreaper: true\norphan's parent: 1\n\
         init reaped the orphan: true, exited 5\ninit exited 0\n"
    );
    assert_eq!(
        namespaces("init-death"),
        "init exited 3: the rest ended first: true\ninit killed by 9: the rest ended first: true\n"
    );
}

/// A pid namespace's init killed from outside fwe, by the host's
/// `SIGKILL`, which it cannot see coming, takes its namespace with it at
/// once, before its parent reaps it.
#[test]
fn pid_namespace_ends_with_an_init_killed_from_outside() {
    let file = std::env::temp_dir()
        .join(format!("fwe-ns-{}-init-killed", std::process::id()))
        .join("tmp/init-pid");
    let killer = std::thread::spawn(move || {
        for _ in 0..3000 {
            if let Some(pid) = std::fs::read_to_string(&file).ok().and_then(|s| s.parse().ok()) {
                // SAFETY: [ffi] plain call, to the guest's init (a host pid in
                // fwe's initial pid namespace).
                unsafe { libc::kill(pid, libc::SIGKILL) };
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    });
    let out = namespaces("init-killed");
    assert!(killer.join().unwrap());
    assert_eq!(out, "the rest ended unreaped: true\ninit killed by 9\n");
}

/// Run one scenario of the `containers` guest in a root filesystem of its
/// own (`/tmp`, and `/etc` with `marker`) and return its output.
fn containers(scenario: &str) -> String {
    let root = std::env::temp_dir().join(format!("fwe-ct-{}-{scenario}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["tmp", "etc"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::write(root.join("etc/marker"), "marked\n").unwrap();
    std::fs::copy(rust_guest("containers"), root.join("containers")).unwrap();
    if scenario == "exec-low" {
        std::fs::copy(rust_low_guest("hello"), root.join("lowprog")).unwrap();
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace=failures")
        .arg("--root")
        .arg(&root)
        .arg(root.join("containers"))
        .arg(scenario);
    let out = run_bounded(cmd);
    eprintln!("--- containers {scenario} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(out.status.code(), Some(0), "{scenario}: {}", stdout(&out));
    stdout(&out)
}

/// A user's own user namespace, whose root is the user: a program run
/// there is root's, with every capability (root is uid 0 of the process's
/// namespace, not of the initial one).
#[test]
fn root_of_a_users_namespace_keeps_capabilities_across_exec() {
    assert_eq!(
        containers("userns-exec"),
        "root of its namespace: euid 0 CapEff:\t000001ffffffffff\n"
    );
}

/// A user namespace a user made is the user's to join (it has every
/// capability there), not another user's.
#[test]
fn a_users_namespace_is_its_makers_to_join() {
    assert_eq!(containers("userns-join"), "its maker joins: ok\nanother user joins: EPERM\n");
}

/// Capabilities are namespaced: a user's own user namespace gives it every
/// capability over what that namespace owns, and none over root's file,
/// root's process, the host name, global sysctls or BPF; in its own mount
/// namespace it mounts, but the mounts it was given keep their flags and
/// stay attached.
#[test]
fn capabilities_in_a_user_namespace_cover_what_it_owns() {
    assert_eq!(
        containers("userns-scope"),
        "unshare: ok euid 0\nroot's file: EACCES\nroot's process: EPERM\nhost name: EPERM\n\
         owner of the host's UTS: EPERM\nglobal sysctl: EACCES\nbpf: EPERM\nmount: ok\n\
         remount clearing nosuid: EPERM\n\
         umount a given mount: EINVAL\nown UTS: ok host name: ok\n\
         its owner is its user namespace: true\n"
    );
}

/// Who can trace whom, as Linux's `ptrace_may_access` with Yama (scope 1,
/// the default) and Landlock decide it for a user without capabilities:
/// its own child (`TracerPid` then names it), not an undumpable one, not a
/// sibling unless the sibling names it (`PR_SET_PTRACER`), and nothing
/// from inside a Landlock domain its target is outside. Yama's scope is
/// root's to set.
#[test]
fn ptrace_access_follows_linux_and_yama() {
    assert_eq!(
        containers("ptrace-access"),
        "its child: ok, shown as its tracer true\nan undumpable child: EPERM\n\
         a sibling, unnamed: EPERM\na sibling, named by it: ok\nptrace_scope by a user: EPERM\n\
         from a Landlock domain: EPERM\nptrace_scope: 1\n"
    );
}

/// What a Landlock domain withholds beyond the calls it checks: a file
/// opened without the right to truncate cannot be truncated through any
/// descriptor of it, a dup, `F_DUPFD`, or one passed to a process outside
/// the domain; a device opened without `IOCTL_DEV` takes only the requests
/// any holder can make; a domain restricting files cannot mount; a
/// signal to a process group or to every process spares those outside a
/// signal-scoped domain; a datagram to an abstract socket bound outside an
/// abstract-scoped domain is refused.
#[test]
fn landlock_follows_open_files_signals_mounts_and_datagrams() {
    assert_eq!(
        containers("landlock-gaps"),
        "restricted: ok\nftruncate: EACCES dup EACCES F_DUPFD EACCES\n\
         ftruncate on a tmpfs: EACCES\n\
         a device's ioctl: EACCES, FIOCLEX ok\nmount: EPERM\n\
         ftruncate where it was passed: EACCES\nftruncate of its own: ok\n\
         kill(0): ok, kill(-1): ok, the one outside untouched\n\
         abstract datagram: sendto EPERM, sendmsg EPERM\n"
    );
}

/// File capabilities (`security.capability`): only revisions 2 and 3, of
/// their sizes, can be written (`EINVAL`); a change of owner and a write
/// remove them, as Linux's `chown` and `write` do; written in a user
/// namespace they are kept for its root, revision 2 there and revision 3
/// naming that root outside.
#[test]
fn file_capabilities_are_checked_and_cleared() {
    assert_eq!(
        containers("filecaps"),
        "revision 1: EINVAL\nbad size: EINVAL\nset: ok read: rev 2 size 20\n\
         after chown: ENODATA\nafter a write: ENODATA\n\
         in a user namespace: set ok read rev 2 size 20\noutside it: rev 3 size 24\n"
    );
}

/// seccomp beyond allowing and refusing: `Seccomp_filters` counts the
/// filters; `SECCOMP_RET_LOG` writes an audit record to the kernel log
/// (`syslog`); `SECCOMP_RET_TRACE` stops a tracer that set
/// `PTRACE_O_TRACESECCOMP` with `PTRACE_EVENT_SECCOMP` and the filter's
/// data, then the call goes on, and fails with `ENOSYS` without one.
/// `capget` reads another process's sets; a ping socket takes a group in
/// `net.ipv4.ping_group_range`, a raw one `CAP_NET_RAW`; the security
/// sysctls are there at Linux's defaults.
#[test]
fn seccomp_logs_and_traces_and_security_sysctls() {
    assert_eq!(
        containers("seccomp-more"),
        "Seccomp_filters:\t2\nlogged in the kernel log: true\ntraced, no tracer: ENOSYS\n\
         seccomp stop: event 7 signal 5 data 42\ntraced call returns: true\n\
         capget of another: ok effective 0x0\n\
         ping socket, default range: EACCES\nping socket, every group: ok\n\
         raw socket without CAP_NET_RAW: EPERM\n\
         kernel/unprivileged_bpf_disabled: 2\nkernel/yama/ptrace_scope: 1\nfs/suid_dumpable: 0\n"
    );
}

/// An eBPF socket filter reads the packet's bytes (`bpf_skb_load_bytes`)
/// and decides on each message whichever call sends it: `write`,
/// `sendto`, `writev` and `sendmsg` each report the whole length sent,
/// and only what the filter keeps arrives.
#[test]
fn socket_filters_read_packets_on_every_send() {
    assert_eq!(
        containers("socket-filter"),
        "loaded: true attached: ok\nwrite of x-write: 7\nwrite of k-write: 7\n\
         sendto of x-sendto: 8\nsendto of k-sendto: 8\nwritev of x-writev: 8\n\
         writev of k-writev: 8\nsendmsg of x-sendmsg: 9\nsendmsg of k-sendmsg: 9\n\
         received: k-write k-sendto k-writev k-sendmsg\n"
    );
}

/// A classic socket filter (`SO_ATTACH_FILTER`) keeps what it returns of
/// each message, one returning 0 drops everything (as Docker reserves a
/// port with), `SO_DETACH_FILTER` takes it off, and a malformed one is
/// refused.
#[test]
fn classic_socket_filters_drop_what_they_refuse() {
    assert_eq!(
        containers("classic-filter"),
        "no x: ok\nreceived: k-first\ndrop all: ok\nreceived: \ndetached: ok\n\
         received: x-third k-third\nmalformed: EINVAL\n"
    );
}

/// An eBPF array map: a socket filter counts messages in it through the
/// pointer its lookup returns; the map's descriptor, a duplicate of it and
/// a fork child's all reach the same element, which the parent sees the
/// child change. The map and the program are anonymous inodes.
#[test]
fn bpf_maps_are_shared_by_programs_duplicates_and_children() {
    assert_eq!(
        containers("bpf-map"),
        "map: true anon_inode:bpf-map mode 600
program: true anon_inode:bpf-prog
\
         attached: ok
counted: ok 3
through a duplicate: ok 3
child sees 3
\
         after the child: ok 10
"
    );
}

/// `BPF_OBJ_GET_INFO_BY_FD`, as runsc reads it to find its device filter
/// again: a map's shape, flags and name; a device program's type, name,
/// license, loader, instructions and tag, cut to a shorter structure and
/// refusing a longer one with more set. Attached to a cgroup, the program
/// found by its identity is the same program; `BPF_F_REPLACE` needs
/// `BPF_F_ALLOW_MULTI` and an attached program to replace, and one program
/// is attached once.
#[test]
fn bpf_objects_tell_their_information() {
    assert_eq!(
        containers("bpf-info"),
        "map info: ok len 88 type 1 sizes 8 8 entries 4 flags 1 name counts id set true\n\
         a map named with a dash: EINVAL\n\
         program info: ok len 232 type 15 name dev_filter gpl 0 uid 0 xlated 16 same true \
         tag as fdinfo true loaded true\n\
         a shorter structure: (\"ok\", 8)\na longer one with more set: E2BIG\n\
         of another file: EINVAL\nof no descriptor: EBADFD\nattached: ok\nagain: EEXIST\n\
         found by identity: true same id true name dev_filter load time true\n\
         replace without multi: EINVAL\nreplace one not attached: EINVAL\n\
         replace one not attached: ENOENT\nreplaced: ok\nquery: ok count 1 the new one true\n\
         detached: ok\ncgroup removed: ok\n"
    );
}

/// A program only the VM can run (linked below 4 GiB), where there is no
/// VM (no stand-in, no entitlement): `execve` fails with `ENOEXEC` while the
/// caller is intact, and the caller goes on.
#[test]
fn exec_of_a_vm_program_without_a_vm_fails_cleanly() {
    assert_eq!(containers("exec-low"), "exec: ENOEXEC, and on\n");
}

/// What a program gives the user who runs it: file capabilities
/// (`security.capability`, as `newuidmap` has `cap_setuid+ep`) raise its
/// capabilities, a set-user-ID root program its effective uid and with it
/// every capability; under `no_new_privs`, or traced by a tracer without
/// `CAP_SYS_PTRACE`, neither.
#[test]
fn programs_grant_file_capabilities_and_set_ids() {
    assert_eq!(
        containers("execprivs"),
        "setcap: ok\ncapped: euid 1000 CapEff:\t0000000000000080\n\
         set-uid: euid 0 CapEff:\t000001fffdffffff\n\
         capped, no_new_privs: euid 1000 CapEff:\t0000000000000000\n\
         set-uid, no_new_privs: euid 1000 CapEff:\t0000000000000000\n\
         set-uid, traced by a privileged tracer: euid 0 CapEff:\t000001fffdffffff\n\
         set-uid, traced by an unprivileged tracer: euid 1000 CapEff:\t0000000000000000\n\
         capped, traced by an unprivileged tracer: euid 1000 CapEff:\t0000000000000000\n\
         dumpable after setuid: 0\n\
         a user's mknod: whiteout ok, device EPERM\n\
         /proc owners: theirs Ok(1000), opened Ok(1000), own Ok(0)\n"
    );
}

/// What a program is told of its credentials as it starts (`AT_UID` to
/// `AT_EGID`, the guest's ids), and `AT_SECURE` after an exec that raised
/// privilege (a set-user-ID root program, file capabilities, run by a
/// user): glibc then starts in secure mode and drops `LD_LIBRARY_PATH`.
#[test]
fn privilege_raising_programs_start_in_secure_mode() {
    let root = libc_rootfs(Libc::Glibc, "secure");
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    std::fs::copy(rust_guest("containers"), root.join("containers")).unwrap();
    std::fs::copy(build_c_dynamic("secure", Libc::Glibc, true), root.join("secure")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace=failures").arg("--root").arg(&root).arg(root.join("containers"));
    cmd.arg("secure-exec");
    let out = run_bounded(cmd);
    eprintln!("--- secure-exec stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        stdout(&out),
        "root: uid 0 euid 0 gid 0 egid 0 secure 0 LD_LIBRARY_PATH /nowhere\n\
         user: uid 1000 euid 1000 gid 0 egid 0 secure 0 LD_LIBRARY_PATH /nowhere\n\
         user, set-uid: uid 1000 euid 0 gid 0 egid 0 secure 1 LD_LIBRARY_PATH (removed)\n\
         user, capped: uid 1000 euid 1000 gid 0 egid 0 secure 1 LD_LIBRARY_PATH (removed)\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// Extended attributes by Linux's namespaces: set, created once, read
/// (and measured), listed, removed; `system.` (ACLs) and a name in no
/// namespace are not kept; `user.` ones are for files, not links.
#[test]
fn extended_attributes() {
    assert_eq!(
        containers("xattr"),
        "user: ok\ntrusted: ok\nagain, create: EEXIST\nacl: EOPNOTSUPP\n\
         no namespace: EOPNOTSUPP\nget: y\nsize: 1\nmissing: ENODATA\n\
         list: trusted.overlay.opaque user.a\nremove: ok\nuser on a link: EPERM\n\
         trusted on a link: ok\n"
    );
}

/// An overlay mount: lookups and listings merge the layers; a write copies
/// the file up, a removal leaves a whiteout, a directory a lower layer has
/// cannot be renamed, a directory made again hides the lower one's
/// entries; a file opened in a lower layer and changed through its
/// descriptor is copied up; the lower layers are never changed. Without an
/// upper layer an overlay is read-only, and an option fwe lacks is refused.
#[test]
fn overlay_mounts() {
    // Of host directories, of a tmpfs's (fwe's store), and of each over the
    // other: the same overlay.
    for scenario in ["overlay", "overlay-tmpfs", "overlay-upper-tmpfs", "overlay-lower-tmpfs"] {
        assert_eq!(
            containers(scenario),
            "mount: ok\na: lower1\nd: x y z\na written: lower1+ lower: lower1 upper: lower1+\n\
             unlink: ok\ngone: ENOENT lower: g whiteout: true 0\nrename a lower dir: EXDEV\n\
             rename a file: ok\nd: x2 y z lower: x y\nrmdir full: ENOTEMPTY\nrmdir: ok\n\
             made again: ok holds: []\nopaque in upper: y\n\
             opaque through the overlay: EOPNOTSUPP\nfchmod: ok\ne: 600 lower: 644 upper: 600\n\
             f_type: 0x794c7630\nmountinfo: true\nfilesystems: true\n\
             bind over a whiteout: ok a socket: true\nroot: a d deep sub\n\
             upper: a d deep gone sub\numount: ok\nread-only mount: ok a: lower1+\nwrite: EROFS\n\
             metacopy: EINVAL\n",
            "{scenario}"
        );
    }
}

/// What an overlay's lower layer was found to hold is every process's
/// while the overlay is mounted, as on Linux: a program started after a
/// lower file was removed behind the mount's back still finds it (fwe
/// keeps it in memory every fwe process shares); a fresh mount of the same
/// directories does not.
#[test]
fn overlay_lower_layers_are_kept_for_every_process() {
    assert_eq!(
        containers("overlay-kept"),
        "mount: ok\nlooked at: found\nanother program: found\numount: ok\n\
         mounted again: ok\na fresh mount: missing\n"
    );
}

/// inotify through an overlay, as LTP's inotify07 and inotify08 watch: a
/// directory's watch hears a lower file in it changed (copied up to be),
/// and a lower file's watch hears it written, of host layers and of a
/// tmpfs's alike.
#[test]
fn overlay_files_are_watched_across_copy_up() {
    for scenario in ["overlay-inotify", "overlay-inotify-tmpfs"] {
        assert_eq!(
            containers(scenario),
            "mount: ok\nevents: dir 0x4 x, file 0x2 , h 0x4 , h 0x20 , h 0x8 , h 0x20 , h 0x8 \nlower: f upper: g\n",
            "{scenario}"
        );
    }
}

/// What container runtimes ask beyond the namespaces, as containerd's shim
/// and runc ask it: an `O_PATH` descriptor of a FIFO is no reader of it and
/// stats as it; a FIFO's open waits for its other end while the process's
/// other threads run on, and its reader sees its writer go in `epoll` and
/// `poll`; `/proc` shows namespace links as their namespaces, `fdinfo`,
/// another process's descriptors, `oom_score_adj` (inherited), and is
/// procfs to `fstatfs`; `SO_PEERCRED`; `shutdown` once the peer has gone;
/// `CLONE_PARENT`; `AT_EMPTY_PATH`; a BPF program of another type loads but
/// is not attached; limits set with `prlimit` from outside; netlink of a
/// network namespace's `lo` (given its address, as bubblewrap gives it,
/// and brought up), and in the host's, the host's loopback, up and kept
/// so.
#[test]
fn container_runtime_calls() {
    assert_eq!(
        containers("runtime-calls"),
        "stat \"\": ENOENT\nwriter with only an O_PATH: ENXIO\nO_PATH fstat is a FIFO: true\n\
         its link: /tmp/ff\nanother thread ran\nopened the FIFO: true\ndata: 1\n\
         writer gone: 1 hup true\npoll: hup true\nthen: 0\nns inode matches: true\n\
         fdinfo: true\nproc fstatfs: 0x9fa0\noom: 500 child's fd 9: /etc/marker\n\
         prlimit of the child: ok\nchild: oom 500 nofile 100 200\npeer: self true uid 0\n\
         shutdown after the peer: ok\nCLONE_PARENT's parent is the grandparent: true\n\
         linkat AT_EMPTY_PATH: ok\nfchownat AT_EMPTY_PATH: ok\nskb program loads: true type 8: true\n\
         attached as a device program: EINVAL\nnetlink outside: true lo flags 0x10049, set down -1\n\
         netlink inside: true\nlo flags: 0x8\naddress added: 0\nadded again: -17\n\
         another address: -95\nset up: 0\nlo flags then: 0x10049\n"
    );
}

/// Descriptor edges container runtimes reach: an `O_PATH | O_NOFOLLOW`
/// descriptor of a symbolic link (its stat, link, close-on-exec, fdinfo,
/// access and times through `AT_EMPTY_PATH`); `epoll` reporting one event
/// per descriptor, one-shot entries once until re-armed, and a FIFO's
/// writers gone once to one-shot and edge-triggered entries, nothing
/// taken from its reader by another process waiting on it, no hang-up for
/// another process taking its data as it comes or reading its end, and
/// the hang-up once a reader killed as it read is a zombie; a blocking
/// open of a FIFO another reader holds, its writers gone, waiting for a
/// writer; no hang-up for a reader opened with no writer there until one
/// has come; a signal ending a wait on a FIFO; `oom_adj`'s scale, the floor a privileged write
/// sets, and another user's `/proc` files.
#[test]
fn container_descriptor_edges() {
    assert_eq!(
        containers("fd-edges"),
        "link: true S_IFLNK true\nreadlinkat \"\": target-x\n\
         readlinkat \"\" of a file: ENOENT\ncloexec: 0 1\nfdinfo O_PATH: true\n\
         faccessat2 \"\": ok bad flags: EINVAL\nutimensat \"\": ok\nlink's mtime: 2000\n\
         events: 1 bits 0x5\none-shot: 1 0 re-armed 1\nFIFO one-shot: 1 hup true then 0\n\
         FIFO edge-triggered: 1 hup true then 0\nFIFO level-triggered: 1 then 1\n\
         reader got: 200\n\
         FIFO taken from by another process: false hang-ups 0, then hup true\n\
         FIFO reader killed as it reads: hup true\n\
         FIFO held, its end read (0): a blocking open waits true, a writer lets it through true, \
         the holder hung up true\n\
         FIFO opened with no writer: hup false, after its read (0) false, after a writer true\n\
         ppoll: EINTR\nepoll_wait: EINTR\n\
         oom_adj 15: 1000 500: 8 -17: -1000\n\
         user: below the floor EACCES above ok parent's EACCES\n\
         child's Uid: 1000 1000 1000 1000; root opens its oom_score_adj: ok\n"
    );
}

/// An overlay keeps its layers' own directories theirs, makes nothing for
/// `O_PATH`, follows a directory moved since it was opened, keeps a
/// descriptor on its own file when another is renamed over it, reads a
/// listing on across its directory's copy-up and seeks in it, hides what a
/// whiteout hid when directories are exchanged, refuses a whiteout made by
/// hand, never writes a lower layer through a descriptor that outlived the
/// mount, and refuses an upper layer in a read-only mount.
#[test]
fn overlay_edge_cases() {
    // Of host directories, and of a tmpfs's (fwe's store).
    for scenario in ["overlay-edges", "overlay-edges-tmpfs"] {
        assert_eq!(
            containers(scenario),
            "mount: ok\nlayer's own: true not upper: true\nO_PATH|O_CREAT: ENOENT then: ENOENT\n\
             moved dir: true\nrenamed over: ESTALE still reads: lower\n\
             listing across copy-up: 8 entries, 8 distinct\nseek to 3: true\n\
             exchange: ok h holds: []\nmknod 0:0: EPERM\nafter unmount: upper true lower false\n\
             read-only upper: EROFS\n",
            "{scenario}"
        );
    }
}

/// Root passes permission bits, also of modes that deny every access, which
/// `stat` shows as they are; a process without the capabilities is held to
/// them.
#[test]
fn root_passes_permission_bits() {
    assert_eq!(
        containers("modes"),
        "dir: 555\nroot makes a file in it: ok\nfile: 0\nroot writes it: ok\n\
         user reads it: EACCES\nuser makes a file: EACCES\ndir after chmod: 755\n"
    );
}

/// Two processes reading one `SOCK_SEQPACKET` socket at once each take
/// whole messages, though they arrive in pieces; a child forked while a
/// thread of its parent waits in a receive on a socket receives from it.
#[test]
fn seqpacket_shared_between_processes() {
    assert_eq!(
        containers("seqpacket-shared"),
        "whole: 40 torn: 0\nthread got: 5\nchild got one: true\n"
    );
}

/// A listening `SOCK_SEQPACKET` Unix socket: messages keep their
/// boundaries, one longer than the buffer is cut (`MSG_TRUNC`), and the
/// peer's close is end-of-file that `epoll` reports.
#[test]
fn seqpacket_listener() {
    assert_eq!(
        containers("seqpacket"),
        "bind: ok\ngot 3 \"one\" cut false\ngot 3 \"two\" cut false\n\
         got 5 \"hello\" cut true\nnothing yet: 0\npeer gone: 1 in true hup true\n\
         end of file: 0\n"
    );
}

/// `SOCK_SEQPACKET` messages bigger than a host socket's default buffers
/// are sent and taken without blocking, and looked at whole first; a bad
/// buffer is `EFAULT`; a socket passed with `SCM_RIGHTS` is one of its kind
/// in the receiver too.
#[test]
fn seqpacket_large_peeked_and_passed() {
    assert_eq!(
        containers("seqpacket-more"),
        "non-blocking send: 20000\npeek: 20000 same true\ntake: 20000 same true\n\
         nothing left: -1\nbad buffer: -1 EFAULT\npassed: 1\nreceived socket type: 5\n\
         through it: 2 \"m1\"\nthrough it: 3 \"m22\"\n"
    );
}

/// `/proc/self/fd/N`, `cwd` and `root` lead out of `/proc` in the middle of
/// a path, as Linux's magic links do.
#[test]
fn proc_magic_links() {
    assert_eq!(
        containers("proc-links"),
        "made through the fd: ok\nthere: true\nthrough cwd: marked\nthrough root: marked\n\
         cwd: /etc\n"
    );
}

/// A network namespace has sysctls of its own, checked as Linux checks
/// them, a new one's from Linux's defaults; root sets the initial one's.
#[test]
fn network_namespace_sysctls() {
    assert_eq!(
        containers("sysctl"),
        "initial: 1 0\ninitial write: ok\nnew: 1 0\n\
         set: 0 2147483647\nbackwards: 1 0\ninitial after: 0 0\n\
         listed: [\"ping_group_range\"]\n"
    );
}

/// A Unix socket's node has the socket's mode (every bit, or what `fchmod`
/// gave it) less the umask, and a path under a long root binds and
/// connects.
#[test]
fn unix_socket_nodes() {
    assert_eq!(
        containers("sockets"),
        "plain: 755\nfchmod 660: 640\nlong bind: ok\nlong connect: ok\nmissing: ENOENT\n"
    );
}

/// `--strace-file` traces every process of a run to one file, each line
/// naming its process, the time and the thread: here a parent and the
/// child it forks; and `--strace=failures,NAME` traces the calls that fail and every call
/// NAME names, in the child as in its parent.
#[test]
fn strace_file_follows_children() {
    let root = std::env::temp_dir().join(format!("fwe-trace-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    std::fs::copy(rust_guest("containers"), root.join("containers")).unwrap();
    let log = root.with_extension("log");
    let traced = |strace: &str| {
        let _ = std::fs::remove_file(&log);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg(strace)
            .arg(format!("--strace-file={}", log.display()))
            .arg("--root")
            .arg(&root)
            .arg(root.join("containers"))
            .arg("modes");
        let out = run_bounded(cmd);
        let trace = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_file(&log);
        assert_eq!(out.status.code(), Some(0));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("mkdirat("), "traced to stderr");
        trace
    };
    let trace = traced("--strace");
    let some = traced("--strace=failures,setuid");
    let _ = std::fs::remove_dir_all(&root);
    let pids: std::collections::BTreeSet<&str> =
        trace.lines().filter_map(|l| l.strip_prefix("[fwe ")?.split(']').next()).collect();
    assert_eq!(pids.len(), 2, "{pids:?}");
    assert!(trace.contains("setuid("), "the child's calls are there");
    // `HH:MM:SS.uuuuuu` and `t<tid>` after the process.
    for line in trace.lines() {
        let mut words =
            line.split_once("] ").map(|(_, rest)| rest.split(' ')).into_iter().flatten();
        let shaped =
            words.next().is_some_and(|t| {
                t.len() == 15
                    && t.char_indices().all(|(i, c)| match i {
                        2 | 5 => c == ':',
                        8 => c == '.',
                        _ => c.is_ascii_digit(),
                    })
            }) && words.next().and_then(|t| t.strip_prefix('t')?.parse::<u32>().ok()).is_some();
        assert!(shaped, "{line}");
    }
    assert!(some.contains("setuid("), "{some}");
    assert!(trace.lines().any(|l| l.contains(" = 0x") && !l.contains("setuid(")));
    for line in some.lines().filter(|l| l.contains(" = 0x")) {
        assert!(line.contains("setuid("), "a call that succeeded, not named: {line}");
    }
}

/// Run C guest `name` (built against glibc) as root in a glibc root
/// filesystem with `/tmp`, with `args` and the variables `env` added to
/// its environment: its output and status.
fn run_c_guest(name: &str, args: &[&str], env: &[(&str, &str)]) -> Output {
    let prog = build_c_dynamic(name, Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, name);
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).args(args).envs(env.iter().copied());
    let out = run_bounded(cmd);
    eprintln!("--- {name} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&root);
    out
}

/// Sysctls: the socket buffer limits are there, each user namespace has
/// its own namespace limits (none until set), which creation is held to
/// (`ENOSPC`), as it is to Linux's nesting depth, and `listen` holds its
/// backlog to `net.core.somaxconn`.
#[test]
fn sysctls_limit_namespaces_and_listen() {
    let out = run_c_guest("sysctls", &[], &[]);
    assert_eq!(
        stdout(&out),
        "/proc/sys/net/core/rmem_max: 212992\n\
         /proc/sys/net/core/wmem_max: 212992\n\
         /proc/sys/user/max_user_namespaces: 127414\n\
         /proc/sys/kernel/random/poolsize: 256\n\
         random is a directory: 1\n\
         nested user namespaces: 33, then errno 28\n\
         /proc/sys/user/max_user_namespaces: 2147483647\n\
         set max_net_namespaces 0: 0\n\
         new net namespace: 28\n\
         set max_user_namespaces 1: 0\n\
         first new user namespace: 0\n\
         second new user namespace: 28\n\
         /proc/sys/net/core/somaxconn: 1\n\
         queued with somaxconn 1: few\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// Namespaces: a single-threaded process unshares its thread group,
/// signal handlers and memory (with another thread, `EINVAL`);
/// `NS_GET_USERNS` of a UTS namespace gives the user namespace it was
/// made in (and `EPERM` for one out of reach); another process's
/// `/proc/<pid>/cgroup` is shown from the reader's cgroup namespace.
#[test]
fn namespaces_owners_unshare_and_cgroup_paths() {
    let out = run_c_guest("nsprocs", &[], &[]);
    assert_eq!(
        stdout(&out),
        "single-threaded: thread 0 sighand 0 vm 0\n\
         with a thread: thread 22 sighand 22 vm 22\n\
         uts owner is the user namespace it was made in: 1\n\
         an initial namespace's owner, from below: 1\n\
         own: 0::/\n\
         sibling's: 0::/../b\n\
         the root's: 0::/../..\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// cgroups: `cgroup.max.depth` and `cgroup.max.descendants` hold `mkdir`
/// (`EAGAIN`); no threaded cgroups (`EOPNOTSUPP`); `pids.max` holds
/// threads as well as forks, `pids.events` counting the refusals;
/// `cgroup.threads` lists threads; a freeze holds the cgroups below and
/// whoever joins or is forked into one; moves need write access to the
/// common ancestor's `cgroup.procs` and stay in the cgroup namespace;
/// a cgroup's directory takes no file and loses none but by the kernel,
/// and is never renamed (`EACCES`, `EPERM`), an open to cut cuts nothing,
/// and the mount is cgroup2's; and there is no cgroup v1 (`ENODEV`).
#[test]
fn cgroups_limits_freeze_and_delegation() {
    let out = run_c_guest("cgroups", &[], &[]);
    assert_eq!(
        stdout(&out),
        "max.depth x: -22\n\
         mkdir depth 1: 0\n\
         mkdir depth 2: 11\n\
         mkdir past descendants: 11\n\
         cgroup.type: domain\n\
         type threaded: -95, type junk: -22\n\
         file made: 13\n\
         file removed: 1\n\
         cgroup renamed: 1\n\
         cgroup.max.depth: 7\n\
         filesystem: 63677270\n\
         cgroup.threads lists the threads: 2\n\
         thread past pids.max: 11\n\
         fork past pids.max: 11\n\
         p/pids.events: max 2\n\
         thread within pids.max: 0\n\
         thread past RLIMIT_NPROC: 11\n\
         thread within RLIMIT_NPROC: 0\n\
         member frozen: T\n\
         f/k/cgroup.events: populated 1\nfrozen 1\n\
         f/k/cgroup.events: populated 1\nfrozen 1\n\
         still frozen under a frozen parent: T\n\
         joined a frozen cgroup: T\n\
         forked into a frozen cgroup: T\n\
         thawed: 1\n\
         unprivileged, common ancestor not writable: 13\n\
         common ancestor writable: 0\n\
         out of the cgroup namespace: 2\n\
         cgroup v1 mount: 19\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// /proc: the host's memory in `/proc/meminfo` and `sysinfo`, `cpuinfo` in
/// Linux's arm64 format, the process's `environ`, `limits`, `statm`, `io`,
/// `comm` and host name written as Linux writes them, another process's
/// `cwd`, `environ`, `limits` and `mountinfo` (and `EACCES` for what only
/// a tracer reads, to one that cannot trace it), `/proc/net`, the
/// link counts of directories (a process's `task` 2 and its threads), and
/// the host's process 1, `launchd`, which fwe does not run: its name and
/// status as the host tells them, owned by `nobody` (another user's), with
/// no arguments (the host keeps them from other users).
#[test]
fn proc_files_programs_read() {
    let out = run_c_guest("procfiles", &[], &[("FWE_PROC", "1")]);
    let text = stdout(&out);
    let (head, tail) = text.split_once("if_inet6: ").unwrap_or((&text, ""));
    assert_eq!(
        head,
        "task links, one thread: 3\ntask links, two threads: 4\n\
         process directory has subdirectories: 1\n\
         meminfo is sysinfo's: 1, procs counted: 1\n\
         cpuinfo: cpus 1, BogoMIPS 1, Features fp asimd 1, BHID 0\n\
         environ has FWE_PROC=1: 1\n\
         limits: Limit                    | open files 1\n\
         statm words: 7\n\
         open statm's link is its pid's: 1\n\
         io read_bytes: 1\n\
         comm write: 0\n\
         comm now: renamed\nname: renamed\n\
         hostname in the initial namespace: 1\n\
         hostname in a new one: 0\n\
         uname nodename: inner\n\
         child's cwd: /tmp\n\
         child's environ has FWE_PROC=1: 1\n\
         child's limits: 1\n\
         child's mountinfo is ours: 1\n\
         unprivileged environ: 13\n\
         unprivileged maps: 13\n\
         unprivileged io: 13\n\
         unprivileged limits: 0\n\
         unprivileged cwd: 13\n\
         /proc/net: self/net\n\
         listen: 1\n\
         tcp lists it: 1\n\
         unix lists it: 1\n\
         dev: 1\n"
    );
    assert_eq!(
        tail,
        format!(
            "00000000000000000000000000000001 01 80 10 80       lo\nroute: {:<127}\n\
             process 1's files: cmdline comm stat status\n\
             process 1's comm: launchd\n\
             process 1's cmdline bytes: 0\n\
             process 1's uid and parent: 65534 0\n",
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"
        )
    );
    assert_eq!(out.status.code(), Some(0));
}

/// Linux 6.x calls: the `*xattrat` calls, the futex2 calls, `kcmp`,
/// `process_madvise`, `clone3`'s `set_tid` in fwe's pid namespaces and
/// `PR_SET_VMA` names; and `ENOSYS` for the features fwe's kernel is built
/// without (modules, io_uring, perf events, fanotify, userfaultfd).
#[test]
fn newer_system_calls() {
    let out = run_c_guest("newcalls", &[], &[]);
    assert_eq!(
        stdout(&out),
        "setxattrat: 0\n\
         getxattrat: 5 value\n\
         getxattrat with flags: -22\n\
         small args: -22\n\
         listxattrat has it: 1\n\
         getxattrat of the descriptor: 5 value\n\
         removexattrat: 0, again: -61\n\
         unknown at flags: -22\n\
         futex_wait woken: 0, word 1\n\
         futex_wait on a changed word: -11\n\
         64-bit futex: -22\n\
         futex_wake with none waiting: 0\n\
         futex_requeue: 0\n\
         futex_requeue on a changed word: -11\n\
         kcmp dup: 0, pipe dup: 0, two pipe ends differ: 1\n\
         same file opened twice: 1, duplicated: 0\n\
         bad descriptor: -9, bad type: -22\n\
         own memory: 0, a child's: 1, inherited pipe: 0\n\
         process_madvise: 98304\n\
         destructive advice: -22, flags: -22, not a pidfd: -9\n\
         PR_SET_VMA: 0\n\
         bad name: 22\n\
         maps names it: 1\n\
         set_tid in the host's namespace: -1\n\
         set_tid other than 1 with no init: -22\n\
         chosen pid: 42\n\
         taken: -17, too many: -22\n\
         init made: 1\n\
         modules: -38 -38 -38\n\
         io_uring -38, perf -38, fanotify -38, userfaultfd -38\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// Run one scenario of the `fsrules` guest in a root filesystem of its own
/// (`/tmp`) and return its output.
fn fsrules(scenario: &str) -> String {
    fsrules_with(scenario, &[])
}

/// [`fsrules`] with more arguments.
fn fsrules_with(scenario: &str, args: &[&str]) -> String {
    fsrules_then(scenario, args, |_| {})
}

/// [`fsrules_with`], then `check` of the root filesystem it ran in.
fn fsrules_then(scenario: &str, args: &[&str], check: impl FnOnce(&Path)) -> String {
    let root = std::env::temp_dir().join(format!("fwe-fsr-{}-{scenario}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    std::fs::copy(rust_guest("fsrules"), root.join("fsrules")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--strace=failures").arg("--root").arg(&root).arg(root.join("fsrules")).arg(scenario);
    cmd.args(args);
    let out = run_bounded(cmd);
    eprintln!("--- fsrules {scenario} stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    check(&root);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(out.status.code(), Some(0), "{scenario}: {}", stdout(&out));
    stdout(&out)
}

/// A directory a user makes in one given to it is the user's, by path and
/// through a descriptor, as podman's check of its `~/.config` needs.
#[test]
fn a_directory_a_user_makes_is_the_users() {
    assert_eq!(fsrules("made-by-user"), "made: 1000:1000 700\nopened: 1000:1000\n");
}

/// `access` answers as `open` checks: a user that is not root is held to
/// the file's guest owner and mode, and to the search bits on the way; the
/// real ids are checked unless `AT_EACCESS` asks for the effective ones;
/// root searches a directory of no execute bit but runs no file of none.
#[test]
fn access_checks_the_guests_ids() {
    assert_eq!(
        fsrules("access"),
        "root X_OK dir: ok file: EACCES\nuser R_OK: EACCES open: EACCES\n\
         user W_OK: EACCES beyond a closed dir: EACCES\nreal: EACCES effective: ok\n"
    );
}

/// The no-dump flag is the guest's own: a file given another owner (which
/// fwe keeps under a host flag of the same name) is not no-dump to
/// `lsattr` or `statx`, `chattr -d` keeps its owner, and `chattr +d` shows,
/// on a tmpfs directory too.
#[test]
fn nodump_is_apart_from_kept_owners() {
    assert_eq!(
        fsrules("nodump"),
        "owned no-dump: (false, false)\nafter clearing: 1000:100\n\
         set: (true, true) owner 1000:100\non a tmpfs: (true, true)\n"
    );
}

/// A user outside a set-group-ID directory's group makes an `O_TMPFILE`
/// file there asking for set-group-ID: the file takes the directory's
/// group without the bit, is the user's, and links in through
/// `/proc/self/fd`, on the host's files and on a tmpfs (LTP openat04).
#[test]
fn a_tmpfile_in_another_groups_set_group_id_directory_links_in() {
    assert_eq!(
        fsrules("tmpfile-sgid"),
        "/tmp/sgid: made ok mode 755 65534:8, linked ok\n\
         /dev/shm/sgid: made ok mode 755 65534:8, linked ok\n"
    );
}

/// `open_by_handle_at` opens as `openat` does, in the guest's own view:
/// read through a handle, `O_PATH` for naming only, `O_DIRECTORY` for a
/// directory only (`ENOTDIR`), `EROFS` to write through a read-only mount,
/// the file's mode for a caller without
/// `CAP_DAC_OVERRIDE`, `EPERM` without `CAP_DAC_READ_SEARCH`; a handle
/// forged for a host file outside the root is stale, as is one used with
/// a descriptor of another file system; a link's own handle opens as
/// `O_NOFOLLOW` opens it (`ELOOP`).
#[test]
fn file_handles_open_within_the_guests_view() {
    use std::os::unix::fs::MetadataExt;
    let outside = std::env::temp_dir().join(format!("fwe-fsr-outside-{}", std::process::id()));
    std::fs::write(&outside, "host secret").unwrap();
    let ino = std::fs::metadata(&outside).unwrap().ino().to_string();
    let out = fsrules_with("handles", &[&ino]);
    let _ = std::fs::remove_file(&outside);
    assert_eq!(
        out,
        "read: hello\nO_PATH read: EBADF\na file's as a directory: ENOTDIR\n\
         read-only mount: write EROFS read ok\n\
         outside the root: ESTALE\nlink: ELOOP other file system: ESTALE\n\
         without CAP_DAC_OVERRIDE: write EACCES read ok\n\
         without CAP_DAC_READ_SEARCH: EPERM\n"
    );
}

/// A bind mount keeps its source's read-only flag until a remount clears
/// it; a Unix socket's node is not made on a read-only mount (`EROFS`); a
/// read-only `/proc/sys` refuses writes to sysctls, as `faccessat` says.
#[test]
fn bind_mounts_keep_read_only() {
    assert_eq!(
        fsrules("romounts"),
        "ro: ok\ncopy: ok\ncreate in the copy: EROFS\nremount rw: ok create: ok\n\
         socket bind: EROFS\nro /proc/sys: ok\nsysctl write: EROFS\nsysctl W_OK: EROFS\n"
    );
}

/// fwe's own work on a guest's file (by its path, at a path past the host's
/// length limit too) never drops the record locks the process holds on it,
/// which macOS drops on any close of a descriptor of the file.
#[test]
fn record_locks_survive_fwes_own_work_on_the_file() {
    let line = "truncate ok held, utimensat ok held, stat ok held, access ok held, \
                chmod ok held, chown ok held, getxattr ok held, file_getattr ok held, \
                open ok held, fadvise 0 held, close released\n";
    assert_eq!(fsrules("locks"), format!("lock: ok\n{line}lock: ok\n{line}"));
}

/// `FS_IOC_SETFLAGS` and `file_setattr` change a file only through a
/// writable mount (`EROFS` otherwise), and copy an overlay's lower file up
/// first, leaving the lower layer alone.
#[test]
fn inode_flags_change_as_files_do() {
    assert_eq!(
        fsrules("chattr"),
        "overlay: ok\nioctl: ok\nfile_setattr: ok\nmerged: 64 64 lower: 0 0\nro: ok\n\
         ioctl on ro: EROFS\nfile_setattr on ro: EROFS\n"
    );
}

/// `F_GETLK` names a lock's holder by its pid in the caller's pid
/// namespace, not the host's.
#[test]
fn getlk_reports_the_holder_in_the_callers_namespace() {
    assert_eq!(fsrules("getlk"), "holder 1: type 1 pid 1\n");
}

/// `fchownat` and `fchmodat2` with `AT_EMPTY_PATH` on an `O_PATH`
/// descriptor of a link or a FIFO (which fwe stands in for) act on that
/// link or FIFO: a link's own owner, never its target's; a link's mode is
/// not to be changed (`EOPNOTSUPP`).
#[test]
fn o_path_descriptors_change_the_file_they_name() {
    assert_eq!(
        fsrules("opath"),
        "/tmp/link: chown ok chmod EOPNOTSUPP -> 1000:1000 777\n\
         /tmp/fifo: chown ok chmod ok -> 1000:1000 600\ntarget: 0\n"
    );
}

/// A Unix socket's node is held to its owner and mode as a file is:
/// connecting or sending to it needs write permission by the caller's ids,
/// making one needs write permission on its directory.
#[test]
fn unix_socket_nodes_are_held_to_their_modes() {
    assert_eq!(
        fsrules("unixperm"),
        "connect EACCES sendto EACCES bind EACCES\nconnect ok sendto ok bind ok\n"
    );
}

/// A socket is its maker's: a user who is not root can `fchmod` the one
/// it made, which `fstat` shows and the node bound for it takes (less the
/// umask).
#[test]
fn a_socket_is_its_makers_and_takes_its_mode_to_its_node() {
    assert_eq!(fsrules("sockmode"), "made 777 1000 fchmod ok now 700 1000 bind ok node 700 1000\n");
}

/// An overlay's sticky directory restricts removal as any does: a user
/// removes or renames only its own files there.
#[test]
fn overlay_sticky_directories_restrict_removal() {
    assert_eq!(
        fsrules("ovlsticky"),
        "overlay: ok\nunlink another's: EPERM rename it: EPERM unlink own: ok\n"
    );
}

/// A trailing slash names a directory in every path call: a lookup
/// follows a final link and finds a file `ENOTDIR`; a file is not removed
/// or renamed by such a name, nor made (`ENOENT`); a directory is.
#[test]
fn trailing_slashes_name_directories() {
    assert_eq!(
        fsrules("slash"),
        "stat file/: ENOTDIR\nlstat link/: ok\nchmod file/: ENOTDIR\nunlink file/: ENOTDIR\n\
         rename file/: ENOTDIR\nmkfifo new/: ENOENT\nmkdir new/: ok\nlink/ is a directory: true\n"
    );
}

/// `telldir` and `seekdir`, which the C library builds on `d_off` and
/// `lseek`, return to the same place in a directory's listing.
#[test]
fn seekdir_returns_to_a_telldir_position() {
    assert_eq!(fsrules("telldir"), "back to the same entry: true\n");
}

/// A read through a `strictatime` mount sets the file's access time, as
/// fwe sets it where the host did not, and leaves its change time.
#[test]
fn access_times_set_by_reads_leave_change_times() {
    assert_eq!(fsrules("atime"), "strictatime: ok\naccess time set: true change time kept: true\n");
}

/// A set-ID file a user without `CAP_FSETID` changes loses its set-ID bits
/// (set-group-ID as its group can run it) however it is changed.
#[test]
fn set_id_bits_go_with_any_change() {
    assert_eq!(
        fsrules("setid"),
        "dup: 775\nftruncate: 775\ntruncate: 775\nfallocate: 775\ncopy_file_range: 775\n\
         mmap: 775\n"
    );
}

/// An `O_TMPFILE` file has no link until given one, which any duplicate
/// of its descriptor can do; a fork child's close leaves it to its maker;
/// one still open as its process ends leaves no hidden file behind.
#[test]
fn o_tmpfile_files_have_no_name_until_linked() {
    let mut left = Vec::new();
    let out = fsrules_then("tmpfile", &[], |root| {
        left = std::fs::read_dir(root.join("tmp/left"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
    });
    assert_eq!(out, "links: 0\nlinked through a duplicate: ok links: 1\n");
    assert!(left.is_empty(), "{left:?}");
}

/// A tmpfs's size holds for `copy_file_range`, `pwritev` and `splice` into
/// it as for `write` (`ENOSPC` once full), and a remount gives it a new
/// size.
#[test]
fn tmpfs_size_holds_for_every_write() {
    assert_eq!(
        fsrules("tmpfs"),
        "copy_file_range cut short: true\npwritev past the size: ENOSPC splice: ENOSPC\n\
         remount: ok then a write of 64k: 65536\n"
    );
}

/// `mountinfo` gives a host-backed mount the device numbers `stat`
/// reports for its files, as tools matching the two need.
#[test]
fn mountinfo_device_numbers_match_stat() {
    assert_eq!(fsrules("mountinfo"), "root's numbers match stat: true\n");
}

/// A FIFO open that waits for the other end holds up no other thread of
/// the process (it waits without fwe's lock): for a FIFO another user
/// owns, one opened from a directory descriptor, one in an overlay.
#[test]
fn fifo_opens_wait_without_the_lock() {
    assert_eq!(fsrules("fifo"), "another's: ok\nfrom a directory: ok\nin an overlay: ok\n");
}

/// A device node made outside `/dev` opens as its device when opened only
/// to read by an absolute path or from the working directory (which fwe
/// opens in one host call when the file is a plain one).
#[test]
fn device_nodes_open_as_devices_to_read() {
    assert_eq!(fsrules("devnode"), "mknod: ok\n/tmp/zero: 4 [0, 0, 0, 0]\nzero: 4 [0, 0, 0, 0]\n");
}

/// What checkpoint/restore tools ask of the kernel: `PR_GET_TID_ADDRESS`,
/// `TFD_IOC_SET_TICKS`, `kernel.ns_last_pid` (the host's in the initial
/// pid namespace, fwe's to set in its own, with `CAP_SYS_ADMIN` or
/// `CAP_CHECKPOINT_RESTORE`), and `PR_SET_MM` with Linux's checks.
#[test]
fn checkpoint_restore_interfaces() {
    let out = run_c_guest("restore", &[], &[]);
    assert_eq!(
        stdout(&out),
        "PR_GET_TID_ADDRESS: 0, the word set 1\n\
         TFD_IOC_SET_TICKS: 0, read 8 of 5, then -11; 0 ticks -22\n\
         host's ns_last_pid read: 1\n\
         set in the host's namespace: -1\n\
         in a new namespace: last 1, set 0, then 41, next pid 42 1, -1 -22, a user -1\n\
         PR_SET_MM_MAP_SIZE: 0, 104\n\
         arguments moved: 0 0, cmdline \"renamed\" \"by prctl\" (17 bytes)\n\
         below mmap_min_addr -22, extra argument -22, program file mapped -16, auxv too big \
         -22, auxv set 0: 32 bytes, AT_PAGESZ 4096\n\
         a user's PR_SET_MM: -1\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// Huge pages come from an empty pool (`ENOMEM` for `MAP_HUGETLB` and
/// `SHM_HUGETLB`, `vm.nr_hugepages` staying 0, none in `/proc/meminfo`);
/// `SHM_LOCK` charges a segment to its locker's `RLIMIT_MEMLOCK`;
/// `MADV_COLD` and `MADV_PAGEOUT` refuse locked memory; a cgroup's files
/// are its creator's, `pids.max` takes no suffix, a memory limit is kept
/// in whole pages and `cgroup.subtree_control` refuses a controller Linux
/// lacks.
#[test]
fn memory_limits_huge_pages_and_cgroup_files() {
    let out = run_c_guest("memlimits", &[], &[]);
    assert_eq!(
        stdout(&out),
        "MAP_HUGETLB: 12\n\
         MAP_HUGETLB|MAP_NORESERVE: 0\n\
         SHM_HUGETLB: 12\n\
         nr_hugepages: 0\n\
         nr_hugepages = 8: 0\n\
         nr_hugepages: 0\n\
         meminfo: total 0, reserved 0\n\
         SHM_LOCK by root: 0, shown locked: 1, SHM_UNLOCK: 0, shown locked: 0\n\
         user: 3 pages past RLIMIT_MEMLOCK: 12, 2 pages: 0, again: 0, 1 more: 12, \
         after unlocking 2: 0\n\
         user: with RLIMIT_MEMLOCK 0: 1\n\
         MADV_COLD: 0, locked: 22, MADV_PAGEOUT locked: 22, unlocked: 0\n\
         pids.max 1K: -22, 10: 0, reads 10\n\
         memory.max a page and a quarter reads a page: 1\n\
         subtree_control +bogus: -22, +pids +bogus: -22, +pids: 0, -cpu: 0\n\
         mkdir as 1000: 0\n\
         d/cgroup.procs: 1000:1000, d/pids.max: 1000:1000\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// An eventfd watched edge-triggered by `epoll` raises an edge on every
/// write, whether or not its count was 0, as Linux's wakes its waiters on
/// each.
#[test]
fn eventfd_edges_on_every_write() {
    c_guest_prints(
        "sockcases",
        &["eventfd"],
        "before: 0\nwrite 0: 1, then 0\nwrite 1: 1, then 0\nwrite 2: 1, then 0\n",
    );
}

/// A Unix socket bound with its family alone takes an abstract name of
/// five hexadecimal digits, as Linux's autobind gives it, and keeps it; one
/// that passes credentials is given one when it sends or connects unbound,
/// so its peer can tell who sent.
#[test]
fn unix_sockets_autobind_as_linux() {
    c_guest_prints(
        "sockcases",
        &["autobind"],
        "bind with the family alone: 0, autobound 1\nagain: 0, same name 1\n\
         sent with credentials: 1 from autobound 1\nsent without: 1 from a name of 0 bytes\n\
         connected with credentials: 0, autobound 1\n",
    );
}

/// A Unix `SOCK_RAW` socket is made, as Linux makes it, a datagram one.
#[test]
fn unix_raw_sockets_are_datagram_sockets() {
    c_guest_prints("sockcases", &["raw"], "raw: socket 1 type 2, pair 0, datagrams 2 3\n");
}

/// A netlink socket's own options are Linux's: those it lacks, or of
/// another level, are `ENOPROTOOPT`; flags and groups are kept and read
/// back; `NETLINK_CAP_ACK` caps an error's acknowledgement.
#[test]
fn netlink_options_are_linuxs() {
    c_guest_prints(
        "sockcases",
        &["netlink"],
        "rx ring: -1 errno 92\nlevel 0: -1 errno 92\next ack, short: -1 errno 22\n\
         memberships before: 0, 0 bytes\next ack: 1 (4 bytes)\next ack off: 0\n\
         group 37: -1 errno 22\ngroup 0: -1 errno 22\nmemberships: 8 bytes, 0x1 0x1\n\
         after leaving 1: 0 0x1\nerror acknowledged in 52 bytes, capped 36\n",
    );
}

/// Calls Linux always has, and the signals and limits around processes:
/// `FUTEX_WAKE_OP` (private and shared), `restart_syscall` with nothing to
/// restart (`EINTR`), `process_mrelease` of a process only on its way out;
/// `kill` and `rt_sigqueueinfo` of another process's thread id reach its
/// process, `rt_tgsigqueueinfo` the thread itself; a `uid_map` names only
/// ids the parent namespace has; a `setuid` to a user past
/// `RLIMIT_NPROC` fails the next `execve`; an alarm clock's timerfd needs
/// `CAP_WAKE_ALARM`.
#[test]
fn signals_limits_and_always_there_calls() {
    let out = run_c_guest("sigcalls", &[], &[]);
    assert_eq!(
        stdout(&out),
        "wake_op woken: 1\n\
         wake_op not met: 0, word 7\n\
         unknown operation: -38, unaligned: -22\n\
         shared wake_op woken: 1, child 0\n\
         restart_syscall: -4\n\
         process_mrelease alive: -22, flags: -22, not a pidfd: -9\n\
         killed: 0, reaped: -3\n\
         kill of the thread's id: 0\n  taken: 10 1 0 0\n\
         rt_sigqueueinfo of the thread's id: 0\n  taken: 12 1 -1 42\n\
         rt_tgsigqueueinfo to the thread: 0\n  taken: 12 1 -1 43\n\
         to a thread not the process's: -3\n\
         as the kernel: -1\n\
         uid_map inside the initial namespace: 0\n\
         uid_map of an id the parent lacks: -1, past its extent: -1, its own: 0\n\
         with another: setuid: 0, execve: -11\n\
         alone: setuid: 0, execve: -2\n\
         alarm timerfd as root: 1\n\
         as a user: -1 -1, bad flags: -22\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// `fs.protected_symlinks` refuses a trailing link in a sticky directory
/// anyone can write to (not one the path passes through), to `openat2` as
/// to `open`; a `nosymfollow` mount's links are followed by neither;
/// `linkat` of a descriptor's file (`AT_EMPTY_PATH`) is `EXDEV` across
/// mounts and held to `fs.protected_hardlinks`, as a path's is.
#[test]
fn link_rules_hold_for_every_walk() {
    assert_eq!(
        fsrules("linkrules"),
        "trailing: open EACCES openat2 EACCES\npassed through: open ok openat2 ok\n\
         nosymfollow: ok\nfollowed there: open ELOOP openat2 ELOOP, the link itself: ok\n\
         other: ok\nAT_EMPTY_PATH: across mounts EXDEV within ok\n\
         protected_hardlinks: by descriptor EPERM by path EPERM\n"
    );
}

/// A sticky directory's `user.` attributes are changed by its owner or
/// root only (`EPERM`), and read by anyone its mode lets.
#[test]
fn sticky_directory_user_attributes_are_the_owners() {
    assert_eq!(
        fsrules("stickyxattr"),
        "another's sticky: set EPERM get ENODATA; own sticky: ok; not sticky: ok\nroot: ok\n"
    );
}

/// `chattr +A` is kept and acted on: `FS_IOC_GETFLAGS` and
/// `FS_IOC_FSGETXATTR` report it, a read leaves the file's access time
/// (where a strict mount sets another's), and `FS_IOC_FSSETXATTR` clears
/// it.
#[test]
fn noatime_flag_is_kept_and_acted_on() {
    assert_eq!(
        fsrules("noatimeflag"),
        "strictatime: ok\nflags: 0x80 xflags: ok 0x40\nflagged kept: true other set: true\n\
         cleared: ok flags: 0x0\n"
    );
}

/// A tmpfs's `uid=`, `gid=` and `mode=` give its root, and `nr_inodes=`
/// counts its root and each name (`ENOSPC` past it, `statfs`'s count); a
/// value Linux refuses is `EINVAL`.
#[test]
fn tmpfs_owner_and_inode_options_hold() {
    assert_eq!(
        fsrules("tmpfsopts"),
        "mount: ok\nroot: 750 1000:100\nfile: ok dir: ok past the inodes: ENOSPC\n\
         statfs: files 3 free 0\nbad size: EINVAL bad uid: EINVAL\n"
    );
}

/// A tmpfs, a filesystem of fwe's store in memory, does by path what
/// Linux's does: sockets bound and connected there, FIFOs, programs run
/// from it (`ETXTBSY` while open to write), file handles, `/proc/self/fd`
/// links of files renamed and removed, listings in the order names were
/// made, and attribute calls by path.
#[test]
fn tmpfs_files_work_by_path() {
    assert_eq!(
        fsrules("store"),
        "mount: ok\n\
         socket: bind ok again EADDRINUSE connect ok peer /tmp/s/sock a socket true\n\
         not a socket: ECONNREFUSED unlinked: ENOENT\n\
         fifo: read hi the file's status true\n\
         exec: exit 7, while open to write ETXTBSY\n\
         handle: held, renamed held, removed ESTALE\n\
         fd link: /tmp/s/a, /tmp/s/b, /tmp/s/b (deleted)\n\
         listing: . .. z a m\n\
         by path: ok ok ok ok; mode 640 size 10 atime 1000 mtime 2000 attribute v tmpfs true\n\
         mount by descriptor: ok, another filesystem true\n\
         cachestat: cached 3 dirty 3, of one page 1\n\
         read at the end: 0 bytes, access time touched true\n\
         rename to a 256-byte name: -1 errno 36\n\
         times omitted: immutable (ok) 0, missing 0 (ok)\n"
    );
}

/// A memfd a guest sends a process of the host's (as a program hands an X
/// server the memory it draws in) reaches it as memory it maps: the data
/// of the file, not fwe's stand-in for its descriptor.
#[test]
fn a_host_process_maps_a_memfd_it_is_sent() {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    let root = std::env::temp_dir().join(format!("fwe-hp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    std::fs::copy(rust_guest("fsrules"), root.join("fsrules")).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(root.join("tmp/h.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let host = std::thread::spawn(move || -> Result<String, String> {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let (mut conn, _) = loop {
            match listener.accept() {
                Ok(c) => break c,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(e) => return Err(format!("no connection: {e}")),
            }
        };
        conn.set_nonblocking(false).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
        let mut ctl = [0u8; 64];
        let mut msg: libc::msghdr = fwe_kernel::host::sys::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctl.as_mut_ptr().cast();
        msg.msg_controllen = ctl.len() as libc::socklen_t;
        // SAFETY: [ffi] a receive into the buffers above.
        if unsafe { libc::recvmsg(conn.as_raw_fd(), &mut msg, 0) } != 1 {
            return Err("no message".into());
        }
        // SAFETY: [ffi] the control data the host wrote: its first message.
        let fds: Vec<i32> = unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            if c.is_null() || (*c).cmsg_type != libc::SCM_RIGHTS {
                return Err("no descriptor".into());
            }
            let n = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / 4;
            let data = libc::CMSG_DATA(c).cast::<i32>();
            (0..n).map(|i| data.add(i).read_unaligned()).collect()
        };
        let [fd] = fds[..] else { return Err(format!("{} descriptors", fds.len())) };
        // SAFETY: [shared] a shared mapping of the descriptor received, read
        // and unmapped here.
        let text = unsafe {
            let p =
                libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ, libc::MAP_SHARED, fd, 0);
            if p == libc::MAP_FAILED {
                return Err(format!("mmap: {}", std::io::Error::last_os_error()));
            }
            let b = std::slice::from_raw_parts(p.cast::<u8>(), 18).to_vec();
            libc::munmap(p, 4096);
            libc::close(fd);
            b
        };
        conn.write_all(&text).unwrap();
        Ok(String::from_utf8_lossy(&text).into_owned())
    });
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(root.join("fsrules")).args(["host-peer", "/tmp/h.sock"]);
    let out = run_bounded(cmd);
    let host = host.join().unwrap();
    let _ = std::fs::remove_dir_all(&root);
    eprintln!("{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(host, Ok("drawn by the guest".to_string()));
    assert_eq!(stdout(&out), "sent: ok\nthe host read: drawn by the guest\n");
}

/// `proc`'s `hidepid=invisible` hides another user's process from one who
/// cannot trace it, `noaccess` keeps them out of it (`EPERM`), and
/// `subset=pid` shows the processes alone; `hidepid=3` is `EINVAL`.
#[test]
fn proc_hidepid_and_subset_hide_as_linux() {
    assert_eq!(
        fsrules("procopts"),
        "hidepid=invisible: ok\nroot: stat ok listed true status ok\n\
         another user: stat ENOENT listed false status ENOENT\nown: ok\n\
         remount noaccess: ok\nanother user: stat ok listed true status EPERM\n\
         subset=pid: ok\nmeminfo: ENOENT self: ok listed meminfo false pid true\n\
         hidepid=3: EINVAL\n"
    );
}

/// A program whose image is larger than a branch reaches across
/// (guests/asm/bigimage.S): the code in its middle has no place for stubs
/// in reach outside the image. Where it uses `x18` and the thread pointer,
/// it runs natively, those sites traps carried out by fwe (out of line,
/// for `x18`); the page that also flushes its cache line runs by
/// translation. The rest runs prepared in place, calling into both a
/// thousand times.
#[test]
fn code_beyond_its_stubs_reach_runs_from_traps_or_by_translation() {
    let prog = build_asm("bigimage", &["-pie", "--no-dynamic-linker"]);
    let out = fwe(&prog, &[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout(&out), "big image: ok\n", "{err}");
    assert_eq!(out.status.code(), Some(0));
    assert!(
        err.contains("3 sites beyond its stubs' reach made traps, their code run natively"),
        "{err}"
    );
    assert!(err.contains("16 KiB of code beyond its stubs' reach, run by translation"), "{err}");
}

/// What guests/c/faultesr.c prints where a fault's frame holds its
/// syndrome: the ESR record Linux adds after the FP/SIMD one, a data
/// abort's, telling a write (WnR) from a read, as Wine reads it.
const FAULT_ESR: &str = "read: syndrome found, data abort yes, write 0\n\
    write: syndrome found, data abort yes, write 1\n\
    no access: fault 3, code 2, at the address yes\n\
    not mapped: fault 4, code 1, at the address yes\n\
    breakpoint: code 1, at the instruction yes\n";

/// A fault's syndrome in its handler's frame, natively.
#[test]
fn fault_frames_hold_the_syndrome() {
    let prog = build_c("faultesr", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "faultesr");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog);
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(stdout(&out), FAULT_ESR, "{}", String::from_utf8_lossy(&out.stderr));
}

/// A handler's return to where its fault was, a thousand times
/// (guests/c/sigresume.c), with glibc (through fwe's trampoline) and musl
/// (through musl's restorer): every register as the frame says each time.
/// The first return takes fwe's trap; every later one goes on by
/// translation from the gate, without a host signal, as `FWE_TIMING`
/// counts.
#[test]
fn a_handlers_return_goes_on_by_translation() {
    for libc in [Libc::Glibc, Libc::Musl] {
        let prog = build_c_dynamic("sigresume", libc, true);
        let root = libc_rootfs(libc, &format!("sigresume-{libc:?}"));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--root").arg(&root).arg(&prog).env("FWE_TIMING", "1");
        let out = run_bounded(cmd);
        let _ = std::fs::remove_dir_all(&root);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stdout(&out),
            "faults: 1000, rounds with every register kept: 1000\n",
            "{libc:?}: {err}"
        );
        // "N returns from a signal's handler gone on by translation, M
        // through fwe's trap".
        let count = |after: &str| -> Option<u64> {
            err.lines()
                .find(|l| l.contains(after))?
                .split(after)
                .next()?
                .rsplit([' ', '(', ','])
                .next()?
                .parse()
                .ok()
        };
        let by_translation = count(" returns from a signal's handler gone on by translation");
        let trapped = count(" through fwe's trap,");
        assert_eq!((by_translation, trapped), (Some(999), Some(1)), "{libc:?}: {err}");
    }
}

/// A fault's syndrome in its handler's frame, in the VM.
#[test]
fn hv_fault_frames_hold_the_syndrome() {
    let prog = build_c("faultesr", Libc::Musl, true, true);
    let root = libc_rootfs(Libc::Musl, "vm-faultesr");
    let Some(mut cmd) = hv_command() else { return };
    cmd.arg("--vm").arg("--root").arg(&root).arg(&prog);
    let out = run_hv(cmd, "faultesr --vm");
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(stdout(&out), FAULT_ESR, "{}", String::from_utf8_lossy(&out.stderr));
}

/// How long a host tool's look at or input to a display can take
/// ([`XServer::tool`]).
const TOOL_TIMEOUT: Duration = Duration::from_secs(120);

/// An X server for the display tests, at a display number of its own
/// ([`Run`] says whose it is).
struct XServer {
    number: u32,
    run: Run,
}

/// Who runs an X server, and how the host's tools reach it.
enum Run {
    /// fwe's display (`fwe-display`, which fwe starts), its X server the
    /// display's Xwayland, display `:0` ([`XServer::start`]): the tests
    /// look at and type into its windows through its test interface
    /// ([`display_command`]).
    Fwe,
    /// A root's own Xvfb run by fwe, in a process group of its own, and
    /// the name of its logs: the host's tools reach it over TCP
    /// ([`XServer::in_root`]).
    InRoot(std::process::Child, String),
}

impl XServer {
    /// fwe's display, for the display tests (where `FWE_DISPLAY_TESTS` is
    /// set: CI's `display` job; never on a development machine), its
    /// Xwayland's root placed where the display looks for it
    /// ([`place_xwayland_root`]).
    fn start() -> Option<XServer> {
        if !fetched_program_tests("FWE_DISPLAY_TESTS") {
            eprintln!("skipped: set FWE_DISPLAY_TESTS to run the display tests");
            return None;
        }
        place_xwayland_root();
        Some(XServer { number: 0, run: Run::Fwe })
    }

    /// The root's own Xvfb (Alpine's, which has GLX, as Homebrew's has
    /// not), run by fwe in `root`, in a process group of its own: the
    /// root's programs reach it as `:N` (its socket in the root's
    /// `/tmp/.X11-unix`), the host's tools over TCP ([`XServer::display`]).
    /// Xvfb takes the first display number whose names are free (its TCP
    /// port on the host, its abstract socket's name: another test's Xvfb
    /// holds those of its own), and says which on descriptor 3
    /// (`-displayfd`) once it takes connections.
    fn in_root(root: &ScratchRoot) -> XServer {
        use std::io::BufRead;
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = display_dir();
        let name = format!(
            "xvfb-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        // Both ends close on exec: the child's descriptor 3 is a copy.
        let (said, says) = std::io::pipe().unwrap();
        let says_fd = says.as_raw_fd();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg("--strace=failures")
            .arg(format!("--strace-file={}", dir.join(format!("{name}.trace")).display()))
            .arg("--root")
            .arg(&root.0)
            .arg(root.0.join("usr/bin/Xvfb"))
            .args([
                "-displayfd",
                "3",
                "-screen",
                "0",
                "1024x768x24",
                "-listen",
                "tcp",
                "-ac",
                "-noreset",
                "-r",
            ])
            .env_clear()
            .env("HOME", "/root")
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(dir.join(format!("{name}.out"))).unwrap())
            .stderr(std::fs::File::create(dir.join(format!("{name}.err"))).unwrap())
            .process_group(0);
        // SAFETY: [ffi] only async-signal-safe calls between fork and exec;
        // `says_fd` stays open in the parent until the child is made.
        unsafe {
            cmd.pre_exec(move || {
                // Descriptor 3 kept across the exec: a copy, or the pipe's
                // end itself, close-on-exec no more.
                let r = if says_fd == 3 {
                    libc::fcntl(3, libc::F_SETFD, 0)
                } else {
                    libc::dup2(says_fd, 3)
                };
                if r < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn_alone().unwrap();
        drop(says);
        // Its line, read on a thread of its own: up to 120 s for it. The
        // server is ended as the test fails (its `Drop`).
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = std::io::BufReader::new(said).read_line(&mut line);
            let _ = tx.send(line);
        });
        let mut x = XServer { number: 0, run: Run::InRoot(child, name.clone()) };
        let line = rx.recv_timeout(Duration::from_secs(120)).unwrap_or_default();
        x.number = line.trim().parse().unwrap_or_else(|_| {
            let err = std::fs::read_to_string(dir.join(format!("{name}.err"))).unwrap_or_default();
            panic!("Xvfb ({name}) said no display number ({line:?}): {err}")
        });
        x
    }

    /// The display as the host's tools (and fwe's `DISPLAY`) name it.
    fn display(&self) -> String {
        match self.run {
            Run::InRoot(..) => format!("127.0.0.1:{}", self.number),
            Run::Fwe => format!(":{}", self.number),
        }
    }
}

impl Drop for XServer {
    fn drop(&mut self) {
        match &mut self.run {
            Run::InRoot(child, _) => {
                let pgid = child.id() as i32;
                assert!(pgid > 1);
                // SAFETY: [ffi] signals to the process group this test made
                // (its leader is the child), never pid 0, 1 or -1.
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
                let _ = child.wait();
            }
            Run::Fwe => {}
        }
    }
}

/// An X client writing the protocol itself (guests/c/x11shm.c), on the
/// host's display as fwe's `DISPLAY` names it: it connects by the
/// display's Unix socket in the guest's `/tmp/.X11-unix`, the host
/// server's; and draws through MIT-SHM, a System V segment of fwe's that
/// the server attaches (fwe passes it the segment's file): what the guest
/// puts in the segment the server draws, and what the server writes there
/// the guest reads.
#[test]
fn display_x11_client_draws_through_shared_memory() {
    let prog = build_c("x11shm", Libc::Musl, true, true);
    let Some(x) = XServer::start() else { return };
    let root = libc_rootfs(Libc::Musl, "x11shm");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).env("DISPLAY", x.display());
    let out = run_bounded(cmd);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stdout(&out),
        "connected: depth 24\nput through shared memory: drawn\ngot through shared memory: filled\n",
        "{err}"
    );
    assert_eq!(out.status.code(), Some(0), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// [`display_x11_client_draws_through_shared_memory`] in the VM, from a
/// fork child (a new fwe process, which gets the host display from its
/// parent's hand-off, not from an environment or its arguments).
#[test]
fn display_x11_client_draws_from_a_fork_child_in_the_vm() {
    let prog = build_c("x11shm", Libc::Musl, true, true);
    let Some(x) = XServer::start() else { return };
    let root = libc_rootfs(Libc::Musl, "vm-x11shm");
    let Some(mut cmd) = hv_command() else { return };
    cmd.arg("--vm").arg("--root").arg(&root).arg(&prog).arg("fork").env("DISPLAY", x.display());
    let out = run_hv(cmd, "x11shm fork --vm");
    let _ = std::fs::remove_dir_all(&root);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stdout(&out),
        "connected: depth 24\nput through shared memory: drawn\ngot through shared memory: filled\n",
        "{err}"
    );
    assert_eq!(out.status.code(), Some(0), "{err}");
}

/// Whether the tests of a fetched root's graphical programs run, and their
/// display: fwe's ([`XServer::start`]), only where `FWE_DISPLAY_TESTS` is
/// set (CI's `display` job), never on a development machine.
fn display_tests() -> Option<XServer> {
    XServer::start()
}

/// The windows fwe's display shows or hides: each with its size, whether
/// it is shown, its class and its title.
fn fwe_windows() -> Vec<(Window, bool, String, String)> {
    display_command("windows")
        .lines()
        .filter_map(|line| {
            // `ID WIDTHxHEIGHT shown|hidden [CLASS] TITLE`
            let (id, rest) = line.split_once(' ')?;
            let (size, rest) = rest.split_once(' ')?;
            let (shown, rest) = rest.split_once(' ')?;
            let rest = rest.strip_prefix('[')?;
            let (class, title) = rest.split_once("] ")?;
            let (w, h) = size.split_once('x')?;
            let size = |v: &str| v.parse::<f64>().ok().map(|v| v.round() as i32);
            let w = Window { id: id.into(), x: 0, y: 0, w: size(w)?, h: size(h)? };
            Some((w, shown == "shown", class.to_string(), title.to_string()))
        })
        .collect()
}

/// What window `w` of fwe's display shows now (its capture, kept as
/// `<name>.ppm`), with `tools/display/shot.py`'s measures; `None` if it is
/// no more.
fn fwe_shot(w: &Window, name: &str) -> Option<Shot> {
    let ppm = display_dir().join(format!("{name}.ppm"));
    let answer = display_command(&format!("capture {} {}", w.id, ppm.display()));
    if answer.starts_with("error: no window") {
        return None;
    }
    assert_eq!(answer, "ok\n", "capturing window {}", w.id);
    let image = std::fs::read(&ppm).unwrap();
    // `P6\nW H\n255\n`, then the pixels.
    let mut at = 0;
    for _ in 0..3 {
        at += image[at..].iter().position(|&b| b == b'\n').unwrap() + 1;
    }
    let pixels = &image[at..];
    let mut counts: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    for p in pixels.as_chunks::<3>().0 {
        let rgb = u32::from(p[0]) << 16 | u32::from(p[1]) << 8 | u32::from(p[2]);
        *counts.entry(rgb).or_default() += 1;
    }
    let mut colours: Vec<(u32, u64)> = counts.into_iter().collect();
    colours.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let total = (pixels.len() / 3) as u64;
    let drawn = total - colours.first().map_or(0, |c| c.1);
    colours.truncate(32);
    let digest = {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        pixels.hash(&mut h);
        format!("{:016x}", h.finish())
    };
    Some(Shot { pixels: total, drawn, colours, digest })
}

/// Xwayland's userland for fwe's display, placed where the display looks
/// for it (`~/Library/Caches/fwe/xwayland`, its root `xwayland` in it, as
/// `fwe --pull` names it): the display tests' Alpine root, made ready for
/// an X server (its fonts' indexes), cloned there once, so that the tests
/// fetch nothing.
fn place_xwayland_root() {
    static PLACED: OnceLock<()> = OnceLock::new();
    PLACED.get_or_init(|| {
        let cached = alpine_root("display");
        drop(display_root(&cached, "xwayland"));
        let land = PathBuf::from(std::env::var_os("HOME").expect("HOME"))
            .join("Library/Caches/fwe/xwayland");
        let xroot = land.join("xwayland");
        if !xroot.join("usr/lib/dri/zink_dri.so").exists() {
            let _ = std::fs::remove_dir_all(&land);
            std::fs::create_dir_all(&land).unwrap();
            std::fs::write(land.join("fwe.toml"), "image = \"alpine:3.25\"\nroot = \"xwayland\"\n")
                .unwrap();
            run_checked(Command::new("cp").arg("-cpR").arg(&cached).arg(&xroot));
        }
    });
}

/// A root of its own for display test `test`, cloned from `cached` (a
/// fetched root) once that is ready for graphical programs: what a
/// package manager's triggers would have made (loader caches, schemas,
/// font and MIME databases) made in it by its own programs, and the
/// directories a session has (`/tmp/.X11-unix`, `XDG_RUNTIME_DIR`).
fn display_root(cached: &Path, test: &str) -> ScratchRoot {
    static PREPARING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    {
        let _one = PREPARING.lock().unwrap_or_else(|e| e.into_inner());
        let _other_processes = making(cached);
        // Each where its package's trigger would run: the program there,
        // and what it works on.
        // (Alpine's paths, then Debian's.)
        let triggers: &[(&str, &[&str], &str)] = &[
            ("usr/bin/gdk-pixbuf-query-loaders", &["--update-cache"], "usr/lib/gdk-pixbuf-2.0"),
            (
                "usr/lib/aarch64-linux-gnu/gdk-pixbuf-2.0/gdk-pixbuf-query-loaders",
                &["--update-cache"],
                "usr/lib/aarch64-linux-gnu/gdk-pixbuf-2.0",
            ),
            (
                "usr/bin/glib-compile-schemas",
                &["/usr/share/glib-2.0/schemas"],
                "usr/share/glib-2.0/schemas",
            ),
            (
                "usr/lib/aarch64-linux-gnu/glib-2.0/glib-compile-schemas",
                &["/usr/share/glib-2.0/schemas"],
                "usr/share/glib-2.0/schemas",
            ),
            // The X server's own fonts' indexes (its default, `fixed`).
            ("usr/bin/mkfontscale", &["/usr/share/fonts/misc"], "usr/share/fonts/misc"),
            ("usr/bin/mkfontdir", &["/usr/share/fonts/misc"], "usr/share/fonts/misc"),
            ("usr/bin/fc-cache", &["-f"], "etc/fonts"),
            ("usr/bin/update-mime-database", &["/usr/share/mime"], "usr/share/mime"),
            // The machine's id, which D-Bus's package makes as it is
            // installed.
            ("usr/bin/dbus-uuidgen", &["--ensure=/etc/machine-id"], "usr/share/dbus-1"),
        ];
        // A root made ready by another list of them is made ready again.
        let stamp = cached.join(".fwe-display-ready");
        let made = format!("{triggers:?}");
        if std::fs::read_to_string(&stamp).ok().as_deref() != Some(made.as_str()) {
            for d in ["root", "tmp/xdg", "tmp/.X11-unix"] {
                std::fs::create_dir_all(cached.join(d)).unwrap();
            }
            run_checked(Command::new("chmod").arg("700").arg(cached.join("tmp/xdg")));
            run_checked(Command::new("chmod").arg("1777").arg(cached.join("tmp/.X11-unix")));
            for &(prog, args, on) in triggers {
                if !cached.join(prog).exists() || !cached.join(on).exists() {
                    continue;
                }
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
                cmd.arg("--root").arg(cached).arg(cached.join(prog)).args(args);
                cmd.env_clear().env("PATH", "/usr/bin:/bin");
                let out = run_bounded_for(cmd, &[], Duration::from_secs(300));
                assert!(out.status.success(), "{prog}: {}", String::from_utf8_lossy(&out.stderr));
            }
            std::fs::write(&stamp, &made).unwrap();
        }
    }
    let root = std::env::temp_dir().join(format!("fwe-display-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    run_checked(Command::new("cp").arg("-cpR").arg(cached).arg(&root));
    ScratchRoot(root)
}

/// A root a test made, removed when it is done.
struct ScratchRoot(PathBuf);

impl Drop for ScratchRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A graphical program run by fwe on a test's X server, in a process
/// group of its own (stopped when dropped), its output and calls kept in
/// `target/tmp/display/<name>.{out,err,trace}` for a failure's report.
struct Gui {
    name: String,
    child: std::process::Child,
    /// Its root (its command's `--root`), for the guest's view of
    /// its processes in a failure's report.
    root: Option<String>,
}

/// Where the display tests keep what their programs said, and their
/// screenshots.
fn display_dir() -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join("display");
    std::fs::create_dir_all(&d).unwrap();
    d
}

impl Gui {
    fn start(
        x: &XServer,
        name: &str,
        root: &ScratchRoot,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Gui {
        Gui::start_traced(x, name, root, program, args, env, "--strace=failures")
    }

    /// As [`Gui::start`], traced as fwe's option `strace` says (`--strace`,
    /// or `--strace=failures,...`: those that fail, with fwe's notes, for a
    /// failure's report).
    fn start_traced(
        x: &XServer,
        name: &str,
        root: &ScratchRoot,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        strace: &str,
    ) -> Gui {
        let dir = display_dir();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
        cmd.arg(strace);
        cmd.arg(format!("--strace-file={}", dir.join(format!("{name}.trace")).display()))
            .arg("--root")
            .arg(&root.0)
            .arg(root.0.join(program.trim_start_matches('/')))
            .args(args)
            .env_clear()
            .env("HOME", "/root")
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C.UTF-8")
            .env("DISPLAY", x.display());
        // On fwe's display, the session fwe gives (`/run/user/0`, where its
        // Wayland socket is); on an X server of a test's, one of its own.
        if !matches!(x.run, Run::Fwe) {
            cmd.env("XDG_RUNTIME_DIR", "/tmp/xdg");
        }
        // fwe's own choice of the Mac's Vulkan driver (CI's names MoltenVK:
        // KosmicKrisp, which fwe takes first, has no device on a runner).
        if let Some(driver) = std::env::var_os("FWE_VULKAN_DRIVER") {
            cmd.env("FWE_VULKAN_DRIVER", driver);
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        let _ = std::fs::remove_file(dir.join(format!("{name}.trace")));
        Gui::run(name, cmd)
    }

    /// `cmd` (an fwe command made ready) as program `name`.
    fn run(name: &str, mut cmd: Command) -> Gui {
        use std::os::unix::process::CommandExt;
        let dir = display_dir();
        cmd.stdin(Stdio::null())
            .stdout(std::fs::File::create(dir.join(format!("{name}.out"))).unwrap())
            .stderr(std::fs::File::create(dir.join(format!("{name}.err"))).unwrap())
            .process_group(0);
        let root = root_of(&cmd);
        Gui { name: name.into(), child: cmd.spawn_alone().unwrap(), root }
    }

    /// What the program said and its last calls, for a failure; where it
    /// still runs, what its processes and threads are in (printed: each
    /// fwe process of its group sampled, and the guest's view,
    /// [`sample_group`]).
    fn report(&mut self) -> String {
        let dir = display_dir();
        let err = std::fs::read_to_string(dir.join(format!("{}.err", self.name)));
        let err = err.unwrap_or_default();
        let tail: Vec<&str> = err.lines().rev().take(30).collect();
        print_last_calls(&dir.join(format!("{}.trace", self.name)));
        let state = match self.child.try_wait() {
            Ok(Some(s)) => format!("ended: {s}"),
            _ => {
                sample_group(self.root.as_deref(), self.child.id());
                "running".to_string()
            }
        };
        format!(
            "{}: {state}\n--- its last errors:\n{}",
            self.name,
            tail.into_iter().rev().collect::<Vec<_>>().join("\n")
        )
    }

    fn ended(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }

    /// Its exit status once it ends, within `secs`.
    fn exits(&mut self, secs: u64) -> std::process::ExitStatus {
        let began = Instant::now();
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                return s;
            }
            assert!(began.elapsed() < Duration::from_secs(secs), "{}", self.report());
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

impl Drop for Gui {
    fn drop(&mut self) {
        let pgid = self.child.id() as i32;
        assert!(pgid > 1);
        if matches!(self.child.try_wait(), Ok(None)) {
            // SAFETY: [ffi] signals to the process group this test made (its
            // leader is the child), never pid 0, 1 or -1.
            unsafe { libc::kill(-pgid, libc::SIGTERM) };
            // Its end, or a second past the signal.
            let began = Instant::now();
            while matches!(self.child.try_wait(), Ok(None))
                && began.elapsed() < Duration::from_secs(1)
            {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        // SAFETY: [ffi] as above; the group's other processes might outlive it.
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
        let _ = self.child.wait();
    }
}

/// A window on a test's X server: its id and where it is on the screen.
#[derive(Debug, Clone)]
struct Window {
    id: String,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

/// What a window shows ([`XServer::shot`], from `tools/display/shot.py`).
#[derive(Debug)]
struct Shot {
    /// How many pixels it has: the window's on the screen.
    pixels: u64,
    /// How many of its pixels are not its most common colour.
    drawn: u64,
    /// How many pixels each colour has.
    colours: Vec<(u32, u64)>,
    /// A hash of every pixel.
    digest: String,
}

impl Shot {
    fn count(&self, rgb: u32) -> u64 {
        self.colours.iter().filter(|(c, _)| *c == rgb).map(|(_, n)| n).sum()
    }
}

impl XServer {
    /// Homebrew's xdotool on this server.
    fn xdotool(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new("xdotool");
        cmd.args(args).env("DISPLAY", self.display());
        self.tool(cmd)
    }

    /// Host tool `cmd`'s look at or input to this server, within
    /// [`TOOL_TIMEOUT`]: one the server leaves unanswered fails the test,
    /// the server's threads sampled ([`sample_process`]) and, for a root's
    /// own server, its last calls printed.
    fn tool(&self, cmd: Command) -> Output {
        let what = format!("{cmd:?}");
        let began = Instant::now();
        let out = run_bounded_for(cmd, &[], TOOL_TIMEOUT);
        if began.elapsed() < TOOL_TIMEOUT {
            return out;
        }
        match &self.run {
            Run::InRoot(child, name) => {
                sample_process(child.id() as i32, "fwe: Xvfb", "fwe_");
                print_last_calls(&display_dir().join(format!("{name}.trace")));
            }
            Run::Fwe => {}
        }
        panic!(
            "X server :{} left {what} unanswered for {TOOL_TIMEOUT:?}: {}",
            self.number,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The visible window `search` finds (xdotool's search arguments), once
    /// `gui` has made it, within `secs`: the largest, where there are more.
    fn window(&self, gui: &mut Gui, search: &[&str], secs: u64) -> Window {
        self.window_sized(gui, search, None, secs)
    }

    /// [`XServer::window`], of size `size` (width, height) if given.
    fn window_sized(
        &self,
        gui: &mut Gui,
        search: &[&str],
        size: Option<(i32, i32)>,
        secs: u64,
    ) -> Window {
        if let Run::Fwe = self.run {
            return self.fwe_window(gui, search, size, secs);
        }
        let began = Instant::now();
        loop {
            let mut args = vec!["search", "--onlyvisible"];
            args.extend(search);
            let found = self.xdotool(&args);
            let best = stdout(&found)
                .lines()
                .map(|id| self.geometry(id.trim()))
                .filter(|w| w.w > 1 && w.h > 1)
                .filter(|w| size.is_none_or(|(sw, sh)| w.w == sw && w.h == sh))
                .max_by_key(|w| w.w * w.h);
            if let Some(w) = best {
                return w;
            }
            assert!(!gui.ended(), "no window {search:?}: {}", gui.report());
            if began.elapsed() >= Duration::from_secs(secs) {
                // Every window the server has, named or not (`.*` matches
                // a window with no name too: xdotool matches it as ""; an
                // empty pattern macOS's regcomp refuses), with its name
                // and size, and what the search said.
                let every = self.xdotool(&["search", "--name", ".*"]);
                let windows: Vec<String> = stdout(&every)
                    .lines()
                    .map(|id| {
                        let name = self.xdotool(&["getwindowname", id.trim()]);
                        format!("{:?} {:?}", self.geometry(id.trim()), stdout(&name).trim())
                    })
                    .collect();
                panic!(
                    "no window {search:?} on {} after {secs} s; the search said {:?}; \
                     its windows: {windows:#?} ({:?}): {}",
                    self.display(),
                    String::from_utf8_lossy(&found.stderr),
                    String::from_utf8_lossy(&every.stderr),
                    gui.report()
                );
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Window `id`'s title.
    fn title(&self, id: &str) -> String {
        if let Run::Fwe = self.run {
            return fwe_windows()
                .into_iter()
                .find(|(w, _, _, _)| w.id == id)
                .map(|(_, _, _, title)| title)
                .unwrap_or_default();
        }
        stdout(&self.xdotool(&["getwindowname", id])).trim().to_string()
    }

    fn geometry(&self, id: &str) -> Window {
        if let Run::Fwe = self.run {
            return fwe_windows()
                .into_iter()
                .find(|(w, _, _, _)| w.id == id)
                .map(|(w, _, _, _)| w)
                .unwrap_or_else(|| panic!("no window {id} on fwe's display"));
        }
        let out = self.xdotool(&["getwindowgeometry", "--shell", id]);
        let text = stdout(&out);
        let get = |k: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(&format!("{k}=")))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0)
        };
        Window { id: id.into(), x: get("X"), y: get("Y"), w: get("WIDTH"), h: get("HEIGHT") }
    }

    /// What window `w` shows now, its screenshot saved as `<name>.png`.
    fn shot(&self, w: &Window, name: &str) -> Shot {
        self.shot_of(w, name).unwrap_or_else(|| match self.run {
            // What fwe's display has instead, and what it said.
            Run::Fwe => panic!(
                "window {} is gone; fwe's display has:\n{}\nits log:\n{}",
                w.id,
                display_command("windows"),
                display_log()
            ),
            _ => panic!("window {} is gone", w.id),
        })
    }

    /// What window `w` shows now, its screenshot saved as `<name>.png`;
    /// `None` if it is no more (`shot.py`'s status 2).
    fn shot_of(&self, w: &Window, name: &str) -> Option<Shot> {
        if let Run::Fwe = self.run {
            return fwe_shot(w, name);
        }
        let lib = std::env::var("LIBX11").expect("LIBX11: Homebrew's libX11");
        let png = display_dir().join(format!("{name}.png"));
        // Its place on the root window.
        let place = [w.x, w.y, w.w, w.h].map(|v| v.to_string()).to_vec();
        let mut cmd = Command::new("python3");
        cmd.arg(repo().join("tools/display/shot.py")).arg(lib).arg(self.display()).arg(&png);
        cmd.args(&place);
        let out = self.tool(cmd);
        if out.status.code() == Some(2) {
            return None;
        }
        assert!(out.status.success(), "shot.py: {}", String::from_utf8_lossy(&out.stderr));
        let text = stdout(&out);
        let drawn = text
            .lines()
            .next()
            .and_then(|l| l.split(", ").nth(2))
            .and_then(|p| p.split(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap();
        let colours = text
            .lines()
            .filter_map(|l| l.strip_prefix("colour "))
            .map(|l| {
                let (c, n) = l.split_once(' ').unwrap();
                (u32::from_str_radix(c, 16).unwrap(), n.parse().unwrap())
            })
            .collect();
        let digest = text.lines().find_map(|l| l.strip_prefix("digest ")).unwrap().to_string();
        let pixels = text
            .lines()
            .next()
            .and_then(|l| l.split(" of ").nth(1))
            .and_then(|p| p.split(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap();
        Some(Shot { pixels, drawn, colours, digest })
    }

    /// Wait up to `secs` for the window `search` finds ([`Self::window_sized`],
    /// of `size` if given) to have drawn more than `least` pixels: what it
    /// shows then. The window is found again for each shot, as a program can
    /// make a new one in its place (OpenTTD's Windows build does as it sizes
    /// its window).
    fn drawn_found(
        &self,
        gui: &mut Gui,
        search: &[&str],
        size: Option<(i32, i32)>,
        name: &str,
        least: u64,
        secs: u64,
    ) -> Shot {
        let began = Instant::now();
        loop {
            let w = self.window_sized(gui, search, size, secs);
            let late = began.elapsed() > Duration::from_secs(secs);
            match self.shot_of(&w, name) {
                Some(now) if now.drawn > least || late => return now,
                None if late => panic!("window {} is gone: {}", w.id, gui.report()),
                _ => std::thread::sleep(Duration::from_millis(500)),
            }
        }
    }

    /// Wait up to `secs` for window `w` to have drawn more than `least`
    /// pixels (a program draws its first frame once it is ready, which
    /// compiling its shaders on a loaded machine delays): what it shows
    /// then.
    fn drawn(&self, w: &Window, name: &str, least: u64, secs: u64) -> Shot {
        let began = Instant::now();
        loop {
            let now = self.shot(w, name);
            if now.drawn > least || began.elapsed() > Duration::from_secs(secs) {
                return now;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Wait up to `secs` for window `w` to stop changing but for a caret's
    /// blink (its drawn pixels within 500 of each other for four shots
    /// half a second apart): a program that has drawn its window can still
    /// be moving its focus, and keys typed then go elsewhere.
    fn settled(&self, w: &Window, name: &str, secs: u64) -> Shot {
        let began = Instant::now();
        let mut last = self.shot(w, name);
        let mut still = 0;
        while still < 3 && began.elapsed() < Duration::from_secs(secs) {
            std::thread::sleep(Duration::from_millis(500));
            let now = self.shot(w, name);
            still = if now.drawn.abs_diff(last.drawn) < 500 { still + 1 } else { 0 };
            last = now;
        }
        last
    }

    /// Wait up to `secs` for window `w` to show something other than
    /// `before` (its digest): what it shows then.
    fn changes(&self, w: &Window, before: &Shot, name: &str, secs: u64) -> Shot {
        let began = Instant::now();
        loop {
            let now = self.shot(w, name);
            if now.digest != before.digest || began.elapsed() > Duration::from_secs(secs) {
                return now;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Keys typed into window `w` (focused first: there is no window
    /// manager to give it the focus), through the server as a keyboard's
    /// are (XTEST): toolkits that drop sent events (`XSendEvent`'s) take
    /// them.
    fn type_into(&self, w: &Window, text: &str) {
        if let Run::Fwe = self.run {
            let text = text.replace('\\', "\\\\").replace('\n', "\\n").replace('\t', "\\t");
            let answer = display_command(&format!("type {} {text}", w.id));
            assert_eq!(answer, "ok\n", "typing into window {}", w.id);
            return;
        }
        let out = self.xdotool(&["windowfocus", "--sync", &w.id, "type", "--delay", "40", text]);
        assert!(out.status.success(), "xdotool type: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Window `w` asked to close, as a window manager's close button asks
    /// (`tools/display/close.py`: there is no window manager to), where it
    /// can be gone already: why the request was not sent, if it was not.
    fn try_close(&self, w: &Window) -> Result<(), String> {
        if let Run::Fwe = self.run {
            let answer = display_command(&format!("close {}", w.id));
            return if answer == "ok\n" { Ok(()) } else { Err(answer) };
        }
        let lib = std::env::var("LIBX11").expect("LIBX11: Homebrew's libX11");
        let mut cmd = Command::new("python3");
        cmd.arg(repo().join("tools/display/close.py")).arg(lib).arg(self.display()).arg(&w.id);
        let out = self.tool(cmd);
        if out.status.success() {
            return Ok(());
        }
        Err(format!("close.py: {}", String::from_utf8_lossy(&out.stderr)))
    }

    /// Keys (xdotool's names, `ctrl+q`) pressed and released with window
    /// `w` focused, through the server as a keyboard's are (XTEST): a
    /// popup's grab gets them first, as it would a user's.
    fn key_into(&self, w: &Window, keys: &str) {
        if let Run::Fwe = self.run {
            let answer = display_command(&format!("keys {} {keys}", w.id));
            assert_eq!(answer, "ok\n", "keys {keys:?} into window {}", w.id);
            return;
        }
        let out = self.xdotool(&["windowfocus", "--sync", &w.id, "key", keys]);
        assert!(out.status.success(), "xdotool key: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// The pointer moved to (`x`, `y`) in window `w`.
    fn point(&self, w: &Window, x: i32, y: i32) {
        match self.run {
            Run::Fwe => assert_eq!(display_command(&format!("point {} {x} {y}", w.id)), "ok\n"),
            _ => {
                let (px, py) = ((w.x + x).to_string(), (w.y + y).to_string());
                let o = self.xdotool(&["mousemove", &px, &py]);
                assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            }
        }
    }

    /// [`XServer::window_sized`] on fwe's display: the window shown whose
    /// title (`--name`) or class (`--class`) matches `search` (xdotool's
    /// patterns as the tests write them: text, `^` and `$` its anchors,
    /// letters of either case), of `size` if given; the largest.
    fn fwe_window(
        &self,
        gui: &mut Gui,
        search: &[&str],
        size: Option<(i32, i32)>,
        secs: u64,
    ) -> Window {
        let (field, pattern) = match search {
            ["--name", p] => (1, *p),
            ["--class", p] | ["--classname", p] => (0, *p),
            _ => panic!("a search fwe's display does not take: {search:?}"),
        };
        let matches = |text: &str| {
            let (text, pattern) = (text.to_lowercase(), pattern.to_lowercase());
            let (start, rest) = match pattern.strip_prefix('^') {
                Some(r) => (true, r),
                None => (false, pattern.as_str()),
            };
            let (end, body) = match rest.strip_suffix('$') {
                Some(b) => (true, b),
                None => (false, rest),
            };
            match (start, end) {
                (true, true) => text == body,
                (true, false) => text.starts_with(body),
                (false, true) => text.ends_with(body),
                (false, false) => text.contains(body),
            }
        };
        let began = Instant::now();
        loop {
            let windows = fwe_windows();
            let best = windows
                .iter()
                .filter(|(_, shown, _, _)| *shown)
                .filter(|(_, _, class, title)| matches(if field == 0 { class } else { title }))
                .map(|(w, _, _, _)| w)
                .filter(|w| w.w > 1 && w.h > 1)
                .filter(|w| size.is_none_or(|(sw, sh)| w.w == sw && w.h == sh))
                .max_by_key(|w| w.w * w.h);
            if let Some(w) = best {
                return w.clone();
            }
            assert!(!gui.ended(), "no window {search:?}: {}", gui.report());
            if began.elapsed() >= Duration::from_secs(secs) {
                panic!(
                    "no window {search:?} on fwe's display after {secs} s; it has:\n{}\n\
                     its log:\n{}\n{}",
                    display_command("windows"),
                    display_log(),
                    gui.report()
                );
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

/// The X11 clients of Alpine's display root (`guests/alpine/fetch/
/// display.txt`), a root of their own for `test`.
fn x11_root(test: &str) -> ScratchRoot {
    display_root(&alpine_root("display"), test)
}

/// xeyes draws its eyes, and they follow the pointer: what its window
/// shows changes as the pointer moves from one corner of it to the other.
#[test]
fn alpine_display_xeyes_follows_the_pointer() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("xeyes");
    let mut gui =
        Gui::start(&x, "xeyes", &root, "/usr/bin/xeyes", &["-geometry", "300x200+0+0"], &[]);
    let w = x.window(&mut gui, &["--class", "xeyes"], 120);
    // (A program of a Wayland display's sees the pointer over its own
    // windows: its two corners.)
    x.point(&w, w.w - 2, 2);
    let right = x.drawn(&w, "xeyes-right", 1000, 60);
    assert!(right.drawn > 1000, "xeyes drew {right:?}: {}", gui.report());
    x.point(&w, 2, w.h - 2);
    let down = x.changes(&w, &right, "xeyes-down", 30);
    assert_ne!(down.digest, right.digest, "the eyes did not move: {}", gui.report());
}

/// xclock's analogue face, its second hand moving: what it shows changes
/// from one second to the next.
#[test]
fn alpine_display_xclock_ticks() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("xclock");
    let args = ["-update", "1", "-geometry", "200x200+0+0"];
    let mut gui = Gui::start(&x, "xclock", &root, "/usr/bin/xclock", &args, &[]);
    let w = x.window(&mut gui, &["--class", "xclock"], 120);
    let first = x.drawn(&w, "xclock-first", 500, 60);
    assert!(first.drawn > 500, "xclock drew {first:?}: {}", gui.report());
    let next = x.changes(&w, &first, "xclock-next", 10);
    assert_ne!(next.digest, first.digest, "the clock did not tick: {}", gui.report());
}

/// xterm runs a shell, which runs what is typed into its window: a file
/// written, and a block of red cells drawn (`\033[41m`, xterm's red,
/// #cd0000).
#[test]
fn alpine_display_xterm_runs_what_is_typed() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("xterm");
    let args = ["-fa", "monospace", "-fs", "11", "-geometry", "80x24+0+0", "-e", "/bin/sh"];
    let mut gui = Gui::start(&x, "xterm", &root, "/usr/bin/xterm", &args, &[]);
    let w = x.window(&mut gui, &["--class", "xterm"], 120);
    // Its shell's prompt drawn, and its focus where it stays.
    let before = x.settled(&w, "xterm-before", 30);
    x.type_into(&w, "echo typed in > /tmp/typed; printf '\\033[41m%40s\\033[0m\\n' ''\n");
    let after = x.changes(&w, &before, "xterm-after", 30);
    let typed = root.0.join("tmp/typed");
    let began = Instant::now();
    while !typed.exists() && began.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(
        std::fs::read_to_string(&typed).ok().as_deref(),
        Some("typed in\n"),
        "{}",
        gui.report()
    );
    let after = x.changes(&w, &after, "xterm-red", 5);
    assert!(after.count(0xcd0000) > 2000, "no red cells: {after:?}");
}

/// glxgears drawn by Mesa's software renderer (llvmpipe, whose shaders
/// LLVM compiles at run time: fwe runs them by translation) on the root's
/// own Xvfb, which fwe runs too (an X server with GLX: Homebrew's has
/// none): its gears drawn and turning, and its frame rate reported.
#[test]
fn alpine_display_glxgears_turns_by_software() {
    if !fetched_program_tests("FWE_DISPLAY_TESTS") {
        return;
    }
    let root = x11_root("glxgears");
    let x = XServer::in_root(&root);
    let env = [("LIBGL_ALWAYS_SOFTWARE", "1"), ("GALLIUM_DRIVER", "llvmpipe")];
    let command = format!("DISPLAY=:{} exec /usr/bin/glxgears -geometry 300x300+0+0", x.number);
    let mut gui = Gui::start(&x, "glxgears", &root, "/bin/sh", &["-c", &command], &env);
    let w = x.window(&mut gui, &["--name", "glxgears"], 120);
    let first = x.drawn(&w, "glxgears-first", 10_000, 60);
    assert!(first.drawn > 10_000, "glxgears drew {first:?}: {}", gui.report());
    let next = x.changes(&w, &first, "glxgears-next", 10);
    assert_ne!(next.digest, first.digest, "the gears did not turn: {}", gui.report());
    let out = display_dir().join("glxgears.out");
    let began = Instant::now();
    let rate = loop {
        let text = std::fs::read_to_string(&out).unwrap_or_default();
        let fps = text
            .lines()
            .find_map(|l| l.split(" = ").nth(1)?.strip_suffix(" FPS")?.trim().parse::<f64>().ok());
        if let Some(fps) = fps {
            break fps;
        }
        assert!(began.elapsed() < Duration::from_secs(30), "no frame rate: {}", gui.report());
        std::thread::sleep(Duration::from_millis(500));
    };
    eprintln!("glxgears: {rate} frames a second");
    assert!(rate > 1.0, "{rate} frames a second: {}", gui.report());
}

/// What a program of a display root says, run to its end (within
/// `secs`): its standard output. Its calls are traced, and the Vulkan
/// loader says what it finds (`VK_LOADER_DEBUG`), for a failure's report.
fn display_output(
    x: &XServer,
    name: &str,
    root: &ScratchRoot,
    args: &[&str],
    env: &[(&str, &str)],
    secs: u64,
) -> String {
    let mut env = env.to_vec();
    env.push(("VK_LOADER_DEBUG", "error,warn,driver"));
    let mut gui = Gui::start_traced(x, name, root, args[0], &args[1..], &env, "--strace");
    let began = Instant::now();
    let status = loop {
        if let Some(s) = gui.child.try_wait().unwrap() {
            break s;
        }
        assert!(
            began.elapsed() < Duration::from_secs(secs),
            "{name} did not end: {}",
            gui.report()
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    let out =
        std::fs::read_to_string(display_dir().join(format!("{name}.out"))).unwrap_or_default();
    assert!(status.success(), "{name}: it said:\n{out}\n{}", gui.report());
    out
}

/// What a program needs to draw with Vulkan on the Mac's GPU: fwe's driver
/// its only one (the root has Mesa's too, which draw on the CPU).
const FWE_VULKAN: [(&str, &str); 1] =
    [("VK_DRIVER_FILES", "/etc/vulkan/icd.d/fwe_icd.aarch64.json")];

/// The Vulkan device a program finds is the Mac's GPU, through fwe's
/// driver: `vulkaninfo` names it.
fn assert_vulkan_on_the_gpu(x: &XServer, root: &ScratchRoot, test: &str) {
    let name = format!("{test}-vulkaninfo");
    let info =
        display_output(x, &name, root, &["/usr/bin/vulkaninfo", "--summary"], &FWE_VULKAN, 120);
    let device =
        info.lines().find(|l| l.trim_start().starts_with("deviceName")).unwrap_or_default();
    assert!(device.contains("Apple"), "the device is not the GPU:\n{info}");
    // All it finds (the X surface's capabilities among it), for a failure
    // after: in the test's output directory.
    display_output(x, &format!("{name}-full"), root, &["/usr/bin/vulkaninfo"], &FWE_VULKAN, 120);
}

/// A program a threaded process's fork child execs (as Chromium starts its
/// GPU process) finds the Mac's GPU through fwe's driver
/// (guests/c/threadfork.c): the Mac's driver, whose Objective-C classes
/// initialize as it starts, runs in the fresh process the `execve` makes.
#[test]
fn alpine_display_a_threaded_programs_fork_child_execs_onto_the_gpu() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("threadfork");
    let prog = build_c("threadfork", Libc::Musl, true, true);
    std::fs::copy(&prog, root.0.join("usr/bin/threadfork")).unwrap();
    let args = ["/usr/bin/threadfork", "/usr/bin/vulkaninfo", "--summary"];
    let info = display_output(&x, "threadfork", &root, &args, &FWE_VULKAN, 120);
    let device =
        info.lines().find(|l| l.trim_start().starts_with("deviceName")).unwrap_or_default();
    assert!(device.contains("Apple"), "the device is not the GPU:\n{info}");
    assert!(info.ends_with("child: exit 0\n"), "{info}");
}

/// A program a shell starts (its fork child's `execve`) compiles a shader
/// Metal has never compiled (guests/c/vkcompile.c, its entry point named
/// anew each run): Metal's shader compiler works only in a process exec'd
/// since its fork, as the fresh process that `execve` makes is.
#[test]
fn alpine_display_a_shells_child_compiles_a_new_shader_on_the_gpu() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("vkcompile");
    let prog = build_c_dynamic("vkcompile", Libc::Musl, true);
    std::fs::copy(&prog, root.0.join("usr/bin/vkcompile")).unwrap();
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    let digits = format!("{:010}", nanos.as_nanos() % 10_000_000_000);
    // Not the shell's last command, so the shell forks to run it.
    let command = format!("/usr/bin/vkcompile {digits}; echo \"exit $?\"");
    let args = ["/bin/sh", "-c", &command];
    let out = display_output(&x, "vkcompile", &root, &args, &FWE_VULKAN, 120);
    assert!(out.ends_with("compute pipeline: 0\nexit 0\n"), "{out}");
}

/// Vulkan's last-vertex provoking mode on the Mac's GPU, whose driver
/// (MoltenVK) has only the first: the device lists the extension, which
/// is enabled by name, and each topology fwe rotates, drawn by each
/// kind of draw, gives each primitive's flat value from its last vertex,
/// and a pipeline in the first-vertex mode from its first
/// (guests/c/vkprovoking.c).
#[test]
fn alpine_display_last_vertex_provoking_on_the_gpu() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("vkprovoking");
    let prog = build_c_dynamic("vkprovoking", Libc::Musl, true);
    std::fs::copy(&prog, root.0.join("usr/bin/vkprovoking")).unwrap();
    let out = display_output(&x, "vkprovoking", &root, &["/usr/bin/vkprovoking"], &FWE_VULKAN, 120);
    assert!(out.starts_with("last-vertex provoking: 1, its extension listed\n"), "{out}");
    // A draw with a count only where the device has them.
    let cases = if out.contains("indirect count: 1") { 31 } else { 30 };
    assert!(out.ends_with(&format!("{cases} of {cases} cases ok\n")), "{out}");
}

/// fwe's Vulkan driver in a program with its own `malloc`, as Chromium's
/// and Firefox's: the replies libxcb makes with it for an X window's
/// surface are freed by the program's `free`, never the C library's
/// (guests/c/vkxcbmalloc.c).
#[test]
fn alpine_display_vulkan_surface_in_a_program_with_its_own_malloc() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("vkxcbmalloc");
    let prog = build_c_dynamic("vkxcbmalloc", Libc::Musl, true);
    std::fs::copy(&prog, root.0.join("usr/bin/vkxcbmalloc")).unwrap();
    let out = display_output(&x, "vkxcbmalloc", &root, &["/usr/bin/vkxcbmalloc"], &FWE_VULKAN, 120);
    assert_eq!(
        out,
        "supported: 1\n\
         capabilities: 0, extent 64x48\n\
         the window's replies freed by the program's free: yes\n"
    );
}

/// Vulkan's transform feedback on the Mac's GPU, whose driver (MoltenVK)
/// has none: a vertex shader's outputs are captured in Vulkan's order for
/// each topology and kind of draw, with instances and a restart; a buffer
/// too small keeps whole primitives and its query counts them; counter
/// buffers resume a capture in the next render pass
/// (guests/c/vkxfb.c).
#[test]
fn alpine_display_transform_feedback_on_the_gpu() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("vkxfb");
    let prog = build_c_dynamic("vkxfb", Libc::Musl, true);
    std::fs::copy(&prog, root.0.join("usr/bin/vkxfb")).unwrap();
    let out = display_output(&x, "vkxfb", &root, &["/usr/bin/vkxfb"], &FWE_VULKAN, 120);
    assert!(out.starts_with("transform feedback: 1\n"), "{out}");
    // Draws with a count (one for each topology) only where the device
    // has them.
    let cases = if out.contains("indirect count: 1") { 40 } else { 34 };
    assert!(out.ends_with(&format!("{cases} of {cases} cases ok\n")), "{out}");
}

/// dma-bufs of fwe's Vulkan driver: an image of the linear modifier,
/// cleared on the Mac's GPU, exported as a dma-buf that a fork child reads
/// by its own mapping once the GPU's writes are done, imported into a
/// second image, and imported by another process that draws into it, whose
/// pixels the first then reads by mapping and on the GPU; the render
/// node's handle of it, and its sync files and semaphores', as Zink uses
/// them (guests/c/vkdmabuf.c).
#[test]
fn alpine_display_dma_bufs_on_the_gpu() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("vkdmabuf");
    let prog = build_c_dynamic("vkdmabuf", Libc::Musl, true);
    std::fs::copy(&prog, root.0.join("usr/bin/vkdmabuf")).unwrap();
    let out = display_output(&x, "vkdmabuf", &root, &["/usr/bin/vkdmabuf"], &FWE_VULKAN, 120);
    assert!(out.ends_with("20 of 20 cases ok\n"), "{out}");
}

/// vkcube draws its cube with Vulkan on the Mac's GPU (fwe's driver, its
/// commands run by the Mac's), and it turns.
#[test]
fn alpine_display_vkcube_draws_on_the_gpu() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("vkcube");
    assert_vulkan_on_the_gpu(&x, &root, "vkcube");
    let args = ["--wsi", "xcb", "--width", "300", "--height", "300"];
    let mut gui =
        Gui::start_traced(&x, "vkcube", &root, "/usr/bin/vkcube", &args, &FWE_VULKAN, "--strace");
    // Its window's title (`_NET_WM_NAME`, which fwe's display reads).
    let w = x.window_sized(&mut gui, &["--name", "^Vkcube X11$"], Some((300, 300)), 120);
    let first = x.drawn(&w, "vkcube-first", 10_000, 60);
    assert!(first.drawn > 10_000, "vkcube drew {first:?}: {}", gui.report());
    let next = x.changes(&w, &first, "vkcube-next", 10);
    assert_ne!(next.digest, first.digest, "the cube did not turn: {}", gui.report());
}

/// vkcube on Wayland: its surface's frames, drawn on the GPU by fwe's
/// driver, reach fwe's display through shared memory buffers, paced by the
/// display's frame callbacks; the cube turns.
#[test]
fn alpine_display_vkcube_draws_on_wayland() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("vkcube-wayland");
    let args = ["--wsi", "wayland", "--width", "300", "--height", "300"];
    let mut gui = Gui::start_traced(
        &x,
        "vkcube-wayland",
        &root,
        "/usr/bin/vkcube",
        &args,
        &FWE_VULKAN,
        "--strace",
    );
    // Its toplevel's title: vkcube names no app id on Wayland.
    let w = x.window_sized(&mut gui, &["--name", "^vkcube$"], Some((300, 300)), 120);
    let first = x.drawn(&w, "vkcube-wayland-first", 10_000, 60);
    assert!(first.drawn > 10_000, "vkcube drew {first:?}: {}", gui.report());
    let next = x.changes(&w, &first, "vkcube-wayland-next", 10);
    assert_ne!(next.digest, first.digest, "the cube did not turn: {}", gui.report());
}

/// Vulkan's mock driver (Homebrew's `vulkan-tools`: CPU only, no Metal), as
/// the Mac's driver for tests that need none of the GPU's work done.
fn mock_vulkan_driver() -> Option<String> {
    let m = Path::new("/opt/homebrew/opt/vulkan-tools/lib/mock_icd/VkICD_mock_icd.json");
    if m.exists() {
        return Some(m.display().to_string());
    }
    eprintln!("skipped: no Vulkan mock driver (brew install vulkan-tools)");
    None
}

/// A Linux program's Vulkan loader finds fwe's driver where it looks for
/// drivers (`/etc/vulkan/icd.d`), and through it the Mac's: here Vulkan's
/// mock driver, whose device `vulkaninfo` lists, and on an X display, its
/// surfaces of X windows.
#[test]
fn alpine_display_vulkaninfo_finds_the_macs_driver_through_fwes() {
    if !fetched_program_tests("FWE_DISPLAY_TESTS") {
        return;
    }
    let Some(driver) = mock_vulkan_driver() else { return };
    let scratch = display_root(&alpine_root("display"), "vulkaninfo");
    let root = &scratch.0;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root")
        .arg(root)
        .arg(root.join("usr/bin/vulkaninfo"))
        .arg("--summary")
        .env("FWE_VULKAN_DRIVER", &driver)
        .env("VK_LOADER_DEBUG", "error,warn,driver")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY");
    let out = run_bounded(cmd);
    let text = stdout(&out);
    assert!(
        text.contains("Vulkan Mock Device"),
        "{text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));

    // On an X display: the loader asks fwe's driver for a surface of its
    // own of an X window, which the device presents to.
    let x = XServer::start().expect("the display tests' display, fwe's");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root")
        .arg(root)
        .arg(root.join("usr/bin/vulkaninfo"))
        .env("FWE_VULKAN_DRIVER", &driver)
        .env("VK_LOADER_DEBUG", "error,warn")
        .env("DISPLAY", x.display())
        .env_remove("WAYLAND_DISPLAY");
    let out = run_bounded(cmd);
    let text = stdout(&out);
    let presentable = text.split_once("Presentable Surfaces:").map(|(_, rest)| rest);
    assert!(
        presentable
            .is_some_and(|p| p.contains("VK_KHR_xcb_surface") && p.contains("VK_KHR_xlib_surface")),
        "no presentable X surfaces:\n{}\n{}",
        text.lines().take(40).collect::<Vec<_>>().join("\n"),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
}

/// A program with the Vulkan loader among its libraries, as WebKitGTK's
/// and Mesa's are (the loader's `vkGetDeviceProcAddr` in the global
/// scope): a device made through fwe's driver gives its queue, the
/// driver's functions its own.
#[test]
fn alpine_display_vulkan_through_a_loader_in_the_global_scope() {
    if !fetched_program_tests("FWE_DISPLAY_TESTS") {
        return;
    }
    let Some(driver) = mock_vulkan_driver() else { return };
    let scratch = display_root(&alpine_root("display"), "vkglobal");
    let root = &scratch.0;
    let prog = build_c_dynamic("vkglobal", Libc::Musl, true);
    let inside = root.join("tmp/vkglobal");
    std::fs::copy(&prog, &inside).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(root).arg(&inside).env("FWE_VULKAN_DRIVER", &driver);
    let out = run_bounded(cmd);
    assert_eq!(
        stdout(&out),
        "instance: 0\nphysical device: found\ndevice: 0\nqueue: taken\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// A fork child's copy of its parent's open of the GPU device fails (the
/// driver's objects are the parent's); its own open moves it into a fresh
/// fwe (macOS's libraries, Metal's shader compiler among them, work only in
/// a process exec'd since its fork) and works, whether or not the parent
/// used the device, its pid, memory and other threads (blocked in a read,
/// a futex wait and an epoll wait) going on as they were, its heap too
/// (glibc's and musl's malloc: chunks allocated before the move freed
/// after it), code it made at run time and called through a register
/// before the move called again after it (its call site linked to a stub
/// that leaves for fwe's exit gate), a signal it handles before the move
/// handled after it (glibc's handler returning through fwe's trampoline),
/// and memory it shares with its parent stays shared; after an `execve`
/// its own open works too, and the parent's open goes on working.
#[test]
fn gpu_device_across_fork_and_exec() {
    let Some(driver) = mock_vulkan_driver() else { return };
    for libc in [Libc::Glibc, Libc::Musl] {
        let prog = build_c_dynamic("gpufork", libc, true);
        let root = libc_rootfs(libc, &format!("gpufork-{libc:?}"));
        // Inside the root, where `/proc/self/exe` leads back to it.
        let inside = root.join("gpufork");
        std::fs::copy(&prog, &inside).unwrap();
        // Every process's trace and fwe's notes (a move that failed says
        // why there), shown if the test fails.
        let trace = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("gpufork-{libc:?}-{}.trace", std::process::id()));
        let _ = std::fs::remove_file(&trace);
        let run = |args: &[&str]| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
            cmd.arg("--strace").arg(format!("--strace-file={}", trace.display()));
            cmd.arg("--root").arg(&root).arg(&inside).args(args).env("FWE_VULKAN_DRIVER", &driver);
            run_bounded(cmd)
        };
        let traced = || {
            let t = std::fs::read_to_string(&trace).unwrap_or_default();
            let notes: Vec<&str> = t.lines().filter(|l| !l.contains(") = ")).collect();
            let calls: Vec<&str> = t.lines().rev().take(120).collect();
            format!(
                "\n--- fwe's notes:\n{}\n--- the last calls:\n{}",
                notes.join("\n"),
                calls.join("\n")
            )
        };
        let used = run(&[]);
        let fresh = run(&["fresh"]);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            stdout(&used),
            "parent: the driver works\n\
             child: inherited open ENODEV, own open works\n\
             child: pid kept, memory kept, its threads went on\n\
             child: its heap kept and goes on\n\
             child: code made at run time called before and after\n\
             child: a signal handled before and after\n\
             exec'd child: its own open works\n\
             parent: shared memory written by the moved child\n\
             parent: child exit 0, its open works\n",
            "{libc:?}: {}{}",
            String::from_utf8_lossy(&used.stderr),
            traced()
        );
        assert_eq!(used.status.code(), Some(0), "{libc:?}");
        assert_eq!(
            stdout(&fresh),
            "child: own open works\n\
             child: pid kept, memory kept, its threads went on\n\
             child: its heap kept and goes on\n\
             child: code made at run time called before and after\n\
             child: a signal handled before and after\n\
             exec'd child: its own open works\n\
             parent: shared memory written by the moved child\n\
             parent: child exit 0\n",
            "{libc:?}: {}",
            String::from_utf8_lossy(&fresh.stderr)
        );
        assert_eq!(fresh.status.code(), Some(0), "{libc:?}");
    }
}

/// The GPU's DRM device as libdrm finds it: `/dev/dri/card0` (226:0) and
/// `/dev/dri/renderD128` (226:128), one platform device of the driver
/// `fwe` through `/sys/dev/char`, listed in `/sys/class/drm`; the render
/// node's ioctls name the driver `fwe`, give a render node's capabilities, and refuse
/// buffers and the primary node's calls; the primary node's give the
/// device's unique name and a magic number, and refuse the master (the
/// display's) and modesetting (guests/c/drmnode.c).
#[test]
fn gpu_drm_device_as_libdrm_finds_it() {
    let Some(driver) = mock_vulkan_driver() else { return };
    let prog = build_c_dynamic("drmnode", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "drmnode");
    let inside = root.join("drmnode");
    std::fs::copy(&prog, &inside).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&inside).env("FWE_VULKAN_DRIVER", &driver);
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        stdout(&out),
        "/dev/dri: card0 renderD128\n\
         node: char 226:128\n\
         /sys/dev/char/226:128/device/drm: there\n\
         subsystem: platform\n\
         device: /sys/devices/platform/fwe-gpu\n\
         its drm: card0 renderD128\n\
         its driver: fwe\n\
         its uevent: DRIVER=fwe MODALIAS=platform:fwe-gpu \n\
         uevent: MAJOR=226 MINOR=128 DEVNAME=dri/renderD128 DEVTYPE=drm_minor \n\
         /sys/class/drm: card0 renderD128\n\
         open: char 226:128\n\
         version: fwe 1.0.0, its name 3 bytes\n\
         timestamps monotonic: 1, prime: 3\n\
         prime import of no dma-buf: EINVAL\n\
         render node's magic: errno 13\n\
         sent render node's version: fwe\n\
         write to sent /dev/full: ENOSPC\n\
         primary node: char 226:0\n\
         its device: /sys/devices/platform/fwe-gpu\n\
         its version: fwe\n\
         unique: fwe-gpu\n\
         magic: given\n\
         set master: EBUSY\n\
         modesetting: EOPNOTSUPP\n\
         driconf: the node's kernel driver takes zink\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// The tests' Mac Vulkan driver (`tests/fake_vulkan_driver.c`), which does
/// as Metal does under MoltenVK: built for test `test`, with its manifest;
/// the manifest's path.
fn fake_vulkan_driver(test: &str) -> PathBuf {
    let dir = out_dir().join(format!("fake-vulkan-{test}"));
    std::fs::create_dir_all(&dir).unwrap();
    let lib = dir.join("libfake_vulkan.dylib");
    let source = repo().join("crates/fwe/tests/fake_vulkan_driver.c");
    run_to(
        Command::new("clang")
            .args(["-dynamiclib", "-O1", "-Wall", "-Wextra", "-Werror"])
            .arg(&source),
        &lib,
    );
    let manifest = dir.join("fake_icd.json");
    write_whole(
        &manifest,
        format!(
            "{{\"file_format_version\": \"1.0.1\", \"ICD\": {{\"library_path\": \"{}\", \
             \"api_version\": \"1.3.0\"}}}}\n",
            lib.display()
        ),
    );
    manifest
}

/// What the Mac's Vulkan driver does in fwe's process stays out of the
/// program's way: the descriptors it opens are not the program's, a signal
/// the host gives one of its threads reaches the program's waiting thread,
/// and a wait on a fence that never signals ends at its timeout.
#[test]
fn gpu_driver_descriptors_and_threads_are_not_the_programs() {
    let prog = build_c_dynamic("gpuhygiene", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "gpuhygiene");
    let manifest = fake_vulkan_driver("hygiene");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).env("FWE_VULKAN_DRIVER", &manifest);
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        stdout(&out),
        "descriptors: the program's own\n\
         signal: taken while waiting\n\
         fence: timed out\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// A bad pointer the driver writes through ends the process with SIGSEGV,
/// as a fault in a Linux driver's code in the process does.
#[test]
fn gpu_driver_fault_on_a_bad_pointer_is_sigsegv() {
    use std::os::unix::process::ExitStatusExt;
    let prog = build_c_dynamic("gpuhygiene", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "gpuhygiene-fault");
    let manifest = fake_vulkan_driver("fault");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(&prog).arg("fault").env("FWE_VULKAN_DRIVER", &manifest);
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(stdout(&out), "", "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.signal(), Some(libc::SIGSEGV), "{:?}", out.status);
}

/// glxgears draws with OpenGL on the Mac's GPU: Mesa's Zink, OpenGL on
/// Vulkan, on fwe's driver, in an X server with GLX (Alpine's Xvfb, run by
/// fwe), which names the renderer; its gears drawn and turning.
/// Xvfb has no DRI3, which GLX asks of Zink unless told it can present
/// another way (`LIBGL_KOPPER_DRI2`): Zink then shows its frames through
/// Vulkan's swapchain, as vkcube does.
#[test]
fn alpine_display_glxgears_draws_on_the_gpu() {
    if !fetched_program_tests("FWE_DISPLAY_TESTS") {
        return;
    }
    let root = x11_root("glxgears-gpu");
    let x = XServer::in_root(&root);
    let mut env = FWE_VULKAN.to_vec();
    env.extend([
        ("MESA_LOADER_DRIVER_OVERRIDE", "zink"),
        ("LIBGL_KOPPER_DRI2", "1"),
        ("LIBGL_DEBUG", "verbose"),
    ]);
    let local = |program: &str| format!("DISPLAY=:{} exec {program}", x.number);
    let glxinfo = local("/usr/bin/glxinfo -B");
    let info = display_output(&x, "glxinfo-gpu", &root, &["/bin/sh", "-c", &glxinfo], &env, 120);
    let renderer = info.lines().find(|l| l.contains("OpenGL renderer string")).unwrap_or_default();
    assert!(renderer.contains("zink") && renderer.contains("Apple"), "not on the GPU:\n{info}");
    let command = local("/usr/bin/glxgears -geometry 300x300+0+0");
    let mut gui = Gui::start(&x, "glxgears-gpu", &root, "/bin/sh", &["-c", &command], &env);
    let w = x.window(&mut gui, &["--name", "glxgears"], 120);
    let first = x.drawn(&w, "glxgears-gpu-first", 10_000, 60);
    assert!(first.drawn > 10_000, "glxgears drew {first:?}: {}", gui.report());
    let next = x.changes(&w, &first, "glxgears-gpu-next", 10);
    assert_ne!(next.digest, first.digest, "the gears did not turn: {}", gui.report());
}

/// Mesa's Zink on the Mac's GPU gives OpenGL 3.0 and OpenGL ES 3.0, which
/// need transform feedback (fwe's driver's, MoltenVK having none):
/// `glxinfo` names the GPU and the versions.
#[test]
fn alpine_display_zink_gives_opengl_3_on_the_gpu() {
    if !fetched_program_tests("FWE_DISPLAY_TESTS") {
        return;
    }
    let root = x11_root("zink-versions");
    let x = XServer::in_root(&root);
    let mut env = FWE_VULKAN.to_vec();
    env.extend([("MESA_LOADER_DRIVER_OVERRIDE", "zink"), ("LIBGL_KOPPER_DRI2", "1")]);
    let glxinfo = format!("DISPLAY=:{} exec /usr/bin/glxinfo -B", x.number);
    let info = display_output(&x, "zink-versions", &root, &["/bin/sh", "-c", &glxinfo], &env, 120);
    let renderer = info.lines().find(|l| l.contains("OpenGL renderer string")).unwrap_or_default();
    assert!(renderer.contains("zink") && renderer.contains("Apple"), "not on the GPU:\n{info}");
    // The major and minor version after `label` on its line.
    let version = |label: &str| -> (u32, u32) {
        let line = info.lines().find(|l| l.contains(label)).unwrap_or_default();
        let at = line.find(label).map_or(line.len(), |i| i + label.len());
        let text = line[at..].trim_start_matches(|c: char| !c.is_ascii_digit());
        let mut parts = text.split(|c: char| !c.is_ascii_digit());
        let major = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        (major, minor)
    };
    assert!(version("OpenGL core profile version string:") >= (3, 0), "{info}");
    assert!(version("OpenGL ES profile version string:") >= (3, 0), "{info}");
}

/// Mesa's OpenGL on Wayland on the Mac's GPU, as a program finds it with
/// nothing set for Mesa: EGL takes the render node fwe's display names,
/// Mesa has no driver of its own for it and takes Zink, over fwe's Vulkan
/// driver.
#[test]
fn alpine_display_opengl_on_wayland_on_the_gpu() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("eglinfo-wayland");
    let info = display_output(
        &x,
        "eglinfo-wayland",
        &root,
        &["/usr/bin/eglinfo", "-B", "-p", "wayland"],
        &FWE_VULKAN,
        120,
    );
    let on_gpu = |l: &&str| l.contains("renderer") && l.contains("zink") && l.contains("Apple");
    assert!(info.lines().any(|l| on_gpu(&l)), "not on the GPU:\n{info}");
}

/// Mesa's OpenGL in an X program on fwe's display, on the Mac's GPU with
/// nothing set for Mesa: the display's Xwayland draws with glamor (Zink, by
/// dma-bufs of fwe's Vulkan driver the display imports) and offers DRI3,
/// which Mesa's GLX takes Zink to need; `glxinfo` names the GPU, and
/// glxgears' frames, dma-bufs it hands Xwayland, are drawn and turn.
#[test]
fn alpine_display_opengl_on_x_on_the_gpu() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("glx-on-display");
    let info =
        display_output(&x, "glxinfo-display", &root, &["/usr/bin/glxinfo", "-B"], &FWE_VULKAN, 120);
    let renderer = info.lines().find(|l| l.contains("OpenGL renderer string")).unwrap_or_default();
    assert!(renderer.contains("zink") && renderer.contains("Apple"), "not on the GPU:\n{info}");
    assert!(info.contains("direct rendering: Yes"), "{info}");
    let args = ["-geometry", "300x300"];
    let mut gui =
        Gui::start(&x, "glxgears-display", &root, "/usr/bin/glxgears", &args, &FWE_VULKAN);
    let w = x.window(&mut gui, &["--name", "glxgears"], 120);
    let first = x.drawn(&w, "glxgears-display-first", 10_000, 60);
    assert!(first.drawn > 10_000, "glxgears drew {first:?}: {}", gui.report());
    let next = x.changes(&w, &first, "glxgears-display-next", 10);
    assert_ne!(next.digest, first.digest, "the gears did not turn: {}", gui.report());
}

/// Wine's Notepad, a Windows program, drawn through Wine's X11 driver in
/// the VM (Wine needs 4 KiB pages: on the stand-in here): its window drawn,
/// and what is typed into it shown.
#[test]
fn alpine_display_wine_notepad_in_the_vm() {
    let Some(x) = display_tests() else { return };
    let root = display_root(&alpine_root("wine-x11"), "wine");
    let wine = |name: &str, command: &str| {
        let mut cmd = hv_command().expect("the hypervisor stand-in");
        cmd.arg("--vm")
            .arg(format!("--strace-file={}", display_dir().join(format!("{name}.trace")).display()))
            .arg("--root")
            .arg(&root.0)
            .arg(root.0.join("bin/busybox"))
            .args(["sh", "-c", command])
            .env_clear()
            .env("HOME", "/root")
            .env("PATH", "/usr/bin:/bin")
            .env("WINEPREFIX", "/root/.wine")
            .env("WINEDEBUG", "err+all,warn+x11drv,+timestamp,+pid")
            .env("WINEDLLOVERRIDES", "mscoree,mshtml=")
            .env("DISPLAY", x.display());
        Gui::run(name, cmd)
    };
    let mut boot = wine("wineboot", "wine wineboot --init; wineserver -w");
    let status = boot.exits(1800);
    assert!(status.success(), "wineboot: {status}: {}", boot.report());
    let mut notepad = wine("notepad", "wine notepad");
    let w = x.window(&mut notepad, &["--name", "Notepad"], 1800);
    let before = x.drawn(&w, "notepad-before", 5000, 120);
    assert!(before.drawn > 5000, "Notepad drew {before:?}: {}", notepad.report());
    x.type_into(&w, "typed into Notepad");
    let after = x.changes(&w, &before, "notepad-typed", 300);
    assert_ne!(after.digest, before.digest, "typing showed nothing: {}", notepad.report());
}

/// fwe's Wine (`FWE_WINE_NATIVE`: a build of `tools/wine/build.py`, CI's
/// `wine-build` job's) in a display root of `test`'s own, put in its
/// `/usr/local` by `fwe-fetch wine` as a user's is, and a prefix made in
/// it (`wineboot`); `None`, the test skipped, where no build is named.
fn wine_display_root(x: &XServer, test: &str) -> Option<ScratchRoot> {
    let Some(build) = std::env::var_os("FWE_WINE_NATIVE") else {
        eprintln!("skipped: set FWE_WINE_NATIVE to a build of tools/wine/build.py");
        return None;
    };
    let root = x11_root(test);
    let fetched = Command::new("sh")
        .arg(repo().join("tools/fwe-fetch"))
        .arg("wine")
        .arg(&root.0)
        .env("FWE_WINE", build)
        .output_alone()
        .unwrap();
    assert!(
        fetched.status.success(),
        "fwe-fetch wine: {}",
        String::from_utf8_lossy(&fetched.stderr)
    );
    let mut boot = wine_on_display(x, &root, &format!("{test}-wineboot"), &["wineboot", "--init"]);
    let status = boot.exits(600);
    assert!(status.success(), "wineboot: {status}: {}", boot.report());
    Some(root)
}

/// `wine ARGS` natively in display root `root` (`wine_display_root`), as
/// program `name`, waiting for wineserver to end with it; its calls that
/// fail are traced, with each `openat` (the GPU's device among them).
fn wine_on_display(x: &XServer, root: &ScratchRoot, name: &str, args: &[&str]) -> Gui {
    let words: Vec<String> = args.iter().map(|a| format!("'{a}'")).collect();
    let script = format!("wine {}; s=$?; wineserver -w; exit $s", words.join(" "));
    let env = [
        ("PATH", "/usr/local/bin:/usr/bin:/bin"),
        ("WINEPREFIX", "/root/.wine"),
        // No Mono or Gecko to offer to install; Wine's errors, and its
        // loader's warnings: which module failed to load, and why.
        ("WINEDLLOVERRIDES", "mscoree,mshtml="),
        ("WINEDEBUG", "err+all,warn+module,+timestamp,+pid"),
    ];
    // busybox by name: `/bin/sh` is an absolute link the host would follow
    // out of the root.
    Gui::start_traced(
        x,
        name,
        root,
        "/bin/busybox",
        &["sh", "-c", &script],
        &env,
        "--strace=failures,openat",
    )
}

/// Wine's own Notepad, Minesweeper and Registry Editor, natively through
/// fwe's Wine and its X11 driver on fwe's display: each window drawn, and
/// what is typed into Notepad shown.
#[test]
fn alpine_display_wine_natively_draws_its_programs() {
    let Some(x) = display_tests() else { return };
    let Some(root) = wine_display_root(&x, "wine-native-programs") else { return };
    let mut notepad = wine_on_display(&x, &root, "wine-notepad", &["notepad"]);
    let w = x.window(&mut notepad, &["--name", "Notepad"], 300);
    let before = x.drawn(&w, "wine-notepad-before", 5000, 120);
    assert!(before.drawn > 5000, "Notepad drew {before:?}: {}", notepad.report());
    x.settled(&w, "wine-notepad-settled", 60);
    x.type_into(&w, "typed into Notepad");
    let after = x.changes(&w, &before, "wine-notepad-typed", 120);
    assert_ne!(after.digest, before.digest, "typing showed nothing: {}", notepad.report());
    for (program, title) in [("winemine", "WineMine"), ("regedit", "Registry Editor")] {
        let name = format!("wine-{program}");
        let mut gui = wine_on_display(&x, &root, &name, &[program]);
        let w = x.window(&mut gui, &["--name", title], 300);
        let shot = x.drawn(&w, &name, 2000, 120);
        assert!(shot.drawn > 2000, "{title} drew {shot:?}: {}", gui.report());
    }
}

/// What a Direct3D translator to Vulkan requires of a device: the
/// extensions, and the features and properties (by their names in
/// `vulkaninfo`'s report), each read from its source at the release named.
struct D3dTranslator {
    name: &'static str,
    extensions: &'static [&'static str],
    features: &'static [&'static str],
}

/// DXVK 3.2.1 (Direct3D 8 to 11; `src/dxvk/dxvk_device_info.cpp`,
/// `checkDeviceCompatibility`) and VKD3D-Proton 3.2 (Direct3D 12;
/// `libs/vkd3d/device.c`, `vkd3d_init_device_caps`). DXVK also requires
/// Vulkan 1.3.
const D3D_TRANSLATORS: [D3dTranslator; 2] = [
    D3dTranslator {
        name: "DXVK 3.2.1",
        extensions: &[
            "VK_KHR_swapchain",
            "VK_KHR_load_store_op_none",
            "VK_KHR_maintenance5",
            "VK_KHR_maintenance6",
            "VK_EXT_depth_clip_enable",
            "VK_EXT_robustness2",
        ],
        features: &[
            "depthBiasClamp",
            "depthClamp",
            "dualSrcBlend",
            "fillModeNonSolid",
            "fragmentStoresAndAtomics",
            "fullDrawIndexUint32",
            "geometryShader",
            "imageCubeArray",
            "independentBlend",
            "multiDrawIndirect",
            "multiViewport",
            "occlusionQueryPrecise",
            "robustBufferAccess",
            "sampleRateShading",
            "samplerAnisotropy",
            "shaderClipDistance",
            "shaderCullDistance",
            "shaderImageGatherExtended",
            "shaderInt16",
            "shaderInt64",
            "shaderSampledImageArrayDynamicIndexing",
            "textureCompressionBC",
            "shaderDrawParameters",
            "storageBuffer16BitAccess",
            "bufferDeviceAddress",
            "descriptorIndexing",
            "storageBuffer8BitAccess",
            "shaderInt8",
            "timelineSemaphore",
            "uniformBufferStandardLayout",
            "vulkanMemoryModel",
            "descriptorBindingSampledImageUpdateAfterBind",
            "descriptorBindingUpdateUnusedWhilePending",
            "descriptorBindingPartiallyBound",
            "hostQueryReset",
            "runtimeDescriptorArray",
            "samplerMirrorClampToEdge",
            "scalarBlockLayout",
            "inlineUniformBlock",
            "computeFullSubgroups",
            "dynamicRendering",
            "maintenance4",
            "shaderDemoteToHelperInvocation",
            "shaderZeroInitializeWorkgroupMemory",
            "subgroupSizeControl",
            "synchronization2",
            "depthClipEnable",
            "robustBufferAccess2",
            "nullDescriptor",
            "maintenance5",
            "maintenance6",
        ],
    },
    D3dTranslator {
        name: "VKD3D-Proton 3.2",
        extensions: &[
            "VK_KHR_push_descriptor",
            "VK_EXT_transform_feedback",
            "VK_EXT_robustness2",
            "VK_KHR_maintenance5",
            "VK_KHR_maintenance6",
        ],
        features: &[
            "vertexAttributeInstanceRateDivisor",
            "vertexAttributeInstanceRateZeroDivisor",
            "transformFeedbackQueries",
            "storageTexelBufferOffsetSingleTexelAlignment",
            "uniformTexelBufferOffsetSingleTexelAlignment",
            "samplerMirrorClampToEdge",
            "robustBufferAccess2",
            "robustImageAccess2",
            "nullDescriptor",
            "shaderDrawParameters",
            "maintenance5",
            "maintenance6",
        ],
    },
];

/// What each of [`D3D_TRANSLATORS`] lacks of the device `vulkaninfo`'s
/// full report `info` describes: a line each, `NAME lacks: WHAT...`, and
/// the device's Vulkan version.
fn d3d_translators_lack(info: &str) -> String {
    let mut on = std::collections::HashSet::new();
    let mut extensions = std::collections::HashSet::new();
    let mut version = "";
    for line in info.lines() {
        let line = line.trim();
        if let Some((name, value)) = line.split_once(" = ") {
            let (name, value) = (name.trim(), value.trim());
            if value == "true" {
                on.insert(name.to_string());
            }
            if name == "apiVersion" && version.is_empty() {
                version = value;
            }
        } else if let Some((name, _)) = line.split_once(" : extension revision") {
            extensions.insert(name.trim().to_string());
        }
    }
    let mut out = format!("device: Vulkan {version}\n");
    for t in &D3D_TRANSLATORS {
        let lacks: Vec<&str> = t
            .extensions
            .iter()
            .filter(|e| !extensions.contains(**e))
            .chain(t.features.iter().filter(|f| !on.contains(**f)))
            .copied()
            .collect();
        out += &format!("{} lacks: {}\n", t.name, lacks.join(" "));
    }
    out
}

/// Direct3D natively through fwe's Wine, on the Mac's GPU: Wine's
/// Direct3D (wined3d) draws `guests/windows/d3ddemo.c`'s turning triangle
/// through Wine's OpenGL, Mesa's Zink and fwe's Vulkan driver; the probe
/// finds Wine's OpenGL is Zink's on the Mac's GPU, and Direct3D 11 and 12
/// make devices; the frame read back holds the triangle, its window shows
/// it turning, and the demo's processes opened the GPU's device. What the
/// probe finds, and what DXVK and VKD3D-Proton would lack of fwe's driver
/// (geometry shaders, which Metal has none of, among it), goes to the
/// test's output (`wine-d3d-probe.out`, `wine-d3d-lacks.out`).
#[test]
fn alpine_display_wine_direct3d_on_the_gpu() {
    let Some(x) = display_tests() else { return };
    let Some(root) = wine_display_root(&x, "wine-d3d") else { return };
    run_checked(
        Command::new("zig")
            .args(["cc", "-target", "aarch64-windows-gnu", "-O1", "-o"])
            .arg(root.0.join("tmp/d3ddemo.exe"))
            .arg(repo().join("guests/windows/d3ddemo.c"))
            .args(["-ld3d9", "-ld3d11", "-ld3d12", "-ldxgi", "-lopengl32", "-lgdi32"]),
    );
    let info = display_output(
        &x,
        "wine-d3d-vulkaninfo",
        &root,
        &["/usr/bin/vulkaninfo"],
        &FWE_VULKAN,
        120,
    );
    let lacks = d3d_translators_lack(&info);
    std::fs::write(display_dir().join("wine-d3d-lacks.out"), &lacks).unwrap();
    eprintln!("--- what the translators lack of fwe's driver:\n{lacks}");
    assert!(
        lacks.lines().any(|l| l.starts_with("DXVK") && l.contains("geometryShader")),
        "{lacks}"
    );
    let mut probe = wine_on_display(&x, &root, "wine-d3d-probe", &["/tmp/d3ddemo.exe", "probe"]);
    let status = probe.exits(300);
    let said =
        std::fs::read_to_string(display_dir().join("wine-d3d-probe.out")).unwrap_or_default();
    eprintln!("--- the Direct3D probe ({status}):\n{said}");
    assert!(status.success(), "{}", probe.report());
    let opengl = said.lines().find(|l| l.starts_with("opengl:")).unwrap_or_default();
    assert!(opengl.contains("zink") && opengl.contains("Apple"), "not on the GPU:\n{said}");
    // What docs/linux-on-macos.md says of them (Wine's console ends lines with \r\n).
    let lines: Vec<&str> = said.lines().map(str::trim_end).collect();
    assert!(lines.iter().any(|l| l.starts_with("d3d9: adapter")), "no Direct3D 9:\n{said}");
    for made in ["d3d11: feature level 9_3", "d3d12: feature level 11_0"] {
        assert!(lines.contains(&made), "no {made:?}:\n{said}");
    }
    let mut demo = wine_on_display(&x, &root, "wine-d3d", &["/tmp/d3ddemo.exe"]);
    let w = x.window(&mut demo, &["--name", "fwe Direct3D demo"], 300);
    let first = x.drawn(&w, "wine-d3d-first", 5000, 120);
    assert!(first.drawn > 5000, "the demo drew {first:?}: {}", demo.report());
    let next = x.changes(&w, &first, "wine-d3d-next", 30);
    assert_ne!(next.digest, first.digest, "the triangle did not turn: {}", demo.report());
    let said = std::fs::read_to_string(display_dir().join("wine-d3d.out")).unwrap_or_default();
    let back = said.lines().find(|l| l.starts_with("read back:")).unwrap_or_default();
    let middle = back.rsplit(' ').next().unwrap_or_default();
    assert!(
        back.contains("background") && middle != "204060",
        "the frame read back: {back:?}: {}",
        demo.report()
    );
    let trace = std::fs::read_to_string(display_dir().join("wine-d3d.trace")).unwrap_or_default();
    let opened = trace.lines().any(|l| l.contains("\"/dev/fwe-gpu\"") && !l.contains(") = -"));
    assert!(opened, "the GPU's device was not opened: {}", demo.report());
}

/// Wayland: Weston, drawing on the X display (its X11 back end, Pixman's
/// renderer), with a Wayland client and an X11 one in it. foot (a Wayland
/// terminal) is drawn in Weston's window and runs what is typed into it
/// (the keys going from the X server through Weston to foot); then xeyes,
/// on the display of Weston's Xwayland, is drawn there too. That display
/// is `:1`: fwe's display holds `:0`, its abstract name too, which an X
/// server of the guest's own cannot bind, as on a Linux system with `:0`
/// running (and an X client of another root, which tries `:0`'s abstract
/// name first, reaches fwe's display, not Weston's).
#[test]
fn alpine_display_weston_runs_wayland_and_xwayland_clients() {
    let Some(x) = display_tests() else { return };
    let root = x11_root("weston");
    // No panel (its clock would change what the window shows), and a
    // background of one colour: what changes is the clients'.
    let config = root.0.join("root/.config");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("weston.ini"),
        "[shell]\npanel-position=none\nbackground-color=0xff204060\n",
    )
    .unwrap();
    let args = [
        "--backend=x11",
        "--renderer=pixman",
        "--socket=wayland-1",
        "--xwayland",
        "--width=800",
        "--height=600",
    ];
    let mut weston = Gui::start(&x, "weston", &root, "/usr/bin/weston", &args, &[]);
    // Found by its class: Weston names its window only in `_NET_WM_NAME`,
    // which xdotool's `--name` does not read.
    let w = x.window(&mut weston, &["--class", "Weston Compositor"], 180);
    // Empty: its background drawn over most of it.
    let began = Instant::now();
    let empty = loop {
        let now = x.shot(&w, "weston-empty");
        if now.count(0x204060) > now.pixels / 2 {
            break now;
        }
        assert!(
            began.elapsed() < Duration::from_secs(60),
            "no background drawn: {now:?}: {}",
            weston.report()
        );
        std::thread::sleep(Duration::from_millis(500));
    };
    let wl = [("WAYLAND_DISPLAY", "wayland-1")];
    let mut foot = Gui::start(&x, "foot", &root, "/usr/bin/foot", &[], &wl);
    // Its window drawn whole, not a first change (the pointer's, say).
    let with_foot = x.drawn(&w, "weston-foot", empty.drawn + 10_000, 120);
    assert!(
        with_foot.drawn > empty.drawn + 10_000,
        "foot drew {with_foot:?} on {empty:?}: {}\n{}",
        foot.report(),
        weston.report()
    );
    // Foot done drawing (its shell's prompt shown), its window Weston's
    // focus since it was mapped.
    x.settled(&w, "weston-foot-settled", 60);
    x.type_into(&w, "echo typed in foot > /tmp/typed\n");
    let typed = root.0.join("tmp/typed");
    let began = Instant::now();
    while std::fs::read_to_string(&typed).unwrap_or_default() != "typed in foot\n" {
        if began.elapsed() > Duration::from_secs(60) {
            // Where fwe's display sent the keys, and what moved its
            // keyboard.
            let display = match x.run {
                Run::Fwe => format!("\n--- fwe's display's log:\n{}", display_log()),
                _ => String::new(),
            };
            panic!("foot ran nothing: {}\n{}{display}", foot.report(), weston.report());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    // Xwayland's display is the guest's own, the number Weston says.
    let log = std::fs::read_to_string(display_dir().join("weston.err")).unwrap_or_default();
    let number = log.lines().find_map(|l| l.split("xserver listening on display :").nth(1));
    assert_eq!(number, Some("1"), "{}", weston.report());
    let before = x.shot(&w, "weston-before-xeyes");
    let xeyes = ["-c", "DISPLAY=:1 exec /usr/bin/xeyes"];
    let mut eyes = Gui::start(&x, "xeyes-xwayland", &root, "/bin/sh", &xeyes, &[]);
    let with_eyes = x.changes(&w, &before, "weston-xeyes", 180);
    assert_ne!(with_eyes.digest, before.digest, "xeyes drew nothing: {}", eyes.report());
}

/// The toolkits' root (`guests/alpine/fetch/toolkits.txt`: GTK 3 and 4
/// and their demos, Python with tkinter and PyQt6), a root of its own for
/// `test`.
fn toolkits_root(test: &str) -> ScratchRoot {
    display_root(&alpine_root("toolkits"), test)
}

/// A program of a toolkit's that draws a 200×100 block of #3366cc and,
/// when `q` is pressed, writes `/tmp/keyed` and ends: its window drawn,
/// then the key taken.
fn toolkit_draws_and_takes_a_key(x: &XServer, name: &str, root: &ScratchRoot, gui: Gui) {
    let mut gui = gui;
    // Its own title: the toolkits' tests run at once on one display.
    let w = x.window(&mut gui, &["--name", &format!("^fwe-toolkit-{name}$")], 180);
    let began = Instant::now();
    loop {
        let shot = x.shot(&w, name);
        if shot.count(0x3366cc) >= 18000 {
            break;
        }
        assert!(
            began.elapsed() < Duration::from_secs(60),
            "{name} drew {shot:?}: {}",
            gui.report()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    x.key_into(&w, "q");
    let status = gui.exits(60);
    assert!(status.success(), "{name}: {status}: {}", gui.report());
    assert_eq!(std::fs::read_to_string(root.0.join("tmp/keyed")).ok().as_deref(), Some("q"));
}

/// tkinter (Python's Tk): a canvas drawn, a key bound.
#[test]
fn alpine_display_tkinter_draws_and_takes_a_key() {
    let Some(x) = display_tests() else { return };
    let root = toolkits_root("tkinter");
    std::fs::write(
        root.0.join("tmp/app.py"),
        "import tkinter as tk\n\
         w = tk.Tk()\n\
         w.title('fwe-toolkit-tkinter')\n\
         c = tk.Canvas(w, width=240, height=140, highlightthickness=0, bg='white')\n\
         c.create_rectangle(20, 20, 220, 120, fill='#3366cc', width=0)\n\
         c.pack()\n\
         def key(e):\n    open('/tmp/keyed', 'w').write(e.char)\n    w.destroy()\n\
         w.bind('<Key-q>', key)\n\
         w.mainloop()\n",
    )
    .unwrap();
    let gui = Gui::start(&x, "tkinter", &root, "/usr/bin/python3", &["/tmp/app.py"], &[]);
    toolkit_draws_and_takes_a_key(&x, "tkinter", &root, gui);
}

/// Qt (PyQt6, on X11 through xcb): a widget painted, a key taken.
#[test]
fn alpine_display_qt_draws_and_takes_a_key() {
    let Some(x) = display_tests() else { return };
    let root = toolkits_root("qt");
    std::fs::write(
        root.0.join("tmp/app.py"),
        "import sys\n\
         from PyQt6.QtCore import Qt\n\
         from PyQt6.QtGui import QColor, QPainter\n\
         from PyQt6.QtWidgets import QApplication, QWidget\n\
         class W(QWidget):\n\
         \x20   def paintEvent(self, e):\n\
         \x20       p = QPainter(self)\n\
         \x20       p.fillRect(self.rect(), QColor('white'))\n\
         \x20       p.fillRect(20, 20, 200, 100, QColor('#3366cc'))\n\
         \x20   def keyPressEvent(self, e):\n\
         \x20       if e.key() == Qt.Key.Key_Q:\n\
         \x20           open('/tmp/keyed', 'w').write('q')\n\
         \x20           QApplication.quit()\n\
         app = QApplication(sys.argv)\n\
         w = W()\n\
         w.setWindowTitle('fwe-toolkit-qt')\n\
         w.resize(240, 140)\n\
         w.show()\n\
         sys.exit(app.exec())\n",
    )
    .unwrap();
    let env = [("QT_QPA_PLATFORM", "xcb"), ("QT_SCALE_FACTOR", "1")];
    let gui = Gui::start(&x, "qt", &root, "/usr/bin/python3", &["/tmp/app.py"], &env);
    toolkit_draws_and_takes_a_key(&x, "qt", &root, gui);
}

/// A GTK demo program (`gtk3-demo`, `gtk4-demo`): its window drawn, typing
/// into it searching its list of demos (what it shows changes), and
/// Ctrl+Q ending it.
fn gtk_demo(x: &XServer, name: &str, env: &[(&str, &str)]) {
    let root = toolkits_root(name);
    let mut gui = Gui::start(x, name, &root, &format!("/usr/bin/{name}"), &[], env);
    let w = x.window(&mut gui, &["--class", name], 180);
    let drawn = x.drawn(&w, &format!("{name}-before"), 20_000, 60);
    assert!(drawn.drawn > 20_000, "{name} drew {drawn:?}: {}", gui.report());
    // Its focus where it ends up before keys are typed.
    let before = x.settled(&w, &format!("{name}-before"), 30);
    x.type_into(&w, "button");
    let after = x.changes(&w, &before, &format!("{name}-searched"), 30);
    assert_ne!(after.digest, before.digest, "typing changed nothing: {}", gui.report());
    // The search closed first (GTK 3's is a popup whose grab keeps a
    // close request from its window), then the window closed as a window
    // manager's close button closes it: on a bare Xvfb, gtk3-demo does not
    // quit on ctrl+q, under Linux itself either.
    x.key_into(&w, "Escape");
    // The close asked again every 5 s until the program ends: while the
    // search's grab holds (its Escape not yet taken), the request goes
    // nowhere. One that finds the window gone (a close under way) is no
    // error.
    let began = Instant::now();
    let mut said = Ok(());
    while !gui.ended() {
        assert!(
            began.elapsed() < Duration::from_secs(60),
            "{name} did not close ({said:?}): {}",
            gui.report()
        );
        said = x.try_close(&w);
        let asked = Instant::now();
        while !gui.ended() && asked.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    let status = gui.exits(60);
    assert!(status.success(), "{name}: {status}: {}", gui.report());
}

/// GTK 3's demo program.
#[test]
fn alpine_display_gtk3_demo_runs() {
    let Some(x) = display_tests() else { return };
    gtk_demo(&x, "gtk3-demo", &[("GDK_BACKEND", "x11")]);
}

/// GTK 4's demo program, drawn by its Cairo renderer (no GPU).
#[test]
fn alpine_display_gtk4_demo_runs() {
    let Some(x) = display_tests() else { return };
    gtk_demo(&x, "gtk4-demo", &[("GDK_BACKEND", "x11"), ("GSK_RENDERER", "cairo")]);
}

/// A root for test `test` of the application tests: the Debian packages
/// `guests/debian/fetch/apps.txt` lists, with the archives
/// `guests/apps/fetch/upstream.txt` lists unpacked into `/opt` (Electron's
/// into `/opt/electron`, the others as they unpack), the Electron app of
/// `guests/apps/electron` in `/opt/fwe-hello`, and users `root` and
/// `nobody`, whose home `/tmp/nobody` is.
fn apps_root(test: &str) -> ScratchRoot {
    static MAKING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = MAKING.lock().unwrap_or_else(|e| e.into_inner());
    let root = fetched_system("apps");
    let other_processes = making(&root);
    let (list, archives) = manifest_in("apps", "upstream");
    let made = format!(
        "{list}{}",
        std::fs::read_to_string(repo().join("guests/apps/electron/main.js")).unwrap()
    );
    let stamp = root.join("opt/.fwe-apps");
    if std::fs::read_to_string(&stamp).ok().as_deref() != Some(made.as_str()) {
        let _ = std::fs::remove_dir_all(root.join("opt"));
        std::fs::create_dir_all(root.join("opt/electron")).unwrap();
        for (url, sha256) in &archives {
            let name = url.rsplit('/').next().unwrap();
            let file = fetch_pinned(name, std::slice::from_ref(url), sha256, "apps");
            if name.ends_with(".zip") {
                run_checked(
                    Command::new("unzip")
                        .arg("-q")
                        .arg(&file)
                        .arg("-d")
                        .arg(root.join("opt/electron")),
                );
            } else {
                run_checked(
                    Command::new("tar").arg("xzf").arg(&file).arg("-C").arg(root.join("opt")),
                );
            }
        }
        run_checked(
            Command::new("cp")
                .arg("-R")
                .arg(repo().join("guests/apps/electron"))
                .arg(root.join("opt/fwe-hello")),
        );
        std::fs::write(
            root.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/tmp/nobody:/bin/sh\n",
        )
        .unwrap();
        std::fs::write(root.join("etc/group"), "root:x:0:\nnogroup:x:65534:\n").unwrap();
        std::fs::write(&stamp, &made).unwrap();
    }
    // Released first: the display's root takes it again.
    drop(other_processes);
    let scratch = display_root(&root, test);
    // nobody's home, and its session's runtime directory, where fwe's
    // display answers (writable by it: its programs make sockets there).
    for dir in ["tmp/nobody", "run/user/65534"] {
        let dir = scratch.0.join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        run_checked(Command::new("chmod").arg("777").arg(&dir));
    }
    scratch
}

/// `program` with `args`, run as `nobody` (`setpriv`), so that a Chromium's
/// sandbox, which refuses root, is on: the program and arguments for
/// [`Gui::start`].
fn as_nobody<'a>(program: &'a str, args: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec!["--reuid=65534", "--regid=65534", "--clear-groups", "--", program];
    v.extend(args);
    v
}

/// What a window showing the test page (magenta, with "fwe" in green, as
/// `guests/apps/electron/index.html` has it) shows, checked: mostly the
/// page's magenta, and the green of its text.
fn shows_the_test_page(x: &XServer, w: &Window, name: &str, gui: &mut Gui) {
    let began = Instant::now();
    loop {
        let shot = x.shot(w, name);
        let (magenta, green) = (shot.count(0xff00ff), shot.count(0x00ff00));
        let area = shot.pixels;
        if magenta > area / 2 && green > 2_000 {
            return;
        }
        assert!(
            began.elapsed() < Duration::from_secs(120),
            "{name} shows {magenta} magenta and {green} green pixels of {area}: {shot:?}: {}",
            gui.report()
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// A root for browser test `test`: Alpine's browsers
/// (`guests/alpine/fetch/browsers.txt`), with the pages of
/// `guests/apps/pages` in `/tmp/fwe-pages`, `nobody`'s home in
/// `/tmp/nobody`, and Firefox letting a page play sound unasked (its
/// `media.autoplay` preferences, as Chromium's `--autoplay-policy` does).
fn browsers_root(test: &str) -> ScratchRoot {
    use std::os::unix::fs::PermissionsExt;
    let root = display_root(&alpine_root("browsers"), test);
    let pages = root.0.join("tmp/fwe-pages");
    std::fs::create_dir_all(&pages).unwrap();
    for e in std::fs::read_dir(repo().join("guests/apps/pages")).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), pages.join(e.file_name())).unwrap();
    }
    // Its home, and its session's runtime directory, where fwe's display
    // answers for every user (writable by it: its programs make sockets
    // there).
    for dir in ["tmp/nobody", "run/user/65534"] {
        let dir = root.0.join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    }
    let prefs = root.0.join("usr/lib/firefox/defaults/pref");
    std::fs::create_dir_all(&prefs).unwrap();
    std::fs::write(
        prefs.join("fwe-autoplay.js"),
        "pref(\"media.autoplay.default\", 0);\n\
         pref(\"media.autoplay.blocking_policy\", 0);\n\
         pref(\"media.autoplay.block-webaudio\", false);\n\
         pref(\"webgl.force-enabled\", true);\n\
         pref(\"webgl.sanitize-unmasked-renderer\", false);\n",
    )
    .unwrap();
    root
}

/// `/bin/su`'s arguments running `cmd` as `nobody` (Alpine has no
/// `setpriv`), its home `/tmp/nobody` and its runtime directory a Linux
/// session's, `/run/user/65534`.
fn su_nobody(cmd: &str) -> Vec<String> {
    let cmd = format!("HOME=/tmp/nobody XDG_RUNTIME_DIR=/run/user/65534 exec {cmd}");
    ["-s", "/bin/sh", "nobody", "-c", &cmd].map(String::from).to_vec()
}

/// Chromium's switches for a test's run: its profile in `/tmp/nobody`, no
/// first-run dialogs, its log on standard error.
const CHROMIUM: &str = "/usr/bin/chromium --no-first-run --user-data-dir=/tmp/nobody/chromium \
                        --enable-logging=stderr";

/// A browser's trace: the calls that fail, and every message between its
/// processes and every wait for one, with both ends of each (a child of
/// Chromium's that ends after waiting 15 s for the browser shows whether
/// the browser's answer was sent, and whether its wait woke for it).
const BROWSER_TRACE: &str =
    "--strace=failures,sendmsg,recvmsg,sendto,recvfrom,epoll_ctl,epoll_pwait,ppoll";

/// Chromium, its sandboxes on: its window shows the test page.
#[test]
fn alpine_display_chromium_draws_a_page_sandboxed() {
    let Some(_x) = display_tests() else { return };
    let root = browsers_root("chromium-page");
    // The root's Xvfb, which has GLX: Chromium's GPU process falls back to
    // drawing in software through it.
    let x = XServer::in_root(&root);
    let args = su_nobody(&format!("{CHROMIUM} file:///tmp/fwe-pages/page.html"));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut gui =
        Gui::start_traced(&x, "chromium-page", &root, "/bin/su", &args, &[], BROWSER_TRACE);
    let w = x.window(&mut gui, &["--name", "^fwe-page"], 180);
    shows_the_test_page(&x, &w, "chromium-page", &mut gui);
}

/// What the WebGL test page (`guests/apps/pages/webgl.html`) shows in
/// window `w` once it has drawn: its title (the WebGL version, the
/// multisampling's samples and the renderer), checked to be WebGL 2,
/// antialiased, on the Mac's GPU, and its green triangle on magenta.
fn shows_webgl_on_the_gpu(x: &XServer, w: &Window, name: &str, gui: &mut Gui) {
    let began = Instant::now();
    let title = loop {
        // The page's title once it has drawn: "fwe-webgl none", or the
        // version and what follows. Before that the window is titled with
        // the page's first title and the browser's name ("fwe-webgl -
        // Chromium").
        let title = x.title(&w.id);
        let second = title.split_whitespace().nth(1).unwrap_or("");
        if second == "none" || second.parse::<u32>().is_ok() {
            break title;
        }
        assert!(began.elapsed() < Duration::from_secs(120), "{name}: no WebGL: {}", gui.report());
        std::thread::sleep(Duration::from_secs(1));
    };
    let words: Vec<&str> = title.split_whitespace().collect();
    let samples: u32 = words.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
    assert!(
        words.get(1) == Some(&"2") && words.get(2) == Some(&"aa") && samples > 1,
        "{name}: not antialiased WebGL 2: {title:?}: {}",
        gui.report()
    );
    assert!(title.contains("Apple"), "{name}: not on the Mac's GPU: {title:?}: {}", gui.report());
    let began = Instant::now();
    loop {
        let shot = x.shot(w, name);
        let (magenta, green) = (shot.count(0xff00ff), shot.count(0x00ff00));
        if magenta > 10_000 && green > 50_000 {
            return;
        }
        assert!(
            began.elapsed() < Duration::from_secs(60),
            "{name} shows {magenta} magenta and {green} green pixels: {shot:?}: {}",
            gui.report()
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The environment a browser's GPU process takes fwe's Vulkan driver
/// from, as a command's prefix (`su` leaves the caller's environment).
const ON_FWE_VULKAN: &str = "env VK_DRIVER_FILES=/etc/vulkan/icd.d/fwe_icd.aarch64.json";

/// Chromium's WebGL on the Mac's GPU: its GPU process draws by ANGLE on
/// Vulkan (fwe's driver, MoltenVK), WebGL 2 antialiased, and composites
/// there.
#[test]
fn alpine_display_chromium_webgl_on_the_gpu() {
    let Some(_x) = display_tests() else { return };
    let root = browsers_root("chromium-webgl");
    let x = XServer::in_root(&root);
    let args = su_nobody(&format!(
        "{ON_FWE_VULKAN} {CHROMIUM} --use-gl=angle --use-angle=vulkan \
         --enable-features=Vulkan,VulkanFromANGLE,DefaultANGLEVulkan --ignore-gpu-blocklist \
         file:///tmp/fwe-pages/webgl.html"
    ));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut gui =
        Gui::start_traced(&x, "chromium-webgl", &root, "/bin/su", &args, &[], BROWSER_TRACE);
    let w = x.window(&mut gui, &["--name", "^fwe-webgl"], 180);
    shows_webgl_on_the_gpu(&x, &w, "chromium-webgl", &mut gui);
}

/// Firefox's WebGL on the Mac's GPU: by Mesa's Zink on fwe's Vulkan
/// driver, WebGL 2 antialiased.
#[test]
fn alpine_display_firefox_webgl_on_the_gpu() {
    let Some(x) = display_tests() else { return };
    let root = browsers_root("firefox-webgl");
    let args = su_nobody(&format!("{ON_FWE_VULKAN} {FIREFOX} file:///tmp/fwe-pages/webgl.html"));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut gui = Gui::start(&x, "firefox-webgl", &root, "/bin/su", &args, &[]);
    let w = x.window(&mut gui, &["--name", "^fwe-webgl"], 180);
    shows_webgl_on_the_gpu(&x, &w, "firefox-webgl", &mut gui);
}

/// Chromium plays a video with its sound ([`plays_the_test_video`]).
#[test]
fn alpine_display_chromium_plays_a_video_with_its_sound() {
    let Some(_x) = display_tests() else { return };
    let sound = SoundServer::start("chromium");
    let root = browsers_root("chromium-video");
    let x = XServer::in_root(&root);
    // Its audio service's and devices' steps logged, with times, for a
    // failure's report.
    let args = su_nobody(&format!(
        "{CHROMIUM} --autoplay-policy=no-user-gesture-required \
         --vmodule=*/media/audio/*=1,*/services/audio/*=1 file:///tmp/fwe-pages/video.html"
    ));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut gui = Gui::start(&x, "chromium-video", &root, "/bin/su", &args, &[]);
    plays_the_test_video(&x, "chromium-video", &mut gui, &sound);
}

/// Firefox's command for a test's run: an instance of its own, its
/// profile made in its home.
const FIREFOX: &str = "/usr/bin/firefox --new-instance --no-remote";

/// Firefox, its sandboxes on: its window shows the test page.
#[test]
fn alpine_display_firefox_draws_a_page_sandboxed() {
    let Some(x) = display_tests() else { return };
    let root = browsers_root("firefox-page");
    let args = su_nobody(&format!("{FIREFOX} file:///tmp/fwe-pages/page.html"));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut gui =
        Gui::start_traced(&x, "firefox-page", &root, "/bin/su", &args, &[], BROWSER_TRACE);
    let w = x.window(&mut gui, &["--name", "^fwe-page"], 180);
    shows_the_test_page(&x, &w, "firefox-page", &mut gui);
}

/// Firefox plays a video with its sound ([`plays_the_test_video`]).
#[test]
fn alpine_display_firefox_plays_a_video_with_its_sound() {
    let Some(x) = display_tests() else { return };
    let sound = SoundServer::start("firefox");
    let root = browsers_root("firefox-video");
    let args = su_nobody(&format!("{FIREFOX} file:///tmp/fwe-pages/video.html"));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut gui = Gui::start(&x, "firefox-video", &root, "/bin/su", &args, &[]);
    plays_the_test_video(&x, "firefox-video", &mut gui, &sound);
}

/// A browser showing `guests/apps/pages/video.html` plays its video: the
/// page says it plays (its title), the video then shows within 30 s, the
/// page's own magenta covering less than all of the window, what the
/// window shows changes from one look to the next (the bar crossing the
/// video), and fwe's sound server `sound` plays its tone (a second of
/// sound in three).
///
/// The page says it plays once `play()` resolves, when playback starts:
/// the first frame reaches the window after that, through the browser's
/// compositor, its GPU and the display.
fn plays_the_test_video(x: &XServer, name: &str, gui: &mut Gui, sound: &SoundServer) {
    let w = x.window(gui, &["--name", "^fwe-video: playing"], 180);
    let shows = |shot: &Shot| shot.count(0xff00ff) < shot.pixels.saturating_sub(200_000);
    let began = Instant::now();
    while !shows(&x.shot(&w, &format!("{name}-first"))) && began.elapsed() < Duration::from_secs(30)
    {
        std::thread::sleep(Duration::from_millis(100));
    }
    eprintln!("{name}: the video showed {} ms after it played", began.elapsed().as_millis());
    let mut seen = std::collections::BTreeSet::new();
    for n in 0..8 {
        let shot = x.shot(&w, &format!("{name}-{n}"));
        assert!(
            shows(&shot),
            "{name} shows no video: {shot:?}: {}{}",
            gui.report(),
            // On fwe's display, the windows' titles (the page's readings)
            // and how the display paced frames.
            match x.run {
                Run::Fwe => format!(
                    "\n--- windows:\n{}--- frames:\n{}",
                    display_command("windows"),
                    display_command("frames")
                ),
                _ => String::new(),
            }
        );
        seen.insert(shot.digest);
        std::thread::sleep(Duration::from_millis(400));
    }
    assert!(
        seen.len() >= 4,
        "{name}'s video does not move: {} frames: {}",
        seen.len(),
        gui.report()
    );
    // A second of its sound, within 30 s.
    let rec = sound.recorded_until(44_100, Duration::from_secs(30));
    assert!(rec.sound > 44_100, "{name}'s video is silent: {rec}: {}", gui.report());
}

/// Electron, sandboxed: an app of its own showing a page.
#[test]
fn debian_display_electron_app_draws_its_page() {
    let Some(x) = display_tests() else { return };
    let root = apps_root("electron");
    let args = as_nobody("/opt/electron/electron", &["/opt/fwe-hello"]);
    let env = [("HOME", "/tmp/nobody"), ("XDG_RUNTIME_DIR", "/run/user/65534")];
    let mut gui = Gui::start(&x, "electron", &root, "/usr/bin/setpriv", &args, &env);
    let w = x.window(&mut gui, &["--name", "^fwe-hello$"], 180);
    shows_the_test_page(&x, &w, "electron", &mut gui);
}

/// A file `nobody` can change, holding "fwe", in directory `dir` (made, and
/// `nobody`'s to make files in: an editor saves by making a new file beside
/// the old).
fn editable_file(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let file = dir.join("hello.txt");
    std::fs::write(&file, "fwe\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
    file
}

/// An editor showing `file` in window `w` (once it has drawn it) edits it:
/// what is typed at its start, then saved (`ctrl+s`), is in the file.
fn saves_what_is_typed(x: &XServer, w: &Window, gui: &mut Gui, file: &Path, name: &str) {
    let before = x.drawn(w, &format!("{name}-before"), 50_000, 120);
    assert!(before.drawn > 50_000, "{name} drew {before:?}: {}", gui.report());
    x.settled(w, &format!("{name}-before"), 60);
    x.type_into(w, "typed under fwe");
    x.key_into(w, "ctrl+s");
    let began = Instant::now();
    let saved = loop {
        let now = std::fs::read_to_string(file).unwrap();
        if now.contains("typed under fwe") || began.elapsed() > Duration::from_secs(60) {
            break now;
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    let after = x.shot(w, &format!("{name}-typed"));
    // Where fwe's display sent the keys.
    let display = match x.run {
        Run::Fwe => format!("\n--- fwe's display's log:\n{}", display_log()),
        _ => String::new(),
    };
    assert_eq!(
        saved,
        "typed under fwefwe\n",
        "{name} saved {saved:?} ({after:?}): {}{display}",
        gui.report()
    );
}

/// Visual Studio Code, sandboxed: its window opens a file and shows it,
/// and what is typed into it is saved.
#[test]
fn debian_display_vscode_edits_a_file() {
    let Some(x) = display_tests() else { return };
    let root = apps_root("vscode");
    let file = editable_file(&root.0.join("tmp/nobody/project"));
    let args = as_nobody(
        "/opt/VSCode-linux-arm64/code",
        &[
            "--user-data-dir=/tmp/nobody/code",
            "--disable-workspace-trust",
            // No first-run welcome, which takes the focus from the file.
            "--skip-welcome",
            "/tmp/nobody/project/hello.txt",
        ],
    );
    let env = [("HOME", "/tmp/nobody"), ("XDG_RUNTIME_DIR", "/run/user/65534")];
    let mut gui = Gui::start(&x, "vscode", &root, "/usr/bin/setpriv", &args, &env);
    let w = x.window(&mut gui, &["--name", "^hello.txt - Visual Studio Code$"], 300);
    saves_what_is_typed(&x, &w, &mut gui, &file, "vscode");
}

/// Zed, drawn on the Mac's GPU through fwe's driver (its shaders
/// rewritten where MoltenVK would translate them wrong): its window opens
/// a file and shows it, and what is typed into it is saved.
#[test]
fn debian_display_zed_edits_a_file() {
    let Some(x) = display_tests() else { return };
    let root = apps_root("zed");
    assert_vulkan_on_the_gpu(&x, &root, "zed");
    let file = editable_file(&root.0.join("tmp/nobody/project"));
    // The file is opened in a project, which is trusted (Zed asks
    // otherwise, a file on its own too, and keys typed go to its
    // question), and Zed looks for no update.
    let settings = root.0.join("tmp/nobody/.config/zed");
    std::fs::create_dir_all(&settings).unwrap();
    std::fs::write(
        settings.join("settings.json"),
        r#"{ "session": { "trust_all_worktrees": true }, "auto_update": false }"#,
    )
    .unwrap();
    let env = [("HOME", "/tmp/nobody"), ("XDG_RUNTIME_DIR", "/run/user/65534"), FWE_VULKAN[0]];
    // As `nobody`: Zed refuses to run as root.
    let args = as_nobody(
        "/opt/zed.app/libexec/zed-editor",
        &["/tmp/nobody/project", "/tmp/nobody/project/hello.txt"],
    );
    let mut gui = Gui::start(&x, "zed", &root, "/usr/bin/setpriv", &args, &env);
    // The project's window with the file (Zed can show a window of the
    // file alone first, and close it as the project's opens).
    let w = x.window(&mut gui, &["--name", "^project — hello.txt$"], 300);
    saves_what_is_typed(&x, &w, &mut gui, &file, "zed");
}

/// The longest an app's build under fwe ([`built_app`]) takes: Cargo
/// building Tauri's crates, natively some minutes on CI's runners.
const APP_BUILD_LIMIT: Duration = Duration::from_secs(40 * 60);

/// The app of `guests/apps/<app>` built under fwe on the Alpine root
/// `guests/alpine/fetch/apps.txt` lists: `build`, a shell command run in a
/// copy of its sources at `/src/<app>`, fetches what its lock file pins
/// (the root given the Mac's name servers, as `fwe --pull` gives an
/// image's) and makes `output` there. Built once and kept in
/// `target/built-apps` by the hash of its sources and that manifest (CI
/// caches it); the path of the program made.
fn built_app(app: &str, build: &str, output: &str) -> PathBuf {
    static BUILDING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = BUILDING.lock().unwrap_or_else(|e| e.into_inner());
    let src = repo().join("guests/apps").join(app);
    fn files(dir: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> =
            std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
        entries.sort();
        for e in entries {
            // (Not a build's output, where the app was built by hand.)
            if e.is_dir() && e.file_name().is_some_and(|n| n != "target") {
                files(&e, out)
            } else if e.is_file() {
                out.push(e)
            }
        }
    }
    let mut all = Vec::new();
    files(&src, &mut all);
    let (list, _) = manifest_in("alpine", "apps");
    let mut what = format!("{build}\n{output}\n{list}").into_bytes();
    for f in &all {
        what.extend(f.strip_prefix(&src).unwrap().as_os_str().as_encoded_bytes());
        what.push(0);
        what.extend(std::fs::read(f).unwrap());
    }
    let kept = repo().join("target/built-apps");
    std::fs::create_dir_all(&kept).unwrap();
    let hashed = kept.join(format!(".{app}-{}.what", std::process::id()));
    std::fs::write(&hashed, &what).unwrap();
    let key = sha256(&hashed);
    std::fs::remove_file(&hashed).unwrap();
    let program = kept.join(format!("{app}-{}", &key[..16]));
    if program.exists() {
        return program;
    }
    // A copy made as a display test's is, once the cached root is ready
    // ([`display_root`]): never while a test makes it ready.
    let scratch = display_root(&alpine_root("apps"), &format!("build-{app}"));
    std::fs::create_dir_all(scratch.0.join("src")).unwrap();
    run_checked(Command::new("cp").arg("-R").arg(&src).arg(scratch.0.join("src").join(app)));
    // The resolver's lines of the Mac's own file, as a container runtime
    // writes them for a container.
    let host = std::fs::read_to_string("/etc/resolv.conf").unwrap();
    let resolv: String = host
        .lines()
        .filter(|l| ["nameserver", "search", "domain", "options"].iter().any(|k| l.starts_with(k)))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(resolv.contains("nameserver"), "the Mac names no name server: {host}");
    std::fs::write(scratch.0.join("etc/resolv.conf"), resolv).unwrap();
    let began = Instant::now();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    // Its failed calls kept with the display tests' files; at the limit,
    // its processes are listed and sampled ([`run_bounded_for`]).
    let trace = display_dir().join(format!("build-{app}.trace"));
    cmd.arg("--strace=failures")
        .arg(format!("--strace-file={}", trace.display()))
        .arg("--root")
        .arg(&scratch.0)
        .arg(scratch.0.join("bin/busybox"))
        .args(["sh", "-c", &format!("cd /src/{app} && {build}")])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/root")
        .env("LANG", "C.UTF-8");
    let out = run_bounded_for(cmd, &[], APP_BUILD_LIMIT);
    let tail = |b: &[u8]| {
        let t = String::from_utf8_lossy(b).into_owned();
        t[t.len().saturating_sub(8_000)..].to_string()
    };
    assert!(
        out.status.success(),
        "building {app}: {}: {}{}",
        out.status,
        tail(&out.stdout),
        tail(&out.stderr)
    );
    eprintln!("{app} built under fwe in {:.0?}", began.elapsed());
    let part = kept.join(format!(".{app}-{}.part", std::process::id()));
    std::fs::copy(scratch.0.join("src").join(app).join(output), &part).unwrap();
    std::fs::rename(&part, &program).unwrap();
    program
}

/// A root for display test `test` of an app of fwe's own built on Alpine
/// ([`built_app`]): the root `guests/alpine/fetch/apps.txt` lists, with
/// the app at `/usr/local/bin/<name>`.
fn alpine_app_root(test: &str, program: &Path, name: &str) -> ScratchRoot {
    let root = display_root(&alpine_root("apps"), test);
    let bin = root.0.join("usr/local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::copy(program, bin.join(name)).unwrap();
    root
}

/// A Tauri app of fwe's own (`guests/apps/tauri`), built under fwe by
/// Cargo and rustc, linked by clang: WebKitGTK shows its page.
#[test]
fn alpine_display_tauri_app_draws_its_page() {
    let Some(x) = display_tests() else { return };
    let program = built_app(
        "tauri",
        "RUSTFLAGS=-Clinker=clang cargo build --release --locked",
        "target/release/fwe-tauri",
    );
    let root = alpine_app_root("tauri", &program, "fwe-tauri");
    let mut gui = Gui::start(&x, "tauri", &root, "/usr/local/bin/fwe-tauri", &[], &[]);
    let w = x.window(&mut gui, &["--name", "^fwe-tauri$"], 180);
    shows_the_test_page(&x, &w, "tauri", &mut gui);
}

/// A Wails app of fwe's own (`guests/apps/wails`), built under fwe by Go
/// with cgo, compiled and linked by clang: WebKitGTK shows its page.
#[test]
fn alpine_display_wails_app_draws_its_page() {
    let Some(x) = display_tests() else { return };
    let program = built_app(
        "wails",
        "CGO_ENABLED=1 CC=clang GOTOOLCHAIN=local GOFLAGS=-mod=mod \
         go build -buildmode=pie -tags desktop,production,webkit2_41 -ldflags='-s -w' \
         -o fwe-wails .",
        "fwe-wails",
    );
    let root = alpine_app_root("wails", &program, "fwe-wails");
    let mut gui = Gui::start(&x, "wails", &root, "/usr/local/bin/fwe-wails", &[], &[]);
    let w = x.window(&mut gui, &["--name", "^fwe-wails$"], 180);
    shows_the_test_page(&x, &w, "wails", &mut gui);
}

/// Making a name that exists in or at a read-only mount is `EEXIST`
/// before `EROFS`, as Linux reports it (bwrap binds a directory twice).
#[test]
fn making_an_existing_name_in_a_read_only_mount_is_eexist() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "mkexist",
        &[],
        "mkdirat of the root from its parent: EEXIST\n\
         mkdir of the read-only mount's root: EEXIST\n\
         mkdir of a directory in it: EEXIST\n\
         mkdir of a file in it: EEXIST\n\
         mkdir of a new name in it: EROFS\n\
         mknod of a file in it: EEXIST\n\
         mknod of a new name in it: EROFS\n\
         symlink at a file in it: EEXIST\n\
         symlink at a new name in it: EROFS\n\
         link to a file in it: EEXIST\n\
         link to a new name in it: EROFS\n\
         in a tmpfs:\n\
         mkdir of the read-only mount's root: EEXIST\n\
         mkdir of a directory in it: EEXIST\n\
         mkdir of a file in it: EEXIST\n\
         mkdir of a new name in it: EROFS\n\
         mknod of a file in it: EEXIST\n\
         mknod of a new name in it: EROFS\n\
         symlink at a file in it: EEXIST\n\
         symlink at a new name in it: EROFS\n\
         link to a file in it: EEXIST\n\
         link to a new name in it: EROFS\n",
    );
}

/// What `poll` and `select` report for pipes and sockets: never `POLLPRI`
/// but for a TCP socket's urgent data, which a wait for it ends on (NSPR
/// takes `POLLPRI` on its pipe for an error, and Firefox's socket thread
/// then remakes the pipe for ever), and a TCP socket hung up only once
/// shut both ways: with only its peer's end of the stream come, a wait for
/// urgent data waits its time, `epoll`'s too.
#[test]
fn poll_reports_no_urgent_data_for_pipes_and_sockets() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "pollpri",
        &[],
        "select: 1, read 1, except 0\n\
         poll for urgent data: 0, 0\n\
         pipe empty: 0\n\
         pipe with data: 0x41\n\
         pipe with data, writer gone: 0x51\n\
         stream pair empty: 0\n\
         stream pair with data: 0x41\n\
         stream pair with data, writer gone: 0x51\n\
         datagram pair empty: 0\n\
         datagram pair with data: 0x41\n\
         datagram pair with data, writer gone: 0x41\n\
         tcp empty: 0\n\
         tcp poll for urgent data: 1, 0x2\n\
         tcp with urgent data: 0x2\n\
         tcp select: 1, read 0, except 1\n\
         tcp with urgent data, peer gone: 0x43\n\
         tcp peer gone, poll for urgent data: 0, 0, waited its time\n\
         tcp peer gone, writable: 0x4\n\
         tcp peer gone, epoll for urgent data: 0, waited its time\n",
    );
}

/// Multicast membership on TCP sockets, as Linux 7.0 answers it.
#[test]
fn tcp_multicast_membership_as_linux_answers_it() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "mcasttcp",
        &[],
        "IP_ADD_MEMBERSHIP: 71\n\
         IP_ADD_MEMBERSHIP, no room: 71\n\
         IP_DROP_MEMBERSHIP: 71\n\
         IP_ADD_SOURCE_MEMBERSHIP: 0\n\
         IP_ADD_SOURCE_MEMBERSHIP again: 99\n\
         IP_DROP_SOURCE_MEMBERSHIP: 0\n\
         IP_DROP_SOURCE_MEMBERSHIP again: 22\n\
         MCAST_JOIN_GROUP: 0\n\
         MCAST_JOIN_GROUP again: 98\n\
         MCAST_LEAVE_GROUP: 0\n\
         MCAST_LEAVE_GROUP again: 99\n\
         MCAST_JOIN_SOURCE_GROUP: 0\n\
         MCAST_LEAVE_SOURCE_GROUP: 0\n\
         MCAST_LEAVE_SOURCE_GROUP again: 22\n\
         MCAST_JOIN_GROUP for blocks: 0\n\
         MCAST_BLOCK_SOURCE: 0\n\
         MCAST_BLOCK_SOURCE again: 99\n\
         MCAST_JOIN_SOURCE_GROUP with sources blocked: 22\n\
         MCAST_UNBLOCK_SOURCE: 0\n\
         MCAST_UNBLOCK_SOURCE again: 99\n\
         MCAST_BLOCK_SOURCE number 11: 105\n\
         MCAST_MSFILTER include one: 0\n\
         MCAST_LEAVE_SOURCE_GROUP its source: 0\n\
         MCAST_LEAVE_GROUP after: 99\n\
         MCAST_MSFILTER not joined: 22\n\
         MCAST_MSFILTER mode 5: 22\n\
         IP_MSFILTER not joined: 22\n\
         IP_MSFILTER short: 22\n\
         IP_BLOCK_SOURCE not joined: 22\n\
         IP_ADD_SOURCE_MEMBERSHIP short: 22\n\
         MCAST_JOIN_GROUP of an IPv6 address: 22\n\
         MCAST_JOIN_SOURCE_GROUP of an IPv6 address: 99\n\
         MCAST_JOIN_GROUP of 127.0.0.1: 22\n\
         MCAST_LEAVE_GROUP of 127.0.0.1: 99\n\
         MCAST_JOIN_GROUP short: 22\n\
         IPV6_ADD_MEMBERSHIP: 71\n\
         IPV6_ADD_MEMBERSHIP, no room: 22\n\
         IPV6_DROP_MEMBERSHIP: 71\n\
         IPv6 MCAST_JOIN_GROUP: 0\n\
         IPv6 MCAST_JOIN_GROUP again: 98\n\
         IPv6 MCAST_LEAVE_GROUP: 0\n\
         IPv6 MCAST_LEAVE_GROUP again: 99\n\
         IPv6 MCAST_JOIN_GROUP of an IPv4 address: 99\n\
         IPv6 MCAST_LEAVE_GROUP of fe02::fb: 22\n\
         MCAST_JOIN_GROUP on an IPv6 socket: 0\n",
    );
}

/// What fwe keeps of a socket is shared by its duplicates: a TCP socket's
/// multicast groups, and `IPV6_ADDRFORM`'s IPv4 view.
#[test]
fn a_sockets_duplicates_share_what_fwe_keeps_of_it() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "sockshare",
        &[],
        "join: 0\n\
         join again through a dup: EADDRNOTAVAIL\n\
         leave through the dup: 0\n\
         leave again through the socket: errno 22\n\
         IPV6_ADDRFORM: 0\n\
         the dup's name: family 2, 16 bytes\n",
    );
}

/// Socket options fwe keeps itself are the socket's, as on Linux: a dup
/// shares them, and a fork child, the program `execve` runs (here through
/// `/proc/self/exe`, a program outside the root) and a process the socket
/// is passed to have them.
#[test]
fn kept_socket_options_are_the_sockets() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "keptopts",
        &[],
        "the socket: passcred 1, priority 5, no_check 1\n\
         a dup of it: passcred 1, priority 5, no_check 1\n\
         the socket after the dup's change: passcred 1, priority 3, no_check 1\n\
         the dup, the socket's descriptor closed: passcred 1, priority 3, no_check 1\n\
         passed to another process: passcred 1, priority 0, no_check 0\n\
         in a fork child: passcred 1, priority 3, no_check 1\n\
         after execve: passcred 1, priority 3, no_check 1\n",
    );
}

/// `SO_PASSCRED` at the end of a Unix socket's stream: a message carries
/// credentials, the end none, as crashpad tells the end.
#[test]
fn credentials_at_the_end_of_a_unix_socket() {
    // Linux 7.0's output, on arm64, as root (as the guest runs).
    c_guest_prints(
        "credeof",
        &[],
        "stream first: 5 bytes, control with credentials: pid mine, uid mine, gid mine\n\
         stream then: 0 bytes, control with credentials: pid 0, uid mine, gid mine\n\
         datagram first: 5 bytes, control with credentials: pid mine, uid mine, gid mine\n\
         datagram then: -1 EAGAIN, control none\n\
         seqpacket first: 5 bytes, control with credentials: pid mine, uid mine, gid mine\n\
         seqpacket then: 0 bytes, control none\n",
    );
}

/// `SO_PASSCRED` gives each message's sender, a process forked after the
/// socket pair was made too, whether it is still there when its message is
/// read or not, where `SO_PEERCRED` names the pair's maker (Chromium's
/// zygote learns its children's pids so).
#[test]
fn credentials_name_each_messages_sender() {
    // Linux 7.0's output, on arm64.
    c_guest_prints_traced(
        "credsender",
        &[],
        "stream, sender alive: 5 bytes, credentials pid the sender's, peer pid mine\n\
         datagram, sender alive: 5 bytes, credentials pid the sender's, peer pid mine\n\
         seqpacket, sender alive: 5 bytes, credentials pid the sender's, peer pid mine\n\
         stream, sender gone: 5 bytes, credentials pid the sender's, peer pid mine\n\
         datagram, sender gone: 5 bytes, credentials pid the sender's, peer pid mine\n\
         seqpacket, sender gone: 5 bytes, credentials pid the sender's, peer pid mine\n",
    );
}

/// `/proc/<tid>` of a thread not its process's leader: not listed, but
/// opened, from the process and from another, as Linux serves it; the
/// thread's `status` names its process in `Tgid` and itself in `Pid`.
#[test]
fn proc_serves_a_threads_own_directory() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "threadproc",
        &[],
        "the thread is not listed in /proc\n\
         the process: /proc/<tid>/stat: read, names the thread\n\
         the process: /proc/<pid>/task/<tid>/stat: opened\n\
         the thread's status: Tgid the process 1, Pid the thread 1\n\
         a child: /proc/<tid>/stat: read, names the thread\n",
    );
}

/// Names `/proc/sys` lacks are `ENOENT`, as Linux answers them, once
/// bubblewrap has bound it onto itself through a descriptor of a fresh
/// `proc` too (libgcrypt, reading `/proc/sys/crypto/fips_enabled` as it
/// starts, takes any other error for a fatal one), and `/dev/null` bound
/// through its descriptor masks a file, as crun masks them.
#[test]
fn proc_sys_bound_through_a_descriptor_lacks_what_it_lacks() {
    // Linux 7.0's output, on arm64.
    let names = "/proc/sys/crypto/fips_enabled: ENOENT\n\
                 /proc/sys/nope: ENOENT\n\
                 /proc/sys/nope/deeper: ENOENT\n\
                 /proc/sys/kernel/nope: ENOENT\n\
                 /proc/sys/kernel/ostype: 6 bytes: Linux\n";
    c_guest_prints(
        "procsys",
        &[],
        &format!(
            "{names}bound: 0 0 0\n{names}fresh proc, bound through a descriptor: 0 0 0\n\
             {names}masked: 0\n/proc/sys/kernel/ostype: 0 bytes: \n"
        ),
    );
}

/// `SO_PEERGROUPS` gives the peer's supplementary groups as D-Bus reads
/// them, and another process's `status` lists its groups.
#[test]
fn peer_groups_and_another_processs_groups() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "peergroups",
        &[],
        "no room: -1 ERANGE, needed: the groups' size\npeer's groups: 0, getgroups' own: yes\n\
         unconnected: -1 ENODATA\nTCP: -1 ENODATA\nchild's status lists the groups: yes\n\
         each group then a space: yes\n",
    );
}

/// rtnetlink dumps by family as Linux answers them: a family it has no
/// handler for (`AF_PACKET`, as Firefox asks) gives every family's
/// addresses and routes; neighbours, in a namespace of `lo` alone, none.
#[test]
fn netlink_dumps_by_family_as_linux_answers_them() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "nlfamilies",
        &[],
        "initial namespace:\n\x20 addresses family 0: 2:some 10:some\n\
         \x20 routes family 0: 2:some 10:some\n\
         \x20 neighbours family 0: answered, each of the family asked for: yes\n\
         \x20 addresses family 2: 2:some\n\x20 routes family 2: 2:some\n\
         \x20 neighbours family 2: answered, each of the family asked for: yes\n\
         \x20 addresses family 10: 10:some\n\x20 routes family 10: 10:some\n\
         \x20 neighbours family 10: answered, each of the family asked for: yes\n\
         \x20 addresses family 17: 2:some 10:some\n\
         \x20 routes family 17: 2:some 10:some\n\
         \x20 neighbours family 17: answered, each of the family asked for: yes\n\
         new namespace, lo up:\n\x20 addresses family 0: 2:some 10:some\n\
         \x20 routes family 0: 2:some 10:some\n\x20 neighbours family 0:\n\
         \x20 addresses family 2: 2:some\n\x20 routes family 2: 2:some\n\
         \x20 neighbours family 2:\n\x20 addresses family 10: 10:some\n\
         \x20 routes family 10: 10:some\n\x20 neighbours family 10:\n\
         \x20 addresses family 17: 2:some 10:some\n\
         \x20 routes family 17: 2:some 10:some\n\x20 neighbours family 17:\n",
    );
}

/// Writes to a file opened to append go where Linux puts them: at the end
/// for `pwrite` and an AIO write at an offset, at the offset (or the
/// file's position) for `RWF_NOAPPEND`, which musl's `pwrite` uses.
#[test]
fn appending_writes_and_rwf_noappend() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "noappend",
        &[],
        "pwrite at 0: aaaa (position 0)\npwritev2 at 1, RWF_NOAPPEND: 2\nthen: aXYa (position 0)\n\
         pwritev2 at the position, RWF_NOAPPEND: 1\nthen: ZXYa (position 1)\n\
         pwritev2 at 0: 1\nthen: ZXYab (position 1)\nAIO at 0: 1\nthen: ZXYabc (position 1)\n\
         AIO at 2, RWF_NOAPPEND: 1\nthen: ZXDabc (position 1)\n",
    );
}

/// A socket passed with `SCM_RIGHTS` and closed by its sender keeps the
/// data written into it until its receiver takes it, whatever happens
/// meanwhile: macOS empties such a socket when any Unix socket goes away
/// (Firefox's fork server's exec socket is one), Linux never does.
#[test]
fn a_socket_in_flight_keeps_its_data() {
    c_guest_prints(
        "inflight",
        &[],
        "socket: data lost in 0 of 10\nsocket and eventfd: data lost in 0 of 10\n",
    );
}

/// `SECCOMP_RET_TRAP` as Chromium's and Firefox's sandboxes rely on it:
/// the call not made, the `SIGSYS`'s call address and the context's pc
/// both the address after the `svc` (which the sandboxes compare), as is
/// the filter's instruction pointer; the handler sets the result, and a
/// trapped call is not restarted, whatever its `x0` holds.
#[test]
fn seccomp_traps_report_the_address_after_the_call() {
    // Linux 7.1's output, on arm64.
    c_guest_prints(
        "seccomptrap",
        &[],
        "filter: 0\ntrapped call returns: 42\n\
         signal 31, code 1, syscall 173, data 7, arch 0xc00000b7\n\
         call address is after the svc: yes\ncontext pc is after the svc: yes\ncontext x8: 173\n\
         filter's instruction pointer is after the svc: yes\n\
         a trapped read whose first argument is -EINTR returns: -4, its handler run 1 time(s)\n",
    );
}

/// `RLIMIT_DATA` and `RLIMIT_AS`, which macOS refuses to set, kept and
/// enforced as Linux enforces them (Chromium's sandbox lowers the data
/// limit): data at `mmap`, `mprotect` and `brk`, the whole size at `mmap`
/// and `mremap`, a soft data limit of 0 as Valgrind's; `VmSize` is the
/// program's mappings.
#[test]
fn memory_limits_are_enforced_as_linux_enforces_them() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "datalimits",
        &[],
        "data: unlimited\nas: unlimited\nset data 64 MiB: 0\n128 MiB private writable: ENOMEM\n\
         16 MiB private writable: ok\n128 MiB shared writable: ok\n128 MiB private read-only: ok\n\
         made writable: ENOMEM\n16 MiB of it made writable: ok\nbrk by 128 MiB: refused\n\
         brk by 1 MiB: grown\nVmSize below 1 GiB: yes\nset as: 0\n128 MiB inaccessible: ok\n\
         512 MiB inaccessible: ENOMEM\ngrown to 512 MiB: ENOMEM\ngrown to 128 MiB: ok\n\
         set data 0, hard 64 MiB: 0\n32 MiB private writable: ok\n128 MiB private writable: ENOMEM\n",
    );
}

/// A network namespace's routes, as netlink dumps and finds them and
/// `/proc/net` shows them: a new namespace's, none until `lo` is up, then
/// `lo`'s local ones (GLib's network monitor dumps them); the initial
/// namespace's main table, the host's routes.
#[test]
fn routes_are_dumped_found_and_listed_as_linux_has_them() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "routes",
        &[],
        "host: dump 0, main routes: yes, each on an interface: yes\n\
         new namespace, lo down:\n  dump: 0\n  /proc/net/route: 0 lines, padded: yes\n\
         \x20 /proc/net/ipv6_route: 2 lines\nlo up:\n\
         \x20 local table local 127.0.0.0/8 scope 254 oif 1\n\
         \x20 local table local 127.0.0.1/32 scope 254 oif 1\n\
         \x20 broadcast table local 127.255.255.255/32 scope 253 oif 1\n\
         \x20 local table local ::1/128 scope 0 oif 1\n  dump: 0\nIPv6 alone:\n\
         \x20 local table local ::1/128 scope 0 oif 1\n  dump: 0\n\
         \x20 /proc/net/route: 1 lines, padded: yes\n  /proc/net/ipv6_route: 3 lines\n\
         get 127.0.0.1:\n  local table main 127.0.0.1/32 scope 0 oif 1 cached\n  error: 0\n\
         get 8.8.8.8:\n  error: -101\nchild: 0\n",
    );
}

/// Firefox's fork server starting a sandboxed content process: the exec
/// socket the parent sends the server reaches the child it clones into
/// new namespaces, though that child's `CLONE_FS` chroot helper closes
/// every descriptor but its own; the helper's `chroot` is the child's.
#[test]
fn a_fork_servers_sandboxed_child_reads_its_exec_socket() {
    // Linux 7.0's output, on arm64.
    c_guest_prints(
        "forkserver",
        &[],
        "child read: exec info\nchroot answered: yes\nserver: child 0\nparent wrote: 9, server: 0\n",
    );
}

/// `/sys/devices/system/cpu` holds the host's CPUs as Linux lays them out:
/// glibc counts them there, and each CPU's topology and caches agree with
/// the host's kinds of core (`sysctl hw.perflevel<n>`).
#[test]
fn sys_lists_the_hosts_cpus_their_clusters_and_caches() {
    let host = |name: &str| {
        let out = Command::new("sysctl").args(["-n", name]).output_alone().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().ok()
    };
    let n = host("hw.activecpu").unwrap();
    // The efficiency cores' (the last level's), as CPU 0 is one of them;
    // none where the levels do not add up to the CPUs.
    let levels = host("hw.nperflevels").unwrap_or(0);
    let counted: u64 =
        (0..levels).filter_map(|i| host(&format!("hw.perflevel{i}.logicalcpu"))).sum();
    let (l1d, line) = if levels > 0 && counted == n {
        let l1d = host(&format!("hw.perflevel{}.l1dcachesize", levels - 1)).unwrap();
        (format!("{}K", l1d / 1024), host("hw.cachelinesize").unwrap().to_string())
    } else {
        (String::new(), String::new())
    };
    let range = if n == 1 { "0".to_string() } else { format!("0-{}", n - 1) };
    c_guest_prints(
        "syscpu",
        &[],
        &format!(
            "cpus: {n}\nconf: {n}, online: {n}\nonline list: {range}, present: {range}\n\
             L1d: {l1d}, line: {line}\nconsistent: yes\n"
        ),
    );
}

/// Each thread has its own name: set by `PR_SET_NAME` or a write to its
/// `comm` (another thread's too, as `pthread_setname_np` writes it), its
/// creator's when it starts, the forking thread's in a fork child, the
/// program's after `execve`; another process reads each in
/// `/proc/<pid>/task/<tid>` (crashpad does, of a crashed browser's).
#[test]
fn threads_have_names_of_their_own() {
    let prog = build_c_dynamic("threadnames", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "threadnames");
    std::fs::copy(&prog, root.join("threadnames")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(root.join("threadnames"));
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    // Linux 7.0's output, on arm64.
    assert_eq!(
        stdout(&out),
        "own view of the named thread: named-by-main\n\
         own view of the inheriting thread: self-named\n\
         fork child: self-named\n\
         main comm: threadnames\n\
         main stat: (threadnames)\n\
         main status: threadnames\n\
         self-named comm: self-named\n\
         self-named stat: (self-named)\n\
         self-named status: self-named\n\
         inheriting comm: self-named\n\
         inheriting stat: (self-named)\n\
         inheriting status: self-named\n\
         named by main comm: named-by-main\n\
         named by main stat: (named-by-main)\n\
         named by main status: named-by-main\n\
         after execve: exe\n\
         child: 0\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}

/// Processes made with `CLONE_FS` share their root, working directory and
/// umask, across `execve` too; one made without it has its own. Chromium's
/// sandbox empties its root so: a `CLONE_FS` child's `chroot` to its own
/// `/proc/self/fdinfo` leaves the parent's root in a directory of a process
/// that has ended; a descriptor of `/proc` opened before still reaches it,
/// and from a working directory there, `self` leads to the process's
/// directory, the link followed from the directory it is in.
/// The program is in its root, as a program is on Linux: its child runs it
/// again.
#[test]
fn clone_fs_shares_the_root_working_directory_and_umask() {
    let prog = build_c_dynamic("clonefs", Libc::Glibc, true);
    let root = libc_rootfs(Libc::Glibc, "clonefs");
    std::fs::copy(&prog, root.join("clonefs")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fwe"));
    cmd.arg("--root").arg(&root).arg(root.join("clonefs"));
    let out = run_bounded(cmd);
    let _ = std::fs::remove_dir_all(&root);
    // Linux 7.0's output, on arm64.
    assert_eq!(
        stdout(&out),
        "without CLONE_FS: child 0\n\
         its parent: cwd /, umask 022\n\
         with CLONE_FS: child 0\n\
         its parent: cwd /moved, umask 027\n\
         with CLONE_FS, across execve: child 0\n\
         its parent: cwd /moved, umask 000\n\
         Chromium's empty root: child 0\n\
         /proc: No such process\n\
         /: found\n\
         cwd: /\n\
         listing /: No such process\n\
         /proc's self/fd: listed\n\
         /proc's self/status: Name\n\
         in /proc: cwd No such file or directory\n\
         in /proc: self found\n\
         in /proc: self opened\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
}
