#!/usr/bin/env python3
"""Run LTP's system-call tests under fwe and compare with the baseline.

Usage: tools/ltp/run.py --fwe target/checked/fwe --root OUT/root
                        [--baseline tools/ltp/baseline.txt] [--update]
                        [--jobs N] [--only REGEX] [--results FILE]
                        [--repeat N]

The root is a root filesystem with LTP in /opt/ltp (tools/ltp/build.sh
makes it from Alpine's minirootfs). Each entry of LTP's runtest/syscalls
runs as `fwe --root ROOT <test> <args>`, in a directory of its own under
`/tmp` (its TMPDIR), with LTP's own per-test timeout and a hard limit above
it (four times it for the slow ones, which start first; a minute for one
not in the baseline). A run still going as LTP's timeout of it nears,
or at the hard limit, has its processes looked at (their host state, the
stacks of fwe's frames, the guest's view of their signals and threads,
fwe's process store), shown if the test does not pass. `--jobs` tests
run at once, but those that change a machine-wide setting or measure time
(SERIAL) run one at a time, after the rest.

A test passes when it exits 0; LTP's exit status otherwise says why
(TCONF, 32: not applicable here). The baseline lists the tests that pass;
a run fails if any of them does not (a regression), and `--update`
rewrites it from the run. The pass rate is printed either way.

On a virtual machine (a CI runner: the host's `kern.hv_vmm_present`) the
tests are told so through `LTP_VIRT_OVERRIDE`, as `systemd-detect-virt`,
which the root lacks, would tell them on Linux: LTP's timer tests then
check no upper bound, which a virtual machine cannot keep (there the host's
own timers end up to half the wait late, 10 ms at most), clock_gettime04
allows ten times the gap, and a test that does not run on one skips (named,
not failed).

A regression is run again alone. A timer test that then fails only by
sleeping too long is measured against the host's own timers
(hosttimer.c), and named, not failed, if they, with fwe's least cost per
sleep added, miss the same threshold; once the host has so missed in a
run, its other timer tests that only slept too long are named with it.

With `--repeat N`, each test chosen is run N times, `--jobs` at once
and none alone, with no baseline: a failure that comes one run in tens
is provoked, and how many of the runs failed is said for each, with the
output (and a hang's evidence) of each run that failed.
The tests in exceptions.txt, which fail or skip on Linux too or test what
is not planned, are not run and do not count as applicable; a test that
skips and is not among them is named (what fwe lacks).
"""

import argparse
import concurrent.futures
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import hostmem  # noqa: E402

# LTP's IPC tests: System V's messages, semaphores and segments, and POSIX
# message queues.
IPC = re.compile(r"(msg|sem|shm|mq_)")

# LTP's exit statuses (include/tst_res_flags.h), as bits.
TFAIL, TBROK, TWARN, TCONF = 1, 2, 4, 32
# Tests that take tens of seconds or more, however well fwe does: started
# first.
SLOW = re.compile(
    r"^(shmget03|fcntl14|fcntl14_64|rename11|renameat01|shmctl05|inotify11"
    r"|semop05|msgstress01|preadv203|preadv203_64|linkat02|fork14|munmap04|fallocate06)$"
)

# A hard limit on each test, over LTP's own (30 s per run by default, times
# LTP_TIMEOUT_MUL below; tests that run longer raise it themselves and
# report as they go).
HARD_LIMIT = 300
# A test not in the baseline fails already: it is not given the time a
# regression would be, so one that hangs costs a minute, not five.
FAILING_LIMIT = 60
# The System V IPC and message queue tests: each runs in an IPC namespace of
# its own. They fill, count and limit what a namespace holds, which tests
# run beside them (four at a time, where LTP runs one) would otherwise see
# and change.
IPC_TESTS = re.compile(r"^(shm|sem|msg|ipc|mq_)")
# A test that runs away with processes MUST NOT take the host with it: the
# tests have this many processes beyond those the user had as the run began
# (a host's limit counts all of the user's, and a CI runner's user has
# hundreds of its own; futex_cmp_requeue01 forks a thousand).
PROCESS_HEADROOM = 1500


def process_limit():
    """The user's process limit for the tests: what it runs now, and
    PROCESS_HEADROOM more."""
    found = subprocess.run(["ps", "-U", str(os.getuid()), "-o", "pid="], capture_output=True, text=True)
    return len(found.stdout.split()) + PROCESS_HEADROOM


PROCESS_LIMIT = process_limit()


def virtual_machine():
    """Whether the host is a virtual machine."""
    found = subprocess.run(["sysctl", "-n", "kern.hv_vmm_present"], capture_output=True, text=True)
    return found.stdout.strip() == "1"


# What `systemd-detect-virt` names Apple's virtual machines, for
# `LTP_VIRT_OVERRIDE` (lib/tst_virt.c), on one; else nothing.
VIRT = "apple" if virtual_machine() else None
# What a test says as it skips on a virtual machine.
SKIPS_ON_VM = b"not supported on a virtual machine"


def prepare(root):
    """The root's /tmp, where each test gets a directory."""
    tmp = os.path.join(root, "tmp")
    os.makedirs(tmp, exist_ok=True)
    os.chmod(tmp, 0o1777)
    # The host gives a new file its directory's group: the user's own, as
    # in a checkout, wherever the root is (a group the guest sees as
    # another's would change what tests of ownership find).
    os.chown(tmp, -1, os.getegid())
    return tmp


def entries(ltp):
    """(name, argv) of each test in runtest/syscalls."""
    out = []
    with open(os.path.join(ltp, "runtest", "syscalls")) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, *argv = shlex.split(line)
            out.append((name, argv or [name]))
    return out


def classify(status):
    if status == 0:
        return "pass"
    if status < 0:
        return "signal"
    if status & TBROK:
        return "broken"
    if status & TFAIL:
        return "fail"
    if status & TWARN:
        return "warn"
    if status == TCONF:
        return "conf"
    return f"exit-{status}"


def session(sid):
    """The processes of session `sid` (macOS's `pkill` and `pgrep` cannot
    select by session)."""
    ps = subprocess.run(["ps", "-axo", "pid="], capture_output=True, text=True).stdout.split()
    out = []
    for pid in map(int, ps):
        try:
            if os.getsid(pid) == sid:
                out.append(pid)
        except OSError:
            pass
    return out


def end_session(sid):
    """Kill every process of session `sid`."""
    for pid in session(sid):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def end_leftovers(fwe, root):
    """End what tests left running outside their sessions (a child stopped
    and orphaned, a daemon of its own): every process of this fwe on this
    root, once no test runs. Returns how many there were. They count
    against the user's processes, which a test that forks a thousand
    (futex_cmp_requeue01) needs."""
    found = subprocess.run(
        ["pgrep", "-f", "^" + re.escape(f"{fwe} --root {root} ")], capture_output=True, text=True
    )
    pids = [int(p) for p in found.stdout.split() if int(p) > 0]
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    return len(pids)


def stacks(sid, work):
    """The stacks of the processes of session `sid`, as macOS's `sample`
    takes them: fwe's own frames, a few lines a thread."""
    return "\n" + "".join(stacks_of(pid, work) for pid in session(sid)[:8])


def stacks_of(pid, work):
    """Process `pid`'s stacks ([`stacks`])."""
    path = os.path.join(work, f"sample-{pid}.txt")
    try:
        subprocess.run(["sample", str(pid), "1", "-file", path], capture_output=True, timeout=60)
        with open(path) as f:
            lines = [l.rstrip() for l in f if "fwe_" in l or "Thread_" in l or "libsystem_kernel" in l]
        os.remove(path)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return "\n".join([f"--- stacks of {pid}:"] + [l[:220] for l in lines[:60]]) + "\n"


# Whether a timeout has had every fwe process looked at ([`others`]).
LOOKED = threading.Lock()
LOOKED_DONE = []


def seconds(etime):
    """`ps`'s elapsed time ([[dd-]hh:]mm:ss) in seconds."""
    days, _, rest = etime.rpartition("-")
    total = 0
    for part in rest.split(":"):
        total = total * 60 + int(part)
    return total + int(days or 0) * 86400


def others(sid, work):
    """Once a run, at its first timeout: every other fwe process on the
    machine, its state and how long it has run (`T`: stopped), and the
    stacks of those that might hold what the test waits for (a lock in
    memory fwe's processes share names its holder, who might be any of
    them): the stopped first, then the oldest."""
    with LOOKED:
        if LOOKED_DONE:
            return ""
        LOOKED_DONE.append(True)
    ps = subprocess.run(["ps", "-axo", "pid=,stat=,etime=,comm="], capture_output=True, text=True)
    mine = set(session(sid))
    rows = []
    for line in ps.stdout.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4 and parts[3].endswith("/fwe") and int(parts[0]) not in mine:
            rows.append(parts)
    out = ["--- every other fwe process (pid, state, time):"]
    out += [" ".join(r[:3]) for r in rows]
    rows.sort(key=lambda r: ("T" not in r[1], -seconds(r[2])))
    text = "\n".join(out) + "\n"
    for r in rows[:12]:
        text += stacks_of(int(r[0]), work)
    return text


# The line LTP's library prints as each run of a test starts (each variant,
# each file system): the time it gives the run before it kills the test's
# processes with SIGKILL (lib/tst_test.c). Its alarm starts no earlier than
# the line is printed.
LTP_TIMEOUT = re.compile(rb"Overall timeout per run is (\d+)h (\d+)m (\d+)s")


def ltp_timeouts(log, seen):
    """The timeouts of the runs LTP started in log `log` since byte `seen`
    of it, in seconds, and how far it was read. Read with `pread`, which
    leaves the offset the test writes at (its descriptor's) alone; a line
    not yet written whole is read again next time."""
    data = b""
    while True:
        chunk = os.pread(log.fileno(), 1 << 16, seen + len(data))
        if not chunk:
            break
        data += chunk
    whole = data[: data.rfind(b"\n") + 1]
    found = [int(h) * 3600 + int(m) * 60 + int(s) for h, m, s in LTP_TIMEOUT.findall(whole)]
    return found, seen + len(whole)


def evidence_margin(timeout):
    """How long before LTP's timeout of `timeout` seconds a run still going
    is taken for hung, and looked at: time enough to sample its processes
    before LTP's SIGKILL moves them."""
    return min(30, timeout / 4)


def guest_view(fwe, root, pids, work):
    """Processes `pids` as the guest sees them, read from fwe's `/proc`
    by the root's busybox: each one's name, state, parent and signals
    (pending, blocked, ignored, caught), and each of its threads' state.
    Bounded at 60 s (a hung process store can hold the viewer too), the
    viewer's session ended past it."""
    busybox = os.path.join(root, "bin", "busybox")
    if not pids or not os.path.isfile(busybox):
        return ""
    script = (
        "for p in " + " ".join(map(str, pids)) + "; do echo \"== $p\"; "
        "grep -E '^(Name|State|Tgid|PPid|Threads|SigQ|SigPnd|ShdPnd|SigBlk|SigIgn|SigCgt):' /proc/$p/status; "
        "for t in /proc/$p/task/*; do echo \"  task ${t##*/}: $(grep -E '^State:' $t/status)\"; done; done"
    )
    with tempfile.TemporaryFile(dir=work) as out:
        viewer = subprocess.Popen(
            [fwe, "--root", root, "/bin/busybox", "sh", "-c", script],
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            viewer.wait(timeout=60)
        except subprocess.TimeoutExpired:
            end_session(viewer.pid)
            viewer.wait()
            out.write(b"(the view took over 60 s: ended)\n")
        out.seek(0)
        view = out.read().decode(errors="replace")
    return "--- the test's processes as the guest sees them:\n" + view


def records(fwe):
    """fwe's process store as it stands (`fwe --probe records`): each
    process's record and entries, a write under way, the locks held and
    who holds them. Bounded at 60 s."""
    try:
        r = subprocess.run([fwe, "--probe", "records"], capture_output=True, timeout=60)
    except subprocess.TimeoutExpired:
        return "--- fwe's process store: the dump took over 60 s\n"
    return "--- fwe's process store:\n" + (r.stdout + r.stderr).decode(errors="replace")


def hang_evidence(fwe, root, sid, work, why):
    """Where each process of the test's session `sid` is, said `why`: its
    host state (ps), the stacks of fwe's frames (sample), what the guest
    sees of it (signals pending and blocked, each thread's state), and fwe's
    process store (the locks of shared memory and their holders)."""
    pids = session(sid)
    text = f"\n--- {why}: the test's processes (pid, ppid, pgid, state, wchan, time, command):\n"
    if pids:
        ps = subprocess.run(
            ["ps", "-o", "pid=,ppid=,pgid=,stat=,wchan=,etime=,command=", "-p", ",".join(map(str, pids))],
            capture_output=True,
            text=True,
        )
        text += ps.stdout
    text += stacks(sid, work)
    text += guest_view(fwe, root, pids, work)
    text += records(fwe)
    return text


# Tests run with fwe's notes kept ([`run_one`]): open12, whose O_NOATIME
# read in some CI runs finds the file's access time changed (never on a
# development Mac); the notes give the file's times before and after the
# read, as fwe sets it back, and at the close.
TRACED = re.compile(r"^open12$")

# `--timing`: each run is timed by fwe (`FWE_TIMING`), whose report at
# each process's end (every system call's count and time, the longest
# first, and the code pages written as they first ran) is in the output
# shown for a run that does not pass.
TIMING = False


def work_dir(root):
    """A new directory for the tests' own, in the root's `/tmp`, named so
    that Spotlight leaves it alone (`.noindex`): its indexer reads a file
    soon after it is written, which sets the file's access time as a read
    of the test's own would, unseen by it or by fwe (lstat03's, open12's)."""
    return tempfile.mkdtemp(prefix="fwe-ltp.", suffix=".noindex", dir=prepare(root))


def run_one(fwe, root, work, name, argv, hard_limit=HARD_LIMIT, failures=False):
    """Run one test; (name, outcome, seconds, output tail). With
    `failures`, the system calls that fail are traced too, and shown if it
    does not pass."""
    bindir = "/opt/ltp/testcases/bin"
    prog = argv[0] if "/" in argv[0] else f"{bindir}/{argv[0]}"
    host_prog = os.path.join(root, prog.lstrip("/"))
    if not os.path.isfile(host_prog):
        return name, "missing", 0.0, ""
    with open(host_prog, "rb") as f:
        if f.read(4) != b"\x7fELF":
            # A shell script: LTP's shell library is not built.
            return name, "script", 0.0, ""
    tmp = tempfile.mkdtemp(prefix=name[:40] + ".", dir=work)
    # Open to every user, as /tmp is: tests drop to an unprivileged user.
    os.chmod(tmp, 0o1777)
    guest_tmp = "/" + os.path.relpath(tmp, root)
    env = {
        "PATH": f"{bindir}:/usr/sbin:/usr/bin:/sbin:/bin",
        "TMPDIR": guest_tmp,
        "LTPROOT": "/opt/ltp",
        "LTP_COLORIZE_OUTPUT": "0",
        # A test given a device puts tmpfs on it, the filesystem fwe has
        # (LTP's default is ext2).
        "LTP_DEV_FS_TYPE": "tmpfs",
        # A fork under fwe takes milliseconds, not Linux's tenth of one: a
        # test is given eight times LTP's time, a slow one thirty-two, as
        # its hard limit is four times the rest's (fork14's thousands of
        # forks of a process with as many mappings take minutes natively on
        # macOS, several times that on a CI runner). A test that runs for a
        # set time instead (fork13's ten minutes) runs a tenth of it: the
        # same checks, fewer rounds.
        "LTP_TIMEOUT_MUL": "32" if SLOW.match(name) else "8",
        "LTP_RUNTIME_MUL": "0.1",
        "HOME": guest_tmp,
        "LANG": "C",
    }
    if VIRT:
        env["LTP_VIRT_OVERRIDE"] = VIRT
    if TIMING:
        env["FWE_TIMING"] = "1"
    start = time.monotonic()
    # Output to a file, not a pipe: a process the test leaves behind, in a
    # process group of its own, would hold a pipe open and the read would
    # never end. The process limit is set by a shell for the test (the
    # runner's threads make a `preexec_fn` unsafe), in a session of its own
    # so everything it starts can be found and ended.
    command = [fwe, "--root", root, host_prog, *argv[1:]]
    if IPC_TESTS.match(name):
        busybox = os.path.join(root, "bin", "busybox")
        command = [fwe, "--root", root, busybox, "unshare", "-i", "--", prog, *argv[1:]]
    # A test whose failure fwe's notes explain is traced to a file (no
    # system call, the notes only), shown if it does not pass; a test run
    # again because it regressed, with the calls that failed.
    trace = os.path.join(tmp, "fwe-notes") if TRACED.match(name) or failures else None
    if trace:
        command.insert(1, f"--strace-file={trace}")
    if failures:
        command.insert(1, "--strace=failures")
    with tempfile.TemporaryFile(dir=work) as log:
        proc = subprocess.Popen(
            # (At most the host's hard limit, when that is lower.)
            ["/bin/sh", "-c", f'ulimit -u {PROCESS_LIMIT} 2>/dev/null || ulimit -u "$(ulimit -H -u)"; exec "$@"', "sh", *command],
            cwd=tmp,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        # A run that LTP's own timeout is about to end is looked at first
        # (a test that hangs is a bug of fwe's to find): LTP's SIGKILL moves
        # its processes, or, where they do not take it, LTP gives up and
        # exits before the hard limit, leaving no trace of where they were.
        # What is seen is shown if the test does not pass.
        evidence, scanned, ltp_deadline = "", 0, None
        while True:
            try:
                proc.wait(timeout=0.5)
                outcome = classify(proc.returncode)
                break
            except subprocess.TimeoutExpired:
                pass
            now = time.monotonic()
            if now - start >= hard_limit:
                outcome = "timeout"
                # Where each of its processes is stuck, for the record.
                why = f"the hard limit of {hard_limit} s is up"
                evidence += hang_evidence(fwe, root, proc.pid, work, why) + others(proc.pid, work)
                break
            if evidence:
                continue
            timeouts, scanned = ltp_timeouts(log, scanned)
            if timeouts:
                ltp_deadline = now + timeouts[-1] - evidence_margin(timeouts[-1])
            if ltp_deadline is not None and now >= ltp_deadline:
                why = "LTP's timeout of the run is near"
                evidence = hang_evidence(fwe, root, proc.pid, work, why) + others(proc.pid, work)
        # It, and whatever it left running in its session (in process
        # groups of its own, some of it).
        end_session(proc.pid)
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            pass
        log.seek(0)
        out = log.read()
    if trace and outcome != "pass" and os.path.exists(trace):
        with open(trace, "rb") as f:
            out += b"\n--- fwe's notes and the calls that failed:\n" + f.read()[-20000:]
    shutil.rmtree(tmp, ignore_errors=True)
    # (A timer test's every measurement, for `host_timers_late`.)
    keep = 400 if outcome == "timeout" or b"slept for too long" in out or b"--- fwe's notes" in out or TIMING else 40
    lines = out.decode(errors="replace").splitlines()
    # What failed, and on which file system, kept however long the output.
    marks = [l for l in lines[:-keep] if re.search(r"T(FAIL|BROK|WARN)|=== Testing on", l)]
    tail = "\n".join((marks + ["..."] if marks else []) + lines[-keep:])
    # Where its processes were as it hung, whole, after its output.
    if evidence and outcome != "pass":
        tail += "\n" + evidence
    if outcome == "conf" and VIRT and SKIPS_ON_VM in out:
        outcome = "conf-vm"
    return name, outcome, time.monotonic() - start, tail


TIMER_SET = re.compile(r"sleeping for (\d+)us (\d+) iterations, threshold ([\d.]+)us")
TIMER_RESULT = re.compile(r"min (\d+)us, .*trunc mean ([\d.]+)us")


def only_overslept(tail):
    """Whether a timer test's output shows failures, all of sleeps that
    ended too late."""
    fails = [line for line in tail.splitlines() if "TFAIL" in line]
    return bool(fails) and all("slept for too long" in line for line in fails)


def host_timers_late(work, tail):
    """For a timer test (LTP's tst_timer_test) whose only failures are
    sleeps that ended too late: evidence, as lines, that the host made each
    late sleep late itself, or none. The host's own sleeps of the same
    length are measured (hosttimer.c, up to three rounds); fwe's least cost
    per sleep is what its shortest sleep took past the host's shortest.
    The host made the sleep late when its mean, with that cost, is past
    LTP's threshold already."""
    lines = tail.splitlines()
    if not only_overslept(tail):
        return []
    late_sets = []
    for i, line in enumerate(lines):
        m = TIMER_SET.search(line)
        res = next((TIMER_RESULT.search(x) for x in lines[i + 1:i + 3] if TIMER_RESULT.search(x)), None)
        if m and res:
            usec, n, threshold = int(m[1]), int(m[2]), float(m[3])
            if float(res[2]) > usec + threshold:
                late_sets.append((usec, n, threshold, int(res[1])))
    if not late_sets:
        return []
    probe = os.path.join(work, "hosttimer")
    if not os.path.exists(probe):
        source = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hosttimer.c")
        if subprocess.run(["cc", "-O2", "-o", probe, source]).returncode != 0:
            return []
    found = []
    for usec, n, threshold, fwe_min in late_sets:
        for _ in range(3):
            r = subprocess.run([probe, str(usec), str(n)], capture_output=True, text=True)
            try:
                host_min, host_mean, host_max = (float(x) for x in r.stdout.split())
            except ValueError:
                return []
            cost = max(0.0, fwe_min - host_min)
            if host_mean + cost > usec + threshold:
                found.append(
                    f"{usec}us x{n}: host mean {host_mean:.0f}us (min {host_min:.0f}, max {host_max:.0f})"
                    f" + fwe's least cost {cost:.0f}us > {usec + threshold:.0f}us"
                )
                break
        else:
            return []
    return found


# The tests running now, and the host's memory as they ran.
RUNNING = set()
RUNNING_LOCK = threading.Lock()
MEMORY = []


def memory_seen(log):
    """What the memory guard does with each sample: kept, with the tests
    running, and written to `log` if given."""
    f = open(log, "w") if log else None

    def seen(when, s):
        with RUNNING_LOCK:
            now = sorted(RUNNING)
        MEMORY.append((s, now))
        if f:
            f.write(f"{when} {hostmem.describe(s)}: {' '.join(now)}\n")
            f.flush()

    return seen


def memory_short(fwe, root):
    """What the memory guard does when the host is short of memory: what
    holds it is printed, every process of this fwe is ended and the run
    fails, while the host can still say why."""

    def short(why):
        with RUNNING_LOCK:
            now = sorted(RUNNING)
        print(f"\n{why}; tests running: {' '.join(now)}", flush=True)
        hostmem.report()
        ps = subprocess.run(["ps", "-axo", "pid=,rss=,command="], capture_output=True,
                            text=True).stdout.splitlines()
        # What fwe's processes hold, by kind of region, for the largest few.
        ours = sorted((l.split() for l in ps if fwe in l), key=lambda p: -int(p[1]))
        for p in ours[:3]:
            pid = int(p[0])
            if pid > 0:
                out = subprocess.run(["vmmap", "-summary", str(pid)], capture_output=True,
                                     text=True).stdout
                print(f"vmmap -summary {pid}:\n" + out[-6000:], flush=True)
        ended = end_leftovers(fwe, root)
        print(f"ended {ended} fwe processes; the run stops here", flush=True)
        os._exit(3)

    return short


def memory_report():
    """The samples with the least memory available, and each test's least."""
    if not MEMORY:
        return
    print("\nleast memory available (the host's memory: tests running):")
    for s, now in sorted(MEMORY, key=lambda m: m[0]["level"])[:12]:
        print(f"    {hostmem.describe(s)}: {' '.join(now)}")
    least = {}
    for s, now in MEMORY:
        for n in now:
            least[n] = min(least.get(n, s["level"]), s["level"])
    print("tests with the least memory available while they ran: " +
          ", ".join(f"{n} {v}%" for n, v in sorted(least.items(), key=lambda x: x[1])[:25]))


def run_guarded(fwe, root, work, name, argv, hard_limit=HARD_LIMIT, failures=False):
    """`run_one`, a failure of the runner itself (starting a test while
    another has the host short of processes, say) retried once, then
    reported as the outcome."""
    with RUNNING_LOCK:
        RUNNING.add(name)
    try:
        return run_guarded_inner(fwe, root, work, name, argv, hard_limit, failures)
    finally:
        with RUNNING_LOCK:
            RUNNING.discard(name)


def run_guarded_inner(fwe, root, work, name, argv, hard_limit, failures):
    for attempt in range(2):
        try:
            return run_one(fwe, root, work, name, argv, hard_limit, failures)
        except Exception as e:  # noqa: BLE001 - reported, and fails the run
            if attempt == 1:
                return name, "runner-error", 0.0, repr(e)
            time.sleep(1)


# Tests run one at a time, after the rest:
# - those that change a machine-wide setting and put it back as they end (a
#   sysctl: fork13 lowers kernel.pid_max, which getpid01 checks pids
#   against), so that none takes another's change for the setting to
#   restore, nor runs while another's is in force;
# - those that measure time (how late a sleep or a timeout ends, timer
#   slack, how soon a call with no timeout returns: epoll_wait04 allows
#   1 ms) or need the host's processors (fork14's thousands of forks of a
#   process with as many mappings, quadratic on the host), which a loaded
#   machine makes miss;
# - those that need many of the user's processes at once
#   (futex_cmp_requeue01's thousand waiters), out of the host's per-user
#   limit, which the tests beside them would take.
SERIAL = re.compile(
    r"^(fcntl30|fcntl35|fcntl37|splice06|vmsplice04|fork13"
    r"|fork14|prctl09|select02|poll02|pselect01|epoll_pwait03|epoll_wait02|epoll_wait04"
    r"|clock_gettime04|clock_nanosleep02|nanosleep01|futex_wait05|pipe15"
    r"|futex_cmp_requeue01)(_64)?$"
)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fwe", required=True)
    ap.add_argument("--root", required=True, help="a root filesystem with LTP in /opt/ltp")
    ap.add_argument("--baseline", default=os.path.join(os.path.dirname(__file__), "baseline.txt"))
    ap.add_argument(
        "--exceptions",
        default=os.path.join(os.path.dirname(__file__), "exceptions.txt"),
        help="tests not run: they fail on Linux too, the file says why",
    )
    ap.add_argument("--update", action="store_true", help="rewrite the baseline from this run")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    ap.add_argument("--only", help="run only the tests whose name matches")
    # One of n parts of the tests, by their names' order: for n machines.
    ap.add_argument("--shard", help="k/n: run only the k-th of n parts of the tests")
    ap.add_argument("--memory-log", help="the host's memory twice a second, to this file")
    ap.add_argument("--results", help="write every outcome to this file")
    ap.add_argument("--show", action="store_true", help="print the output of each test that does not pass")
    ap.add_argument("--hard-limit", type=int, default=HARD_LIMIT, help="seconds before a test is ended")
    ap.add_argument("--repeat", type=int, help="run each test chosen this many times; say how many failed")
    ap.add_argument("--timing", action="store_true", help="time each run with FWE_TIMING, shown if it fails")
    ap.add_argument(
        "--failing-limit",
        type=int,
        default=FAILING_LIMIT,
        help="seconds before a test not in the baseline is ended",
    )
    args = ap.parse_args()
    global TIMING
    TIMING = args.timing

    # The tests start at nice 0, as on a Linux test machine (their nice
    # checks assume it): a runner started higher in priority (GitHub's
    # macOS runners start jobs at -10) gives it up, which any process can.
    if os.getpriority(os.PRIO_PROCESS, 0) < 0:
        os.setpriority(os.PRIO_PROCESS, 0, 0)

    fwe = os.path.abspath(args.fwe)
    root = os.path.abspath(args.root)
    tests = entries(os.path.join(root, "opt", "ltp"))
    if args.only:
        tests = [t for t in tests if re.search(args.only, t[0])]
    if args.shard:
        k, n = (int(x) for x in args.shard.split("/"))
        tests = [t for i, t in enumerate(sorted(tests)) if i % n == k - 1]
    # The exceptions are not run (some wait out their whole timeout).
    excepted = set()
    if os.path.exists(args.exceptions):
        with open(args.exceptions) as f:
            excepted = {line.split()[0] for line in f if line.strip() and not line.startswith("#")}
    results = {n: "exception" for n, _ in tests if n in excepted}
    took = {}
    with open(args.baseline) as f:
        passing = {line.strip() for line in f if line.strip() and not line.startswith("#")}
    if args.update:
        passing = {n for n, _ in tests}

    def limit(name):
        # A slow test is given four times the time, passing yet or not:
        # its time is mostly the host's (fork14's thousands of forks of a
        # process with thousands of mappings).
        if SLOW.match(name):
            return 4 * args.hard_limit
        return args.hard_limit if name in passing else min(args.failing_limit, args.hard_limit)

    tests = [t for t in tests if t[0] not in excepted]
    if args.repeat:
        return repeated(fwe, root, tests, args.repeat, args.jobs, limit)
    work = work_dir(root)
    os.chmod(work, 0o1777)
    try:
        done = 0

        def report(name, outcome, secs, tail):
            nonlocal done
            done += 1
            results[name] = outcome
            took[name] = secs
            print(f"[{done}/{len(tests)}] {name}: {outcome} ({secs:.1f}s)", flush=True)
            if args.show and outcome not in ("pass", "conf", "conf-vm", "script", "missing"):
                print("    " + tail.replace("\n", "\n    "), flush=True)

        parallel = [(n, a) for n, a in tests if not SERIAL.match(n)]
        # The long ones first, so that the many short ones fill in beside
        # them rather than leaving them to run on alone at the end.
        parallel.sort(key=lambda t: not SLOW.match(t[0]))
        serial = [(n, a) for n, a in tests if SERIAL.match(n)]
        # The slow ones last: what they leave the host to do as they end
        # (fork14's thousands of large address spaces torn down) would
        # disturb the timing of the next.
        serial.sort(key=lambda t: bool(SLOW.match(t[0])))
        guard = hostmem.Guard(memory_short(fwe, root), memory_seen(args.memory_log))
        guard.start()
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            futures = [pool.submit(run_guarded, fwe, root, work, n, a, limit(n)) for n, a in parallel]
            for fut in concurrent.futures.as_completed(futures):
                report(*fut.result())
        left = end_leftovers(fwe, root)
        if left:
            print(f"ended {left} processes tests left running")
        for n, a in serial:
            report(*run_guarded(fwe, root, work, n, a, limit(n)))
        guard.stop()
        memory_report()
    finally:
        shutil.rmtree(work, ignore_errors=True)

    if args.results:
        with open(args.results, "w") as f:
            for name in sorted(results):
                f.write(f"{name} {results[name]}\n")

    counts = {}
    for outcome in results.values():
        counts[outcome] = counts.get(outcome, 0) + 1
    passed = counts.get("pass", 0)
    run = len(results) - counts.get("script", 0) - counts.get("missing", 0)
    applicable = run - counts.get("conf", 0) - counts.get("conf-vm", 0) - counts.get("exception", 0)
    print("\noutcomes: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    print(f"passed {passed} of {run} run ({100 * passed / max(run, 1):.1f}%), "
          f"{passed} of {applicable} applicable ({100 * passed / max(applicable, 1):.1f}%)")
    # The IPC tests' time (System V's and POSIX message queues'), each
    # test's own, summed: kernel state every process shares at work.
    ipc = {n: t for n, t in took.items() if IPC.match(n) and results[n] == "pass"}
    if ipc:
        print(f"IPC tests: {len(ipc)} passed in {sum(ipc.values()):.1f} s, "
              + ", ".join(f"{n} {t:.1f}" for n, t in sorted(ipc.items(), key=lambda x: -x[1])[:5])
              + " the longest")

    if args.update:
        # (One that skipped on a virtual machine stays as it was.)
        with open(args.baseline) as f:
            was = {line.strip() for line in f if line.strip() and not line.startswith("#")}
        keep = {n for n, o in results.items() if o == "pass" or o == "conf-vm" and n in was}
        with open(args.baseline, "w") as f:
            f.write("# LTP system-call tests that pass under fwe (tools/ltp/run.py --update).\n")
            for name in sorted(keep):
                f.write(name + "\n")
        print(f"baseline: {passed} tests written to {args.baseline}")
        return 0

    with open(args.baseline) as f:
        baseline = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    # A test that skips on a virtual machine has not regressed there.
    regressed = [n for n in baseline if n in results and results[n] not in ("pass", "conf-vm")]
    newly = sorted(n for n, o in results.items() if o == "pass" and n not in set(baseline))
    if newly:
        print(f"passing, not in the baseline ({len(newly)}): " + " ".join(newly))
    skipped = sorted(n for n, o in results.items() if o == "conf")
    on_vm = sorted(n for n, o in results.items() if o == "conf-vm")
    if on_vm:
        print(f"skipped on a virtual machine ({len(on_vm)}): " + " ".join(on_vm))
    if skipped:
        print(f"skipped, not in the exceptions ({len(skipped)}): " + " ".join(skipped))
    if regressed:
        # Once more, alone: a test timed against a loaded machine might have
        # missed its moment. One that passes so is named, not failed; one
        # that fails again shows the system calls that failed.
        argv_of = dict(tests)
        work = work_dir(root)
        os.chmod(work, 0o1777)
        try:
            end_leftovers(fwe, root)
            again = {
                n: run_guarded(fwe, root, work, n, argv_of[n], failures=True) for n in regressed
            }
        finally:
            shutil.rmtree(work, ignore_errors=True)
        flaky = [n for n in regressed if again[n][1] == "pass"]
        if flaky:
            print(f"passed when run again alone ({len(flaky)}): " + " ".join(flaky))
        for n in regressed:
            if again[n][1] != "pass" and args.show:
                print(f"--- {n} ({again[n][1]}), run again:\n" + again[n][3])
        regressed = [n for n in regressed if again[n][1] != "pass"]
        # A timer test the host's own timers fail too: the host cannot
        # time as LTP asks (a CI runner, a virtual machine, is late now and
        # then by milliseconds), so it is named with the evidence, not
        # failed. One the host meets is fwe's to fix.
        work = work_dir(root)
        try:
            host_late = {n: host_timers_late(work, again[n][3]) for n in regressed}
        finally:
            shutil.rmtree(work, ignore_errors=True)
        host_late = {n: v for n, v in host_late.items() if v}
        # A host shown to miss LTP's thresholds itself in this run cannot
        # time the rest either: its other timer tests that only slept too
        # long are named with them (their own rounds might have caught it at
        # a better moment).
        if host_late:
            for n in regressed:
                if n not in host_late and only_overslept(again[n][3]):
                    host_late[n] = ["the host's timers missed LTP's thresholds in this run (above)"]
            print(f"late as the host's own timers are ({len(host_late)}): " + " ".join(host_late))
            for n, found in host_late.items():
                print(f"    {n}: " + "; ".join(found))
        regressed = [n for n in regressed if n not in host_late]
    if regressed:
        print(f"REGRESSED ({len(regressed)}): " + " ".join(f"{n}={results[n]}" for n in regressed))
        return 1
    return 0


def repeated(fwe, root, tests, times, jobs, limit):
    """`--repeat`: each of `tests` run `times` times, `jobs` at once, as
    [`main`] runs them (`limit` the hard limit of each); the output of each
    run that did not pass, then how many of each test's runs failed.
    Whether none did."""
    work = work_dir(root)
    os.chmod(work, 0o1777)
    failed = {n: 0 for n, _ in tests}
    try:
        with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
            futures = [
                pool.submit(run_guarded, fwe, root, work, n, a, limit(n))
                for n, a in tests
                for _ in range(times)
            ]
            for fut in concurrent.futures.as_completed(futures):
                name, outcome, secs, tail = fut.result()
                if outcome in ("pass", "conf", "conf-vm"):
                    continue
                failed[name] += 1
                print(f"--- {name}: {outcome} ({secs:.1f}s)\n    " + tail.replace("\n", "\n    "), flush=True)
        end_leftovers(fwe, root)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for name, n in failed.items():
        print(f"{name}: {n} of {times} failed")
    return 1 if any(failed.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
