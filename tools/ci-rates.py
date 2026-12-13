#!/usr/bin/env python3
"""Each test's failure rate over CI's recent runs, from their logs:

    python3 tools/ci-rates.py [--runs 60] [--branch main]

The CI workflow's last completed runs (on every branch, or `--branch`),
every attempt of each: for each job, how many times it ran to an end
(passed or failed; a cancelled job ran nothing to judge) and, for each
failure, what failed in it: each Rust test the log reports `FAILED`, each
LTP test it reports `REGRESSED`, or the job itself when its log names no
test (a build, a fetch, a time limit). An LTP test that failed and
passed when run again alone (`tools/ltp/run.py` lets the job pass then)
counts as a failure too, marked "(passed again)": every LTP job's log is
read for them. A test's rate is its failures over its job's runs; beside
it, the commit, the date and the job of its last failure, to tell one
fixed since from one still open, and read its log. Logs
are kept in `target/ci-logs`, so a second look downloads only what is
new. Needs `gh`, signed in.
"""
import argparse
import json
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

LOGS = Path(__file__).resolve().parent.parent / "target" / "ci-logs"
RUST = re.compile(r"^test (\S+) \.\.\. FAILED")
REGRESSED = "REGRESSED ("
AGAIN = "passed when run again alone ("
STAMP = re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]+Z ")
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def gh(*args, gone_ok=False):
    """`gh`'s output for `args`, asked again after a server's error (GitHub
    answers 502 at times, and the same question soon after); None for
    another error if `gone_ok` (said on stderr), else the run ends."""
    for wait in (5, 20, 60, None):
        out = subprocess.run(["gh", *args], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        if out.returncode == 0:
            return out.stdout
        if wait is None or not re.search(r"HTTP 5\d\d", out.stderr):
            if gone_ok:
                print(f"gh {' '.join(args)}: {out.stderr.strip()}", file=sys.stderr)
                return None
            raise SystemExit(f"gh {' '.join(args)}: {out.stderr.strip()}")
        time.sleep(wait)


def log(job):
    """Job `job`'s log, its lines without timestamps or colours, kept once
    read whole."""
    f = LOGS / f"{job}.log"
    if not f.exists():
        LOGS.mkdir(parents=True, exist_ok=True)
        raw = gh("api", "--allow-escape-sequences", f"repos/{{owner}}/{{repo}}/actions/jobs/{job}/logs",
                 gone_ok=True)
        if raw is None:
            return []
        f.write_text("\n".join(STAMP.sub("", ANSI.sub("", line)) for line in raw.splitlines()))
    return f.read_text().splitlines()


def failed_in(job, failure):
    """What failed in job `job`: its tests, or `(the job)` when a failed job
    (`failure`) names none."""
    tests = set()
    for line in log(job):
        m = RUST.match(line)
        if m:
            tests.add(m.group(1))
        elif line.startswith(REGRESSED):
            tests.update(t.split("=")[0] for t in line.split(": ", 1)[1].split())
        elif line.startswith(AGAIN):
            tests.update(f"{t} (passed again)" for t in line.split(": ", 1)[1].split())
    return tests or ({"(the job)"} if failure else set())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--runs", type=int, default=60, help="how many completed runs (default 60)")
    ap.add_argument("--branch", help="only runs on this branch")
    args = ap.parse_args()
    query = f"repos/{{owner}}/{{repo}}/actions/workflows/ci.yml/runs?status=completed&per_page=100"
    if args.branch:
        query += f"&branch={args.branch}"
    runs, page = [], 1
    while len(runs) < args.runs:
        got = json.loads(gh("api", f"{query}&page={page}"))["workflow_runs"]
        if not got:
            break
        runs += got
        page += 1
    runs = runs[: args.runs]
    ran = Counter()
    failed = defaultdict(Counter)
    # Each failure's latest (date, commit): runs come newest first.
    last = {}
    for run in runs:
        for attempt in range(1, run["run_attempt"] + 1):
            jobs = json.loads(
                gh("api", f"repos/{{owner}}/{{repo}}/actions/runs/{run['id']}/attempts/{attempt}/jobs?per_page=100")
            )["jobs"]
            for job in jobs:
                if job["conclusion"] not in ("success", "failure"):
                    continue
                ran[job["name"]] += 1
                failure = job["conclusion"] == "failure"
                if failure or job["name"].startswith("LTP"):
                    for test in failed_in(job["id"], failure):
                        failed[job["name"]][test] += 1
                        last.setdefault((job["name"], test),
                                        (run["created_at"][:16], run["head_sha"][:8], job["id"]))
    print(f"{len(runs)} runs, {sum(ran.values())} jobs that ran to an end")
    rows = [(n, test, job) for job, tests in failed.items() for test, n in tests.items()]
    for n, test, job in sorted(rows, key=lambda r: (-r[0] / ran[r[2]], r[2], r[1])):
        when, sha, id = last[(job, test)]
        print(f"{n:3} in {ran[job]:3} ({100 * n / ran[job]:4.1f}%)  {job}: {test}  "
              f"(last {sha} {when}, job {id})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
