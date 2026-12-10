#!/usr/bin/env python3
"""Earlier benchmark runs, for the benchmarks' summary (tools/bench/run.py,
`--history`): the latest RUNS runs of the CI workflow on main whose macOS
benchmark job ran to its end, passed or failed, newest first, each with
the results it uploaded (`macos.json` of its `bench-results` artifact)
where it has them, fetched with `gh` (as `GH_TOKEN` lets it) into OUT,
and an index of them (`index.json`): each run's id, its commit, the job's
conclusion and its results' file (none if it has none, a run that ended
before writing them).

    history.py --repo OWNER/NAME --runs RUNS --out OUT
"""

import argparse
import io
import json
import os
import subprocess
import zipfile

JOB = "Benchmarks (macos-26)"
ARTIFACT = "bench-results"


def api(path):
    """`gh api`'s answer for `path`, its bytes."""
    return subprocess.run(["gh", "api", path], check=True, capture_output=True).stdout


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--repo", required=True)
    p.add_argument("--runs", type=int, required=True)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)
    index = []
    page = 1
    while len(index) < a.runs:
        runs = json.loads(api(f"repos/{a.repo}/actions/workflows/ci.yml/runs?branch=main"
                              f"&event=push&status=completed&per_page=50&page={page}"))
        if not runs["workflow_runs"]:
            break
        for run in runs["workflow_runs"]:
            if len(index) == a.runs:
                break
            jobs = json.loads(api(f"repos/{a.repo}/actions/runs/{run['id']}/jobs?per_page=100"))
            job = next((j for j in jobs["jobs"] if j["name"] == JOB), None)
            # A run whose benchmarks did not run to their end (cancelled,
            # skipped) neither held nor broke their budgets.
            if job is None or job["conclusion"] not in ("success", "failure"):
                continue
            entry = {"run": run["id"], "sha": run["head_sha"], "conclusion": job["conclusion"],
                     "file": None}
            arts = json.loads(api(f"repos/{a.repo}/actions/runs/{run['id']}/artifacts"
                                  f"?name={ARTIFACT}"))["artifacts"]
            if arts and not arts[0]["expired"]:
                with zipfile.ZipFile(io.BytesIO(api(f"repos/{a.repo}/actions/artifacts/"
                                                    f"{arts[0]['id']}/zip"))) as z:
                    if "macos.json" in z.namelist():
                        entry["file"] = f"{run['id']}.json"
                        with open(os.path.join(a.out, entry["file"]), "wb") as f:
                            f.write(z.read("macos.json"))
            index.append(entry)
        page += 1
    with open(os.path.join(a.out, "index.json"), "w") as f:
        json.dump(index, f, indent=1)
    print(f"{len(index)} earlier benchmark runs on main: "
          + ", ".join(f"{h['sha'][:8]} {h['conclusion']}" for h in index))


if __name__ == "__main__":
    main()
