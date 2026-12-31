"""gVisor's runsc, built for fwe's runs of it: from gVisor's sources at
pinned commits, unmodified, or with the patch that ports it to Linux on
16 KiB pages (`asahi-16k.patch`, Asahi Linux's page size, which fwe shows
natively); nothing of gVisor is kept in fwe's repository.

    python3 tools/gvisor/build.py (FWE | --chroot) CACHE ROOTS WORK OUT [--asahi-16k]
    python3 tools/gvisor/build.py FWE CACHE ROOTS WORK --patch-tests

`FWE` is the fwe binary that runs the steps that need Linux (Alpine's clang
for the C sidecars, gVisor's generator of systrap's stub filters); on arm64
Linux, `--chroot` runs them natively in their Alpine roots (`chroot`, as
root in a privileged container: tools/in-container.sh), for the
benchmarks' baseline of upstream runsc. `CACHE` and `ROOTS` are
where fetched files and unpacked Alpine roots go, as for
tools/bench/roots.py; `WORK` is where gVisor's sources are fetched. `OUT`
receives `runsc` and `gvisor-bin/` (the Sentry and the sidecars), laid out
as runsc looks for them beside itself, the licenses of what is built into
them (`licenses/`: gVisor's, each Go module's and Go's own), a `NOTICE` of
what was built from what, and the port's patch.

What is built:

- runsc and its Sentry from the `go` branch (the Go sources `go build`
  takes), position-independent (`-buildmode=pie`) with musl's dynamic
  linker as their interpreter, as fwe runs Go programs natively (with
  `--chroot`, static, as gVisor releases them);
- systrap's stub filters, which the `go` branch carries precompiled for
  amd64 only, made again for arm64 by gVisor's own generator, run under
  fwe as Bazel runs it on the target;
- the C sidecars (the Sentry's prewarmer, fd-parking and the /proc
  unmounter) from `master`, with gVisor's own flags, as static PIEs that
  need no relocation (readelf shows none);
- with the patch, its own tests (the memory manager's placements around
  what the host keeps), built by `go test -c` and run in an Alpine root
  before runsc is built: a failure ends the build. `--patch-tests` runs
  them alone, under the fwe given, which they test as much as the patch
  (CI runs them on every run, cached build or not).

Each step is given at most `STEP_LIMIT` seconds: one that hangs ends the
build, with what it printed.
"""
import importlib.util
import os
import shlex
import shutil
import subprocess
import sys

# gVisor's `go` branch and the `master` commit it was made from.
GO_COMMIT = "2c60c87d5cf05c1dfe87f9899e2a3350a1f20ed3"
MASTER_COMMIT = "8b03a9963df28ecc05f4551843120d6f6479b860"
URL = "https://github.com/google/gvisor"
HERE = os.path.dirname(os.path.abspath(__file__))
IN_CONTAINER = os.path.normpath(os.path.join(HERE, "..", "in-container.sh"))
PATCH = os.path.join(HERE, "asahi-16k.patch")

spec = importlib.util.spec_from_file_location("roots", os.path.join(HERE, "..", "bench", "roots.py"))
rootfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rootfs)

ENV = ["env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/root"]
SIDECARS = (
    ("gvisor-sentry-prewarmer", "runsc/prewarmer"),
    ("runsc-fd-parking", "runsc/fdparking"),
    ("gvisor-proc-umounter", "runsc/procumounter"),
)


# The most seconds one step is given: a Go build of runsc from nothing takes
# a few minutes on CI's runners.
STEP_LIMIT = 3600


def step(cmd, what, **kw):
    """Run `cmd`; its failure, or its running past `STEP_LIMIT`, ends the
    build with what it printed."""
    print(f"== {what}", flush=True)
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           errors="replace", timeout=STEP_LIMIT, **kw)
    except subprocess.TimeoutExpired as e:
        # (What it printed comes as bytes here, `text` or not.)
        out, err = (x.decode(errors="replace") if isinstance(x, bytes) else x or ""
                    for x in (e.stdout, e.stderr))
        sys.exit(f"{what}: still running after {STEP_LIMIT} s, ended\n{out[-4000:]}\n"
                 f"{err[-8000:]}")
    if r.returncode != 0:
        sys.exit(f"{what}: exit {r.returncode}\n{r.stdout[-4000:]}\n{r.stderr[-8000:]}")
    return r


def fetched(commit, into):
    """gVisor at `commit`, fetched alone into `into`, unless it is there
    already."""
    marker = os.path.join(into, ".fwe-fetched")
    if os.path.exists(marker) and open(marker).read().strip() == commit:
        return into
    rootfs.removed(into)
    os.makedirs(into)
    for cmd in (["git", "init", "-q"], ["git", "remote", "add", "origin", URL],
                ["git", "fetch", "-q", "--depth", "1", "origin", commit],
                ["git", "checkout", "-q", "FETCH_HEAD"]):
        step(cmd, " ".join(cmd[:3]), cwd=into)
    open(os.path.join(into, ".fwe-fetched"), "w").write(commit + "\n")
    return into


def in_root(fwe, root, prog, args):
    """The command that runs `prog` (its path in Alpine root `root`) with
    `args` there: under fwe, or (`fwe` None) natively by `chroot`, as root
    in a privileged container (tools/in-container.sh) with the root at its
    own path, its `/dev` and a `/proc` mounted in it in the container's
    mount namespace, so nothing stays mounted."""
    if fwe is None:
        inner = " ".join(shlex.quote(a) for a in ["chroot", root] + ENV + [prog] + args)
        mounts = (f"mount --rbind /dev {shlex.quote(root)}/dev && "
                  f"mount -t proc proc {shlex.quote(root)}/proc && exec {inner}")
        return [IN_CONTAINER, "-v", root, "--", "sh", "-c", mounts]
    return ENV + [fwe, "--root", root, os.path.join(root, prog.lstrip("/"))] + args


def sidecars(fwe, cache, roots, master, out):
    """The C sidecars into `out`, by Alpine's clang in its root."""
    cc = rootfs.alpine_root("gvisor-cc", cache, roots)
    tmp = os.path.join(cc, "tmp/gv")
    os.makedirs(tmp, exist_ok=True)
    for name, d in SIDECARS:
        sources = sorted(f for f in os.listdir(os.path.join(master, d)) if f.endswith(".c"))
        if len(sources) != 1:
            sys.exit(f"{d}: one C source expected, found {sources}")
        shutil.copy(os.path.join(master, d, sources[0]), os.path.join(tmp, sources[0]))
        # gVisor's flags (runsc/*/BUILD), as a static PIE: freestanding,
        # its own `_start`, so nothing applies relocations. fd-parking's
        # `parking_name`, defined in assembly, is reached directly, not
        # through a GOT entry that would need one.
        step(in_root(fwe, cc, "/usr/bin/clang", [
            "-Os", "-ffreestanding", "-fno-sanitize=all", "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-fPIE",
            "-fdirect-access-external-data", "-static-pie", "-nostdlib", "-nostartfiles",
            "-Wl,--build-id=none", "-Wl,--gc-sections", "-Wl,-s",
            "-o", f"/tmp/gv/{name}", f"/tmp/gv/{sources[0]}"]), f"cc {name}")
        relocs = step(in_root(fwe, cc, "/usr/bin/readelf", ["-r", f"/tmp/gv/{name}"]),
                      f"readelf {name}").stdout
        if "There are no relocations" not in relocs:
            sys.exit(f"{name} needs relocations, which nothing applies:\n{relocs}")
        shutil.copy(os.path.join(tmp, name), os.path.join(out, "gvisor-bin", name))


def stub_filters(fwe, cache, roots, master, go_tree, goenv, pie):
    """systrap's stub filters for arm64, by gVisor's generator in an Alpine
    root, into the `go` tree."""
    gen_dir = os.path.join(go_tree, "fwe-precompile")
    os.makedirs(gen_dir, exist_ok=True)
    lib = os.path.join(master, "pkg/seccomp/precompiledseccomp")
    lines = []
    for line in open(os.path.join(lib, "precompile_gen.go")).read().splitlines():
        # What Bazel's rule puts in place of these.
        if "REPLACED_IMPORT_THIS_IS_A_LOAD_BEARING_COMMENT" in line:
            line = '\trules "gvisor.dev/gvisor/pkg/sentry/platform/systrap/stubfilter"'
        elif "PROGRAMS_FUNC_THIS_IS_A_LOAD_BEARING_COMMENT" in line:
            line = "var loadProgramsFn = rules.PrecompiledPrograms"
        elif "go:embed precompiled_lib.tmpl.go" in line:
            line = "//go:embed precompiled_lib.tmpl"
        lines.append(line)
    open(os.path.join(gen_dir, "main.go"), "w").write("\n".join(lines) + "\n")
    shutil.copy(os.path.join(lib, "precompiled_lib.tmpl.go"),
                os.path.join(gen_dir, "precompiled_lib.tmpl"))
    root = rootfs.alpine_root("crun", cache, roots)
    gen = os.path.join(root, "tmp/gen")
    os.makedirs(gen, exist_ok=True)
    step(["go", "build"] + pie + ["-o", os.path.join(gen, "precompile"), "./fwe-precompile"],
         "go build the stub filters' generator", cwd=go_tree, env=goenv)
    step(in_root(fwe, root, "/tmp/gen/precompile",
                 ["--package=systrap", "--out=/tmp/gen/stubfilter_precompiled.go"]),
         "generate the stub filters")
    made = os.path.join(gen, "stubfilter_precompiled.go")
    if os.path.getsize(made) == 0:
        sys.exit("the stub filters' generator wrote nothing")
    shutil.copy(made, os.path.join(go_tree, "pkg/sentry/platform/systrap/stubfilter_precompiled.go"))
    shutil.rmtree(gen_dir)


def patch_tests(fwe, cache, roots, go_tree, goenv, pie):
    """Run the patch's own tests (gVisor's `go` branch carries none)."""
    root = rootfs.alpine_root("crun", cache, roots)
    tests = os.path.join(root, "tmp/gvtests")
    os.makedirs(tests, exist_ok=True)
    for name, pkg, test in (("mm", "./pkg/sentry/mm", "TestPlacementAvoidsHostKept"),
                            ("systrap", "./pkg/sentry/platform/systrap",
                             "TestChildProcDirHostKept")):
        step(["go", "test", "-c"] + pie + ["-o", os.path.join(tests, f"{name}.test"), pkg],
             f"go test -c {pkg}", cwd=go_tree, env=goenv)
        r = step(in_root(fwe, root, f"/tmp/gvtests/{name}.test", ["-test.run", "HostKept",
                                                                   "-test.v"]),
                 f"the patch's tests of {pkg}")
        print(r.stdout[-2000:], flush=True)
        if f"--- PASS: {test}" not in r.stdout:
            sys.exit(f"the patch's tests of {pkg} did not run:\n{r.stdout[-4000:]}")
    shutil.rmtree(tests)


def licenses(go_tree, goenv, out, asahi):
    """Into `out`: the license files of every module built into runsc and
    the Sentry (gVisor's among them, which covers the sidecars too) and of
    Go, whose runtime is in both, under `licenses/`; a `NOTICE` of what
    was built from what, and with the port, its patch, as Apache 2.0's
    section 4 asks of a changed work."""
    listed = step(["go", "list", "-deps", "-f", "{{with .Module}}{{.Path}}\t{{.Dir}}{{end}}",
                   "./runsc", "./runsc/cmd/sentry"], "list the modules built in",
                  cwd=go_tree, env=goenv).stdout
    modules = {}
    for line in listed.splitlines():
        if "\t" in line:
            path, d = line.split("\t", 1)
            modules[path] = d
    goroot = step(["go", "env", "GOROOT"], "go env GOROOT", env=goenv).stdout.strip()
    modules["go"] = goroot
    for path, d in sorted(modules.items()):
        found = [f for f in sorted(os.listdir(d))
                 if f.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "PATENTS"))]
        if not found:
            sys.exit(f"{path}: no license file in {d}")
        into = os.path.join(out, "licenses", path)
        os.makedirs(into, exist_ok=True)
        for f in found:
            shutil.copy(os.path.join(d, f), os.path.join(into, f))
    notice = [
        "gVisor (https://github.com/google/gvisor), Copyright The gVisor Authors,",
        "under the Apache License 2.0 (licenses/gvisor.dev/gvisor/LICENSE).",
        f"runsc and the Sentry: built from its `go` branch at {GO_COMMIT}, with",
        "its stub filters for arm64 made by its own generator;",
        f"the sidecars in gvisor-bin: built from `master` at {MASTER_COMMIT}.",
    ]
    if asahi:
        shutil.copy(PATCH, os.path.join(out, "asahi-16k.patch"))
        notice += ["",
                   "Modified: runsc and the Sentry are built from the sources changed by",
                   "asahi-16k.patch (here), fwe's port of gVisor to Linux on 16 KiB pages."]
    else:
        notice += ["", "Unmodified."]
    notice += ["", "The licenses of the Go modules built in, and of Go, are in licenses/."]
    with open(os.path.join(out, "NOTICE"), "w") as f:
        f.write("\n".join(notice) + "\n")


def main():
    flags = {"--asahi-16k", "--patch-tests"}
    args = [a for a in sys.argv[1:] if a not in flags]
    asahi = "--asahi-16k" in sys.argv[1:]
    tests_only = "--patch-tests" in sys.argv[1:]
    if len(args) != (4 if tests_only else 5) or (tests_only and args[0] == "--chroot"):
        sys.exit(__doc__)
    fwe = None if args[0] == "--chroot" else os.path.abspath(args[0])
    cache, roots, work = (os.path.abspath(a) for a in args[1:4])
    # The `go` tree is changed (patched, filters made): fetched afresh.
    go_tree = os.path.join(work, "go")
    rootfs.removed(go_tree)
    fetched(GO_COMMIT, go_tree)
    if asahi or tests_only:
        step(["git", "apply", PATCH], "apply asahi-16k.patch", cwd=go_tree)
    goenv = dict(os.environ, GOOS="linux", GOARCH="arm64", CGO_ENABLED="0")
    # Natively on Linux, static, as gVisor releases it.
    pie = ["-buildmode=pie", "-ldflags=-I /lib/ld-musl-aarch64.so.1"] if fwe else []
    if tests_only:
        patch_tests(fwe, cache, roots, go_tree, goenv, pie)
        return
    out = os.path.abspath(args[4])
    master = fetched(MASTER_COMMIT, os.path.join(work, "master"))
    rootfs.removed(out)
    os.makedirs(os.path.join(out, "gvisor-bin"))
    if asahi:
        patch_tests(fwe, cache, roots, go_tree, goenv, pie)
    stub_filters(fwe, cache, roots, master, go_tree, goenv, pie)
    for what, pkg in (("runsc", "./runsc"), ("gvisor-bin/gvisor_sentry", "./runsc/cmd/sentry")):
        step(["go", "build"] + pie + ["-o", os.path.join(out, what), pkg], f"go build {what}",
             cwd=go_tree, env=goenv)
    sidecars(fwe, cache, roots, master, out)
    licenses(go_tree, goenv, out, asahi)
    print(f"built: {sorted(os.listdir(out))} {sorted(os.listdir(os.path.join(out, 'gvisor-bin')))}")


if __name__ == "__main__":
    main()
