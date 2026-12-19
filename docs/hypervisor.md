# The hypervisor backend

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
when, and only when, they appear in all capitals, as shown here.

The rules the VM backend keeps and why, how to run it, how its code is
laid out, and how it is tested: on a [stand-in](#the-stand-in), on
[real hardware](#real-hardware-runs-and-the-flight-recorder) and in
[CI](#tests-and-ci). How the VM is used (vCPUs, fwe's exception vector,
the two stages of translation, system calls, timers, signals, memory,
fork and execve) is in
[linux-on-macos.md](linux-on-macos.md#how-the-vm-is-actually-used);
where the backend differs from Linux, in
[architecture.md](architecture.md#known-limitations).

## Summary

- **What runs in it:** a non-position-independent executable linked
  below 4 GiB that fwe cannot move; fwe picks this backend for it by
  itself. Debian's `python3.13` and GCC and Alpine's `sbcl` are linked at
  `0x400000`, static Go programs at `0x10000`. macOS reserves the low
  4 GiB of every arm64 process (`__PAGEZERO`, which Apple's loader does
  not let a program shrink on Apple Silicon); in the VM the guest has an
  address space of its own. Which programs can be moved instead is in
  [linux-on-macos.md](linux-on-macos.md#the-low-4-gib).
- **What the VM holds:** only the guest's CPU and memory, no Linux
  kernel. Every system call leaves the VM for the kernel crate the native
  backend uses, so a program in the VM has the same processes,
  namespaces, cgroups, mounts and files as a native one.
- **What it needs:** the `com.apple.security.hypervisor` entitlement (an
  ad-hoc signature carrying it is enough), no root. fwe loads the
  framework (`dlopen`, every entry point at once) only when a process
  first uses it.

## Never end a VM process abnormally

Misusing Hypervisor.framework can bring the whole Mac down, as a watchdog
reset or a kernel panic with no useful report. The suspects:

- a VM process that ends with its VM alive;
- several VM processes ending together;
- a VM that fails to map memory and is then destroyed;
- private memory mapped into two VMs at once.

The runtimes that run Linux programs this way without such trouble
(hyper-linux, elfuse, Carrick) all:

- map guest memory into the VM once;
- never change stage 2, or the host memory behind it, while the VM runs;
- give a fork child a copy rather than pages mapped into two VMs.

fwe does the same. The only memory it maps into several VMs at once is
shared memory: shared segments, and the slab of a group of processes
made with `CLONE_VM`, one named memory object every member maps. The
backend MUST keep these rules as it changes:

- **A plain `cargo test` MUST NOT start a VM.** The VM tests run on the
  [stand-in](#the-stand-in), and on the real framework only with
  `FWE_HV_TESTS=1`, which MUST be set only on a machine whose crash costs
  nothing.
- **Every way out MUST tear the VM down first:** `exit_group`, the last
  thread's `exit`, a fatal signal's default action, fwe's own fatal
  errors, faults and panics (a panic on any thread ends the whole
  process), a start that fails once the VM exists (a program it cannot
  place), and `execve`. Teardown stops every vCPU, has each thread
  destroy its own (the framework requires that), and destroys the VM
  only once every other vCPU is gone, however long that takes. A thread
  takes its vCPU's slot before `hv_vcpu_create`, so teardown waits for a
  vCPU being made too, and takes the wake from before then, so one that
  waits for the kernel lock teardown holds gives its vCPU up all the same;
  the stop and the wake are sent again until none is left.
- **Signals whose default action terminates are caught**, so the process
  dies through teardown. `SIGKILL` cannot be caught, so a guest's
  `SIGKILL` to an fwe process (by `kill` or `tgkill`, to a process, a
  group or everyone) is sent as `SIGINFO`, which has no Linux
  counterpart: a VM process takes it as the guest's `SIGKILL`, tears
  down, then dies of `SIGKILL`, so its parent sees Linux's status. Only a
  `SIGKILL` from outside fwe cannot be intercepted.
- **A VM process MUST NOT fork on the host.** A fork child cannot use the
  parent's VM (`hv_vm_destroy` fails with `HV_NO_DEVICE`, `hv_vm_create`
  with `HV_BUSY`), so it would die with an inherited VM.
  `fwe_kernel::fork_locked` refuses once a VM exists; a fork child that
  fails to set up tears down any VM it made before it exits.
- **Host memory behind the VM MUST NOT be replaced.** Private memory
  stays in the slab: `munmap`, `mremap`, a `MAP_FIXED` mapping over
  existing memory and `MADV_DONTNEED` edit stage 1 and zero slab memory,
  reused only after a TLB flush. Zeros are written only over host pages
  that ever held data (the host's page dispositions tell), so a range
  reserved and mapped over (gigabytes, by Wine) takes no memory. A shared
  segment leaves the VM before its host mapping goes.
- **A group's change MUST be settled in every member before it
  returns.** Each member's VM has TLBs of its own, which another member's
  flush does not reach:
  - the maker and every member stop each vCPU once and have it flush
    before it runs guest code again (`vm::settle`); memory or tables a
    change freed are reused only after that;
  - a member that cannot make a change its own stops its vCPUs for good
    and is killed before it answers (`backend::killed_by_group`), so no
    vCPU runs on through what the change took away; one that is ending
    stops its vCPUs before it answers;
  - a member leaves the group only with its vCPUs stopped for good
    (`backend::stop_guest`, whose token `group::leave` takes).
- **The VM MUST NOT be destroyed while a call on it is under way.**
  - `hv_vm_map` and `hv_vm_unmap` while the VM runs, from any thread (a
    member's helper among them), go through `backend::vm_call`, which
    counts them and refuses once the process is ending; teardown waits
    for the count.
  - A segment whose `hv_vm_unmap` was refused keeps its host memory until
    the process ends: memory behind stage 2 is never freed while mapped.
  - One thread tears down; another that ends the process meanwhile gives
    up its vCPU and waits.
- **A vCPU MUST NOT be destroyed under a call on it.** At the end each
  thread destroys its own vCPU, from the wake signal's handler if it is
  blocked elsewhere, but never in the middle of a framework call on it
  (it does so as the call returns), and no call follows; a vCPU being
  destroyed is first taken out of other threads' `hv_vcpus_exit`.
- **The VM tests MUST run one at a time**, never several in parallel. A
  `fork` test has the parent's and the child's VM processes alive
  together, as any forking program does; each ends through teardown.
  Each VM test's processes form a process group:
  - a timeout sends it `SIGTERM` (caught, so every VM is torn down), and
    `SIGKILL` only to a test's first process still alive 5 s later;
  - a process outliving its test gets `SIGTERM` and fails the test.
- **A VM MUST NOT run alongside another hypervisor client.** The VM tests
  skip while one runs (`krunkit`, `vfkit`, QEMU, Lima, UTM, VirtualBox,
  Parallels, Virtualization.framework VMs); for Podman, `podman machine
  stop` stops it. The same rule holds for a VM program run by hand.

## Running it (Apple Silicon, no root)

On a machine meant for it (see the rules above), build fwe, sign it with
the entitlement, and run a low-linked program as any other:

```sh
cargo build --release -p fwe
codesign --sign - --entitlements hypervisor.entitlements --force target/release/fwe
target/release/fwe ./program-linked-low
```

- `hypervisor.entitlements` also holds what fwe needs the hardened
  runtime of a notarized release to allow: executable memory it maps
  itself (guest code), and loading libraries signed by someone else (the
  stand-in's Unicorn, the Mac's Vulkan driver). A release and the
  Homebrew formula sign with it.
- Without the entitlement, or on a host without hypervisor support
  (where `sysctl kern.hv_support` is not `1`), fwe explains that the
  program needs the hypervisor backend and exits with status 126.
- `fwe --vm program` runs any program in the VM, position-independent or
  not, and every program it starts; Wine needs it for its 4 KiB pages.
- `fwe --hv-spike` runs a tiny guest in a VM to check the hypervisor
  works: it prints `hv: hello from the guest` and reports exit status 42.

## How it works

The code is in `crates/native/src/hv/`. One requirement shapes it: the
framework MUST NOT see host memory change behind the VM, and a VM MUST
NOT outlive its process. So the VM's memory is mapped once, and then
only the guest's own page tables change. A VM process's life:

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
flowchart TD
    start["low-linked program,<br/>or any under --vm"] --> make["VM made: slab and<br/>fwe's region mapped once;<br/>stage 2 fixed"]
    make --> first["first vCPU created,<br/>program loaded"]
    first --> loop["each guest thread runs<br/>its vCPU in the run loop"]
    loop -- clone --> thr["new host thread<br/>creates its own vCPU"] --> loop
    loop -- "fork, vfork" --> child["fresh fwe --hv-fork-child<br/>builds its own VM"]
    loop -- "a way out" --> td["teardown: vCPUs stopped,<br/>each thread destroys<br/>its own, hv_vm_destroy"]
    td --> gone["process ends with the<br/>guest's status, or<br/>re-executes fwe"]
```

A way out is `exit_group`, the last thread's `exit`, a fatal or caught
signal, an fwe error or panic, or `execve` (which re-executes fwe).
Teardown stops the vCPUs with `hv_vcpus_exit`.

- **The VM** (`vm.rs`): stage 2 is set up once, when the VM is made: the
  slab (`window.rs`, all private guest memory, mapped whole) and fwe's
  region (the page-table pool and a code page). Only shared segments add
  and remove mappings of their own. The
  framework keeps the host pages it found when a range was mapped, so the
  host memory behind stage 2 MUST NOT change either: the slab and fwe's
  region are each a memory object of their own (a Mach memory entry),
  which a copy of their pages leaves in place, where private anonymous
  memory would get a new object at its next write after one.
- **Stage 1** (`crates/addrspace/src/pagetables.rs`): 4 KiB pages in a
  40-bit space, each with its EL0 permissions and BTI guard, written with
  single 64-bit stores, a new table filled before it is linked in.
  - The tables keep fwe's code page (the top page, its exception vectors)
    and their own pool apart from the guest's: a map is refused past the
    guest's last page or past its IPAs (`Bounds`), and an unmap stops
    before the code page, wherever the guest's range goes. The Lean proofs
    of `verify/lean/Fwe/Addrspace/PageTables.lean` show it for any pool
    that keeps the pool's laws (`PoolModel.lean` builds one, and the VM's
    pool is tested against them): every table a walk reaches is the
    pool's, the code page stays mapped as fwe's code, out of EL0's reach,
    no guest page maps an IPA past the guest's, and a map gives each page
    of its range its IPA and permissions and changes no page outside it.
    That a table is inside the pool is the tables' own check of each one
    the pool hands out, not a law of the pool: a pool that breaks its
    range makes the call panic, never a table outside it linked.
  - Taking access away bumps a generation; a vCPU resuming after that
    goes through the TLB stub on the code page (`tlbi vmalle1is; dsb ish;
    isb; eret`, at EL1). Memory or tables given back are reused only after
    a flush covering the edit that freed them.
  - A page that would lead a translation that might be cached elsewhere
    goes in only after such a flush (break-before-make); an access
    meanwhile faults and is retried.
  - A permission fault the tables do not give (a TLB keeping old
    permissions after `mprotect` widened them) gets one flush and a
    retry.
- **Memory** (`mem.rs`): the kernel's memory calls go to the backend
  (`Platform::memory`), which keeps the guest's mappings
  (`crates/kernel/src/vmas.rs`) and edits stage 1.
  - A `MAP_FIXED` mapping over slab memory at its own address keeps
    using that memory, zeroed, so translated ranges stay rare.
  - A hint whose range is free is taken as a fixed mapping, as Linux
    takes it, where the result can read as one with the translated
    ranges beside it: a mapping that continues a translated range (or
    that one continues) gets its memory right beside the other's, and the
    two become one, so a buffer across them is one host buffer. Where
    that memory is taken, the mapping goes where the VM places mappings,
    as a hint allows, and a read or write across it is cut at its edge (a
    shorter count).
  - The framework maps only host memory that is writable, which a shared
    mapping of a file opened read-only is not. Such a segment is made of
    the same file opened again for writing (checked to be the same file;
    an `mprotect` asking to write fails with `EACCES`), or, for a file the
    user cannot write, of a private copy.
- **Pointer authentication and BTI**, where the vCPUs' ID registers offer
  them ([linux-on-macos.md](linux-on-macos.md#cache-maintenance-pac-and-bti)).
- **Signals:** `hv_vcpus_exit` stops the vCPU and the run loop delivers
  the signal; the framework's own threads block every guest signal
  ([Signals into a running vCPU](linux-on-macos.md#signals-into-a-running-vcpu)).
- **Threads:** each guest thread has its own vCPU, created on it
  ([Threads](linux-on-macos.md#threads)).
- **`execve` and `fork`:** `execve` always re-executes fwe; `fork` starts
  a fresh `fwe --hv-fork-child` (`fork.rs`), never a host fork
  ([fork](linux-on-macos.md#fork)).

### The run loop

Each vCPU thread runs its vCPU until it exits, acts on why, and runs it
again. Every exception the guest takes at EL0 enters fwe's vector, which
runs `hvc #2` (not `hvc #0`, which the framework might take for a
firmware call), so the vCPU exits and the backend reads `ESR_EL1`. A few
things exit the vCPU directly, and a signal for the guest exits it as
*canceled*:

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
flowchart TD
    run["hv_vcpu_run"] --> why{"exit reason"}
    why -- "HVC64 from<br/>fwe's vector" --> esr{"ESR_EL1 class"}
    esr -- "SVC64" --> sys["kernel crate<br/>system call"]
    esr -- "BRK64" --> trap["SIGTRAP"]
    esr -- "PC or SP<br/>alignment" --> bus["SIGBUS"]
    esr -- "data or<br/>instruction abort" --> abort{"page not there yet,<br/>or stale TLB?"}
    abort -- yes --> retry["fetch or map the page,<br/>or flush; retry"]
    abort -- no --> segv["SIGSEGV"]
    esr -- "BTI, unknown,<br/>other" --> ill["SIGILL"]
    why -- "stage-2 abort" --> segv
    why -- "wfi, wfe" --> next["step past it"]
    why -- "trapped system<br/>register" --> sr{"CNTPCT_EL0 read?"}
    sr -- yes --> cnt["emulate from the<br/>virtual counter"]
    sr -- no --> ill
    why -- "anything else" --> fatal["fwe's fatal error,<br/>VM torn down"]
    why -- "canceled" --> sig["deliver pending<br/>signals"]
    why -- "virtual timer" --> run
    sys --> deliver["deliver any<br/>deliverable signal"]
    trap --> deliver
    bus --> deliver
    segv --> deliver
    ill --> deliver
    retry --> deliver
    next --> deliver
    cnt --> deliver
    sig --> deliver
    deliver --> run
```

- A vCPU owed a flush runs the TLB stub first.
- A page not there yet is one a `vfork` child has not fetched, or one
  held back for break-before-make; a stale TLB faults on a permission
  the tables give (old permissions kept after `mprotect` widened them).
- A canceled exit is one `hv_vcpus_exit` caused.

## The stand-in

The real framework is unavailable in hosted CI and MUST NOT be used on a
development Mac, so the backend also runs on a software imitation:
`fwe --hv-standin` sends every framework call
(`crates/native/src/hv/standin.rs`) to Unicorn, QEMU's CPU emulator as a
library (`brew install unicorn`), loaded only in this mode. It creates no
VM, so it is safe on any Mac and runs in hosted CI; the flag is passed on
to every fwe a guest's `execve`, `fork` or `vfork` starts.

What it models:

- one VM per process and one vCPU per thread;
- stage 2 as exactly the memory mapped with `hv_vm_map`, with its flags;
- stage 1 as fwe's own tables, walked as the hardware walks them, cached
  until fwe's TLB stub runs (the only code allowed at EL1);
- exceptions at EL0 through the vector to `hvc #2` with `ESR_EL1` and the
  other EL1 registers set; direct exits for stage-2 aborts, `wfi`/`wfe`
  and the physical counter;
- `hv_vcpus_exit` from any thread or signal handler;
- pointer authentication with fwe's keys (run Non-secure, as a VM runs);
- BTI landing pads on guarded pages, checked by the stand-in itself (its
  TLB hook cannot mark a page guarded for QEMU, and QEMU sets `BTYPE` as
  for an unguarded source page, so a `br` through a register other than
  x16 or x17 also accepts `bti c` or `paciasp`).

How it runs vCPUs:

- **One vCPU emulates at a time**, handed on at the next block when
  another waits, and each Unicorn engine is driven only by its own
  thread: Unicorn's API, `uc_emu_stop` included, races with an engine
  running on another thread (its JIT write-protection bookkeeping is
  unsynchronised on Apple Silicon).
- **No lock a hook takes is held across Unicorn's memory calls**, since
  Unicorn runs hooks inside them.
- **fwe's own atomic operations on guest memory** (a futex's
  compare-and-swap) take a turn too: Unicorn's compare-and-swap is a load
  and then a store, and a host one between them would be lost (two
  threads would hold one lock).
- **Emulation is several times slower** than the CPU, so stand-in tests
  get a longer time limit.

The stand-in also checks the rules the backend MUST keep, printing a line
with `fwe hv stand-in: VIOLATION:`, on which the tests fail:

- a vCPU used from a thread other than its own, a VM destroyed with vCPUs
  alive, a vCPU run before its translation regime is set (40 bits, 4 KiB
  granule) or at EL1 anywhere but the TLB stub;
- a vector entry that is not `hvc #2`;
- a change to the stage 2 the VM ran with (anything but shared segments);
- host memory behind stage 2 replaced while mapped, checked now and then;
- private memory behind stage 2 (any outside the segments' window of
  guest-physical space) that is anonymous and shared with another process,
  but for a group's slab, the one memory object its members map;
- through a watcher process started with the VM, a process that ends or
  execs with its VM alive.

A refused `hv_vm_map` is reported and fails as the framework fails it:
misaligned (16 KiB), overlapping, or over host memory that is unmapped or
could never be readable and writable. That last rule is inferred from the
framework's behaviour and checked against it on real hardware (below).
The stand-in's unit test breaks each rule on purpose.
`FWE_STANDIN_DEBUG=1` reports each exception and exit it models.

A stand-in proves nothing about the real framework: its rules are what
fwe has seen the framework do, and the kernel crashes the backend might
cause cannot happen in it. So VM changes MUST also be run on real
hardware.

- **Not modelled:** the virtual timer, the fault address of an alignment
  fault outside the exclusive and atomic instructions, stack-pointer
  alignment checks, and code one vCPU writes for another without a
  mapping change.
- **Not modelled across a group:** each member's engine is its own, in
  its own process, and the turns that make a compare-and-swap atomic are
  taken within a process. So an atomic operation of one member's and
  another's on the same word can interleave (a lock two members take at
  once can be held by both), and code one member writes for another runs
  from the other's old translation until fwe flushes it there. A group's
  tests on the stand-in prove its memory and records alike, not its
  atomics.
- **To confirm on real hardware:** the 4 KiB stage-1 granule on every
  M-series chip, PAC and BTI as the vCPUs' ID registers offer them, and
  how the framework treats cache maintenance and `dc zva` at EL0
  (hyper-linux reports traps: `HCR_EL2.TPU`, `TDZ`).

## Real-hardware runs and the flight recorder

Real runs MUST happen on a machine whose crash costs nothing (the
self-hosted runner of the `hypervisor` job, such as a rented bare-metal
Mac), and MUST be instrumented. A crash leaves no stackshot and loses
the last seconds of the system log, so fwe keeps the evidence itself:

- **The flight recorder** (`--hv-record DEST` or `FWE_HV_RECORD=DEST`;
  `crates/native/src/hv/record.rs`) writes a line:
  - before and after every framework call that changes a VM
    (`hv_vm_create`, `hv_vm_map`, `hv_vm_unmap`, `hv_vcpu_create`,
    `hv_vcpu_destroy`, `hv_vm_destroy`), with its arguments and result;
  - at each process's start, `execve`, fork children and end;
  - every half second, a heartbeat with the count of `hv_vcpu_run` calls.

  Each line is written synchronously: to `file:PATH` with `F_FULLFSYNC`
  (a vCPU's destruction and a fatal error are synced by the VM's
  destruction that follows), and/or to `udp:HOST:PORT` as a datagram,
  which a reset cannot take back (`tools/hv-record-listen.py PORT`
  collects them). The setting reaches every fwe a guest starts. A call
  begun and never ended names what was running when the machine went
  down.
- **The `hypervisor` job** records every run to a file outside its
  workspace (and to `FWE_HV_RECORD_UDP` if set), marks the record
  finished at the end, and at its start reports any earlier record that
  never finished, with its last lines, the boot time and panic reports.
  The record is kept as a job artifact.
- **The stand-in's inferred rules are checked**: the job runs
  `fwe --probe hv-map-rules` on the framework and on the stand-in and
  fails if they differ.

## Tests and CI

The end-to-end tests named `hv_*` run programs in the VM backend
(low-linked ones, and others under `--vm`):

- By default they run on the stand-in with the unsigned `fwe`, which
  cannot create a real VM even by mistake (the tests check it carries no
  entitlement).
- With `FWE_HV_TESTS=1` they sign a copy of `fwe` with the entitlement
  and use the real framework, one test at a time.
- Where neither can run (no Unicorn, no hypervisor), they report the skip
  and pass.

GitHub's hosted macOS runners are VMs without nested virtualization, so
the framework is unavailable there: `macos-15` has no `kern.hv_support`
OID, `macos-26` reports `0`, and on both `hv_vm_create` returns
`0xfae9400f` (`HV_UNSUPPORTED`), even when correctly signed. The `macos`
jobs report it in an informational step. Hosted CI runs the backend's
tests on the stand-in; the real framework runs only on a **self-hosted
Apple Silicon runner**, in the `hypervisor` job.

### Registering the self-hosted runner (one time)

1. On a bare-metal Apple Silicon Mac whose crash costs nothing (a rented
   cloud Mac; it MUST NOT be the development Mac), confirm `sysctl
   kern.hv_support` is `1`.
2. Register it: `Settings → Actions → Runners → New self-hosted runner`,
   macOS/ARM64, and follow the `./config.sh` / `./run.sh` steps. GitHub
   labels it `self-hosted`, `macOS`, `ARM64`.
3. Install for the runner user: a Rust toolchain (`rustup`), the Xcode
   command line tools (`clang`) and Unicorn (`brew install unicorn`, for
   the probe comparison). The runner service's `PATH` MUST include
   `/opt/homebrew/bin`, which it does not by default.
4. Set the repository variable `FWE_HV_SELF_HOSTED` to `true`
   (`Settings → Secrets and variables → Actions → Variables`). Without
   it the job is skipped, so it never blocks PRs; with it the job runs
   the `hv_` tests with `FWE_HV_TESTS=1` and `fwe --hv-spike` on every
   push, and builds upstream gVisor's runsc for its test in the VM
   (`tools/gvisor/build.py`, with Go from `actions/setup-go`, cached).
5. To stream the record off the machine as well, run
   `tools/hv-record-listen.py PORT` elsewhere and set the repository
   variable `FWE_HV_RECORD_UDP` to `udp:HOST:PORT`.
