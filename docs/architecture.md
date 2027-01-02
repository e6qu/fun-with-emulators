# Architecture

How each part of fwe works: the crates, a system call's path, the native
backend, the kernel crate area by area, and the
[known limitations](#known-limitations). Elsewhere:

- What each Linux primitive becomes on macOS, and how host events reach
  the guest: [linux-on-macos.md](linux-on-macos.md).
- The hypervisor backend's rules, testing and operation:
  [hypervisor.md](hypervisor.md).
- Code made at run time: [jit.md](jit.md).

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
when, and only when, they appear in all capitals, as shown here.

## Components

fwe is a Linux kernel written as an ordinary macOS program. Each guest
process is one `fwe` process holding:

- the guest's code and memory;
- a *backend*, which runs the guest's code and catches its system calls:
  the native backend runs it inside the fwe process (a few instructions
  rewritten, code made at run time translated), the hypervisor backend in
  a small VM;
- the *kernel crate*, which carries out each call with macOS system calls
  and keeps the Linux state macOS has no place for. Both backends use it.

fwe is a Cargo workspace of five crates:

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
flowchart TD
    fwe["crates/fwe:<br/>the fwe command,<br/>end-to-end tests"]
    subgraph native["crates/native"]
        nb["native backend"]
        hv["hv: hypervisor backend<br/>and its software stand-in"]
    end
    kernel["crates/kernel:<br/>Linux system calls on the host,<br/>behind the Platform trait"]
    elf["crates/elf: ELF parsing,<br/>load planning, unwind tables"]
    abi["crates/abi: Linux arm64<br/>numbers and layouts"]
    fwe --> nb
    fwe --> hv
    nb --> kernel
    hv --> kernel
    nb --> elf
    hv --> elf
    kernel --> elf
    kernel --> abi
    nb --> abi
```

- **The kernel crate** does not depend on how guest code runs. A backend
  traps a guest system call, calls `Kernel::run_syscall` with the guest's
  registers, and serves the kernel through `fwe_kernel::Platform`:
  preparing code for execution, ending a thread or the process, setting
  how the host treats a signal and, for the VM, carrying out memory calls
  (`Platform::memory`).
- **The backends:** the native one (`crates/native`: loader, prepare,
  rewrite, jit, gate, trap, threads, process, small for 4 KiB pages, and
  others) runs guest code in-process; `hv` runs the guest at EL0 in a
  Hypervisor.framework VM. Which programs each runs, and why:
  [linux-on-macos.md](linux-on-macos.md#which-binaries-run-where-and-why).
- **Hosts:** the kernel, ELF and ABI crates build on any Unix (`libc`
  supplies host values; on Linux most translations are the identity), and
  CI runs their unit tests on Linux too. The backends, and so `fwe`, run
  only on macOS on Apple Silicon.
- **Translation:** Linux values (errno, flags, clock ids, signals,
  rlimits, ioctls) map to host values in `crates/kernel/src/host.rs`;
  `crates/abi` holds the Linux side, partly generated from the UAPI
  headers by `tools/gen-abi.py`. A host errno is a `host::HostErrno`: it
  reaches the guest only through `.linux()` and compares only with a host
  constant (`.is(libc::E…)`), so a host number is never returned as
  Linux's.

### Userlands and root filesystems

What a userland is and how a session in one starts (its program, its
environment, `fwe.toml`'s keys) is in the
[user guide](user-guide.md#a-linux-userland). The code:

- **`crates/fwe/src/userland.rs`** reads `fwe.toml` (a subset of TOML fwe
  parses itself), builds the session's environment afresh and keeps
  fwe's records in `state/` and its logs in `logs/`. `--root DIR` is the
  bare form: `DIR` is the root, the program a path on the Mac, the
  environment fwe's.
- **`fwe --pull IMAGE DIR`** (`crates/fwe/src/pull.rs`) fetches the
  image's linux/arm64 variant with `curl` (an anonymous token where the
  registry asks), checks each layer's SHA-256 digest and unpacks the
  layers in order with the host's `tar`, applying whiteouts.
- **What an unprivileged unpacking loses** is read from the layers'
  headers (`crates/fwe/src/tarlist.rs`) and kept as fwe keeps it for the
  guest: owners other than root in `org.fwe.owner`, set-ID bits and modes
  that deny the owner in `org.fwe.mode`. Every file gets the user's
  group, which the guest sees as root's.
- **The image record** is `state/image` (the image's name and its layers'
  digests); a root that carries the record as its `org.fwe.image`
  attribute has it moved there. An update with the same layers changes
  nothing; otherwise the new image is made beside the root and put in its
  place.
- **Layers** are kept by digest in `~/Library/Caches/fwe/layers`, so an
  update downloads only new ones; a layer goes once no userland's record
  names it.

### Programs in gVisor

`--gvisor`, `--runsc` and `--runsc-patched` (`crates/fwe/src/gvisor.rs`)
run `runsc do` with the program; which build each backend runs and where
it comes from is in the [user guide](user-guide.md#programs-in-gvisor).
The archive is fetched with `curl`, its SHA-256 checked against the
release's list, unpacked into the user's cache and put in place whole.

The guest sees the build read-only at `/.fwe-gvisor`
(`Options::bind_read_only`, `Fs::bind_host_read_only`): a mount of the
host directory in a copy of the rootfs's mount namespace, so other runs
on the same root do not see it. The point is a name in `/`, which needs
no directory in the root: a path crosses into a mount by its name. A
point below a directory the root lacks is refused, as Linux's `mount`
refuses it, so each name on the way is one a walk finds (runsc resolves
its own path name by name to find its Sentry beside it).

## System calls

A backend catches the guest's `svc` (the native backend's gate or trap
handler, or the VM's run loop), reads the number and arguments from the
guest's registers and hands them to the kernel crate
([linux-on-macos.md](linux-on-macos.md#system-call-entry)). Seccomp
filters see the call first. The call then runs on one of four paths:

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
flowchart TD
    svc["guest svc"] --> catch["backend: native gate<br/>or trap handler, VM run loop"]
    catch --> sec["seccomp filters"]
    sec --> own{"clone, execve<br/>or exit?"}
    own -->|yes| backend["the backend's own path"]
    own -->|no| blk{"can it block?"}
    blk -->|yes| free["without the kernel lock:<br/>blocking_syscall, IPC waits"]
    blk -->|no| shr{"reads kernel state only,<br/>or changes only the<br/>calling thread's?"}
    shr -->|yes| shared["Kernel::dispatch_shared,<br/>lock's shared side"]
    shr -->|no| excl["Kernel::run_syscall,<br/>lock held alone"]
    backend --> done
    free --> done
    shared --> done
    excl --> done["result in x0, pc advanced,<br/>a ready signal delivered"]
    done --> guest["guest resumes, every other<br/>register preserved"]
```

**The kernel lock** (`crates/kernel/src/klock.rs`) is a read-write lock
over the process's kernel state.

- **Shared side**, several threads at once: calls that only read the state
  (the ids, `uname`, the time, `getrandom`, `fstat`, `newfstatat`,
  `statx`, `faccessat`, `readlinkat`, `getcwd`, `lseek`) or change only
  the calling thread's (`rt_sigprocmask`, `sigaltstack`).
- **Held alone** by every other call, so a descriptor or mapping and fwe's
  record of it change together.
- **Readers write nothing other readers use:** a reader counts itself in
  one of 32 counters, each on its own cache line, and checks a flag only
  writers set. A writer sets the flag and waits for the counters to
  drain.
- **Order** (`crates/kernel/src/fairmutex.rs`, `verify/tla/WritersMutex.tla`):
  writers, and readers that find the flag set, take the writers' mutex.
  A running thread takes it when it finds it free; a thread that has
  waited 1 ms for it queues in turn, and the mutex is let go reserved for
  the first of those, which no other thread takes. A mutex handed to each
  waiter in turn would stay unheld, at every let-go, until the waiter woken
  runs, which on a busy machine takes up to a scheduling slice; one that
  always goes to whichever thread asks first could keep a thread out of
  every call while others made one exclusive call after another.

**Blocking calls run without the lock**, so a waiting thread never stalls
the thread meant to wake it: `futex`, the sleeps, `epoll_pwait`, `ppoll`,
`pselect6`, `rt_sigsuspend`, `rt_sigtimedwait`, `wait4`, `waitid`, the
blocking socket calls, `flock`, `F_SETLKW`/`F_OFD_SETLKW`, `read`/`write`
and their vectored and positioned forms, `sendfile`, `splice`, `tee`,
`vmsplice`, `copy_file_range`, FIFO opens (by any path: another user's
FIFO, from a directory descriptor, in an overlay), IPC waits, and the
write-backs, `sync`, `syncfs`, `fsync` and `fdatasync`, each of which
waits for the disk. They take the shared side to finish, unless a signal
is to be delivered.

**Signals during a call:** the thread's guest mask is in force on the
host while a call runs, so a signal the guest takes interrupts a blocking
host call. Whether the call then runs again or fails with `EINTR`:
[linux-on-macos.md](linux-on-macos.md#a-host-signal-reaching-a-guest-thread).
`ppoll`, `pselect6` and `epoll_pwait` run under their mask, as
`rt_sigsuspend` does.

**Unimplemented** calls fail with `ENOSYS` and are noted under
`--strace`.

### Guest memory access

A bad pointer argument MUST fail the call with `EFAULT`, not crash fwe.

- Every kernel access to guest memory goes through
  `crates/kernel/src/uaccess.rs` (typed values, strings, string arrays,
  byte ranges). The copies run in a small assembly routine; when one
  faults, the backend's fault handler resumes it at a recovery point
  (Linux's exception-table scheme) and the call fails with `EFAULT`.
- A pointer handed straight to a host call is checked by the host.
- The macOS C library functions that work in user space
  (`clock_gettime`, `gettimeofday`, `nanosleep`) write to fwe's memory and
  go through the checked copies.
- In the VM, every guest pointer is checked against the guest's mappings
  (`set_validator`) and translated (`g2h`, `host_arg`)
  ([linux-on-macos.md](linux-on-macos.md#pages-and-translation)).
- Natively with [4 KiB pages](#4-kib-pages), the kernel translates the
  pointer arguments of the calls it runs itself (`uaccess::args_for_host`,
  turned on by `translate_args`) with the VM's table of which arguments
  are pointers, and fails with `EFAULT` a buffer handed to the host whole
  that the guest could not access.

### Tracing

How to trace a program is in the
[user guide](user-guide.md#seeing-what-a-program-does). What each mode
records:

- **`--strace`** prints to standard error each call with its arguments
  (paths and names as strings) and result, and the backend's notes (what
  was loaded and prepared). `--strace=failures` prints only failing calls
  and the notes, cheap enough to keep a run's timing; `--strace=NAME,...`
  prints every call named, and with `failures` among them the failing
  calls too. A Unix socket's `sendmsg`, `recvmsg`, `sendto` and
  `recvfrom` name the socket's host identity and its peer's, and an
  `epoll_pwait` the events it returned. An `exit_group` with a status
  other than 0 is printed with where it was called from: `pc`, `lr` and
  the frame records' return addresses, each as a mapping and an offset.
- **Fault reports:** under any of them, a guest fault that ends its
  process is reported: where it was, the registers, the code there, and
  why no handler took it (the signal's action, whether the thread blocks
  it, its alternate stack). A fault in fwe's own code is reported traced
  or not: its signal, `pc`, address and syndrome, written without
  allocating.
- **`--strace-file=PATH`** appends the trace of every process of the run
  to `PATH`, each line naming its process, the time of day (UTC) and the
  guest thread (`t` and its id). A fault's report goes there as well as
  to standard error, which can lead nowhere (a sandbox stub's). Without
  `--strace` it holds fwe's notes only, among them a file's times around
  each read whose access time fwe keeps or sets, and at the close of one
  opened with `O_NOATIME`.
- **`FWE_TIMING=1`** prints to standard error how long each phase of a
  start, an `execve`, a `fork` (parent and child) and a `wait` took, with
  the page faults each took; and as a process exits, its system calls by
  number with their time and longest call, the waits for the kernel lock
  (and how many went past the bound, to be taken in turn),
  the host signals it took, the traps by purpose, and the fault signals by
  what fwe made of each (an `x18` group run again, a first run of code, a
  fetch of translated code, a page copied, a stack grown, the guest's
  own) with their total and longest time.
- **`FWE_FORK_COPIES=1`**, with `FWE_TIMING=1`: as a fork child exits,
  the pages it copied or made since the fork (each a fault its fork costs
  beyond the host's): those of fwe's own data by offset in fwe's image,
  and the others counted by memory tag (`malloc`'s zones, stacks).
- **`FWE_PROFILE=<dir>`** has the process sample itself, with no
  privilege, about a thousand times a second: a thread of fwe's suspends
  each thread that ran since its last look for as long as it takes to
  read its registers and walk its frame records. The thread's user time
  since then goes to its program counter and that stack (to where it
  last ran user code, if it is in a host call), and its system time to
  the stack it entered the kernel from. The profile is written to
  `<dir>/<pid>-<start>.txt` every second and as the program ends or runs
  another. The benchmarks measure fwe's share of a computing program's
  CPU time by it.
- All are passed on across `execve` and `fork`. A failed code preparation
  is noted with its reason (no room for stubs, say), and the guest gets
  `ENOMEM`.

## Native backend

The native backend (`crates/native`) runs guest code in the fwe process:
the loader, the code preparation that rewrites guest instructions, the
system-call gate, the trap handlers that turn host signals into system
calls, signals and faults for the guest, and threads and `fork`.

### Loading

The loader (`crates/native/src/loader.rs`) reserves the image's span and,
for each `PT_LOAD` segment, either copies it in writable, rewrites its
code and sets the final protections, or maps its kept image
([Kept preparation and images](#kept-preparation-and-images)). A 16 KiB
host page shared by several segments gets the union of their protections.
The program's file is mapped private and read-only, not read
(`fs::ProgramBytes`), so a start from a kept image touches only its
headers; a file fwe keeps in memory (a tmpfs's, a memfd's) is read.

The layout:

- **A PIE** goes at `loader::PIE_BASE`, two thirds up the host's 47 bits
  as Linux places one, with free room below it for memory a program wants
  within a branch's reach of its code. Its dynamic linker goes where the
  host picks.
- **A static non-PIE program linked below 4 GiB** whose link kept its
  relocations is loaded 1 TiB higher (`loader::moved`).
- **Stub space** is reserved right after the image, within branch range,
  and the break after that (up to 1 GiB, halved while something is in the
  way), before the dynamic linker is placed. The break's place is held
  never accessible itself, its pages mapped over it as it grows: macOS
  keeps such a reservation as one region, and a fork copies nothing of it
  (one that could be made accessible is a region for each 128 MiB, and
  costs each fork in proportion to its size).
- **The main stack** is as large as the soft `RLIMIT_STACK` (128 KiB to
  4 GiB), with a guard page, and ends at `loader::STACK_TOP`, near the top
  of the host's 47 bits, above the image as on Linux.

Around the load:

- **Scripts:** `execve` of a script runs its `#!` interpreter
  (`Kernel::exec_target`) in either backend, so no shell is needed; a
  script given to fwe itself does the same (`script_target`), its
  interpreter found in the root.
- **The auxiliary vector's ids** and `AT_SECURE` are the guest's as the
  exec leaves them (`AuxIds`): the kernel computes them before an in-place
  `execve` loads the program, and a re-executed fwe reads them from its
  exec state before its kernel exists.
- **Checks before an `execve`:** a native program is checked first (an
  arm64 ELF that fits the address space, with a dynamic linker that
  exists and is position-independent), loaded in place or by a
  re-executed fwe, so a bad one fails with the caller intact. A program
  for the VM is checked only for being an ELF file before the host
  `execve`, so a later failure ends the process. The program is read
  through the descriptor its permission checks were made on
  (`Kernel::exec_file`): whole when loaded in place; by a re-executed fwe
  only as far as its checks need (`ProgramFile::head`: the ELF header,
  the program headers and the dynamic linker's path; the whole of a
  non-PIE program linked below 4 GiB, whose move depends on its
  relocations).
- **Busy programs** (`crates/kernel/src/textbusy.rs`): a page every fwe
  process maps holds each process's program and a ring of files recently
  opened for writing. Opening a running program's file to write fails
  with `ETXTBSY`, as does running a file some process holds open to write
  (confirmed by the host). A writer whose ring entry a later open
  overwrote goes unseen.
- **`argv[0]`:** a program given by a host path inside the rootfs gets its
  guest path as `argv[0]` and `AT_EXECFN` (Python finds its installation
  so); `--argv0` overrides it.

### Rewriting guest code

Which instructions are rewritten, into what, and which parts of a binary
are scanned:
[linux-on-macos.md](linux-on-macos.md#which-instructions-get-translated-and-how).

The kernel crate asks for preparation through `Platform::prepare_exec`
whenever a file's code or anonymous memory is mapped executable (`mmap`,
the loader, in `crates/kernel/src/mm.rs`), passing the code ranges it
knows from the file's sections and unwind table. The pieces:

- **Scanning** (`crates/native/src/rewrite.rs`) goes word by word and
  builds each site's stub: each `svc` is made a `brk #0x4c58` trap in
  place, so it stays a system call where no stub can be placed; each
  thread-pointer access and each instruction naming `x18` gets a stub. A
  word with no 18 in any register field (bits 0, 5, 10 and 16), nearly
  every one, is passed over without decoding.
- **Decoding** (`crates/native/src/decode.rs`): an instruction naming
  `x18` is decoded so the stub can substitute a scratch register or
  rebuild a PC-relative or branch form; `sp` stays as it is. The forms
  decoded apart (`casp`, writeback onto `sp`, `sp` written from `x18`)
  are found here.
- **Placing stubs** (`crates/native/src/prepare.rs`): sites are grouped
  so one stub region reaches each group (at most a quarter of the branch
  range apart). The region comes from the loader's arena or is reserved
  near the code, mapped with fwe's memory tag (241, "Memory Tag 241" in
  `vmmap`, which the benchmarks count as fwe's). The stubs are written,
  each site pointed at its stub, and the instruction cache invalidated.
- **Keeping stub regions reachable** (`crates/kernel/src/mm.rs`):
  - A mapping the guest leaves to fwe goes in the first free place of the
    guest's room from just past 4 TiB up (`room::take`), above the
    program, its break and the host's window. Mappings so fill upwards
    with free space past the latest; in gaps below, a library's code
    could find no stub region in reach.
  - Code mapped without a fixed address that still finds none is mapped
    again where there is room.
  - A large mapping (64 MiB or more) that can hold code (a file's, an
    inaccessible one reserving a library's span, or an executable one) is
    placed with room on both sides: code longer than a branch reaches has
    sites that reach only room below it.
  - Large data (a heap, an arena) fills upwards with the rest: adjacent
    mappings are one host region, and a host fork's cost grows with the
    regions.
- **Registers kept in TSD slots:** stubs, the gates and translations keep
  the registers they borrow in three scratch slots of the host thread's
  TSD (`scratch_slots` in `crates/native/src/lib.rs`), never below the
  program's `sp`. The first slot is reached through `x18` in a group
  (`rewrite::TSD18`). A fault on an access through `x18` below 4 GiB,
  where macOS zeroed it entering its kernel, starts the group again from
  its `mrs` (`x18_restart` in `crates/native/src/trap.rs`,
  `rewrite::restart_at`, `gate::restart` for the gates' first words).
- **Faults and signals in stubs:** a thread stopped in a stub is shown as
  the program is (`prepare::stub_to_guest`, `rewrite::to_guest`). The
  stub's slot (each stub has one of `STUB_WORDS` words from its region's
  start) gives the site by its branch back. Before the stub's instruction
  (`rewrite::main_of`) the thread is at its site, each register the stub
  kept and has not taken back read from its slot (`rewrite::undo`); after
  it, the rest of the stub is carried out on its registers
  (`rewrite::step`) and the thread is past the site. Translations do the
  same with the words they hold. Every delivery goes through this
  (`trap::to_program`), including a signal that came while a handler ran
  (`trap::settle`): an `mrs` emulated in a stub leaves the thread in it.
- **The guest's `x18`:** the trap handler reads it into `Regs` and writes
  it back on return; correctness never depends on the host preserving
  `x18`. macOS 26.4's custom-`x18` ABI is only probed
  (`fwe --host-info`): switching it at every trap costs two host calls,
  one of which can hang.

### Code made executable at run time

Where the backend translates such code (`Platform::translates_jit`, the
native one), code made executable after it was mapped is not prepared:
it is handed over (`Platform::jit_code`), mapped on the host readable and
never executable, and run by translation into fwe's code cache
(`crates/native/src/jit.rs`); `jit_changed` and `jit_mapped` tell the
backend of later changes to it. Code executable already and unwritten
since, made executable again (glibc's dynamic linker adds `PROT_BTI` to
every object built for it), runs as prepared. How the translation works,
what it costs and how other translators compare: [jit.md](jit.md).

### Kept preparation and images

Preparation is kept per file, not redone at each start:

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
flowchart TD
    map["file code mapped executable:<br/>mmap or the loader"] --> img{"image of this range kept,<br/>its stub places free?"}
    img -->|yes| mapimg["map the image: host's cached<br/>pages, only stubs written"]
    img -->|no| rec{"record of the range kept,<br/>its words unchanged?"}
    rec -->|yes| replay["replay the record's sites:<br/>rewrite::replay"]
    rec -->|no| scan["scan and decode"]
    replay --> place["place stub regions,<br/>write the stubs"]
    scan --> place
    place --> making{"image being made?"}
    making -->|yes| all["write every word, keep the<br/>image: prepcache::store_image"]
    making -->|no| lazy["owed pages readable,<br/>not executable: lazycode.rs"]
    lazy --> fetch["first fetch faults: the page<br/>and its neighbours written"]
    fetch --> hot["at process end, pages written<br/>join the record:<br/>prepare::keep_hot"]
```

- **Records** (`crates/kernel/src/prepcache.rs`) live in fwe's private
  directory, keyed by a file's identity (device, inode, size, and
  modification and change times). Each holds the file's sections' and
  unwind table's code ranges and, for each mapped code range of 64 KiB or
  more, the words the scan rewrote or found sites at, with their old
  values. A later mapping of that range replays them (`rewrite::replay`),
  touching only the pages that hold them, after checking each word is
  unchanged (scanning again if not). The loader keeps the same for the
  program and its dynamic linker, with their stub space size.
- **Images:** a mapping of a file's code, and the program and dynamic
  linker fwe's loader loads, are also kept as their pages as preparation
  left them, in a file beside the records (`prepcache::store_image`),
  with the stubs as written and, after them, the layout: where their stub
  regions were (as offsets), the sites each serves, and the slots the
  stubs are for. The file is written aside and moved into place whole, so
  a process finds an image with its own layout, even where processes
  preparing the same code at once placed their stub regions apart and
  each keeps its image ([verify/tla/ImageStore.tla](../verify/tla/ImageStore.tla)).
  A later mapping of the same range of the same file maps the image in
  its place (`Platform::map_image` in `crates/native/src/prepare.rs`;
  the loader's `map_load_image`, its stubs back in the arena), writable,
  then given its protections (macOS maps no file executable at once). Its
  pages are the host's cached ones, shared by every process and never
  copied; only the stubs are written. They are copied from the image,
  but for those that differ from one mapping to another, which are written
  afresh: a stub naming fwe's gates (a system call's, a flush's, a plain
  `br x18`'s), whose addresses differ in each fwe, or one materializing an
  address from its site's place (an `adr` into `x18`, a `blr x18`'s
  return). Which is which is found as the image is kept: each stub is
  written again for its site moved by a multiple of every page size, and
  is copied only if it comes out the same. A process whose slots differ
  from the layout's writes every stub. Where a stub region's place is
  taken, the mapping is prepared from the record instead. The process
  that makes an image writes every word at once.
- **Lazy writes** (`crates/kernel/src/lazycode.rs`), for code with no
  image being made: the stubs are written as it is mapped, but the words
  its pages owe (branches to stubs, system calls made traps) are kept
  aside and those pages mapped readable, not executable. The first
  instruction fetch there faults; under a lock, the handler writes the
  page (each word only if unchanged) with up to eight owed pages each way
  of the same protections, and gives them the guest's protections;
  another thread that faulted meanwhile finds the page written. A page
  made writable, or moved by `mremap`, has its words written first. A
  large library is mostly never run: clang's `libLLVM` has sites on 2,081
  of its 5,927 code pages, most never reached by a compile. The pages a
  run wrote join the record as the process ends (`prepare::keep_hot`),
  and the next start writes those as it prepares the range.
- **Collection:** `shared::collect` removes records and images older than
  30 days, and an image once its file is gone or changed (found by device
  and inode through `/.vol`).

### Faults

Natively, every trap guest code takes arrives as a host signal. The fault
handlers (`on_fault` and `on_sigtrap` in `crates/native/src/trap.rs`) tell
apart:

- **fwe's own traps:** system calls, emulated instructions, lazy writes,
  translation, the first write to a page of a nameless file's private
  mapping (`Kernel::view_fault`) or below a `MAP_GROWSDOWN` mapping
  (`Kernel::stack_fault`), recovered checked copies;
- **faults for the guest**, rewound to their site from a stub or
  translation;
- **fatal faults in fwe's own code.**

Each case, and what the guest sees:
[linux-on-macos.md](linux-on-macos.md#faults-in-guest-code). A fault
taken as fatal ends the process as the handler returns
(`trap::end_by_fault`), not left to the instruction faulting again: one
whose cause went meanwhile would run on without fwe's fault handler.

The mask in a handler:

- A handler is entered with every signal blocked. For a system call it
  unblocks the guest's signals while the call runs, so a wait can be
  interrupted, and blocks them again before returning; the return
  restores the guest's mask.
- A call that neither waits nor touches guest memory (`getpid`, `brk`,
  `mmap` and the like, outside `--strace`) runs with them blocked, two
  host calls fewer; a signal arriving meanwhile is delivered as the
  handler returns.
- A fault's handler, outside a tracer, unblocks only `SIGSEGV` and
  `SIGBUS` (a guest pointer it writes a frame through is recovered from),
  one host call where the guest's mask would take two.
- The gate's return from a signal's handler sets the host mask only when
  the guest's restored mask calls for another one: the handler's own
  signal, a fault's, is one the host mask leaves out.

### Memory below 4 GiB

macOS keeps the lowest 4 GiB from every arm64 program; a guest's
`MAP_FIXED` there, from a process that may map below `vm.mmap_min_addr`,
is given memory elsewhere (`crates/kernel/src/lowmem.rs`):

- **The shadow:** 4 GiB of the room, held inaccessible as fwe's own and
  listed with the host's ranges (`room::kept`), taken the first time;
  guest address `a` below 4 GiB is backed at `a` plus its start
  (`lowmem::bias`). A granted range is mapped there with the guest's
  protections and gets a translation (`uaccess`), so the kernel's copies
  and the host calls given guest buffers reach it as any guest memory.
- **The guest's own accesses:** an instruction that reaches a low address
  faults on the host (`__PAGEZERO`); the fault handler
  (`crates/native/src/low.rs`) decodes it, checks the range against the
  shadow's protections, carries it out there (`memop`: loads, stores,
  pairs, atomics) and steps past it. One the protections refuse is the
  guest's `SIGSEGV`.
- **What stays refused:** `PROT_EXEC` there, `mremap` moving or growing a
  low range, `MAP_FIXED_NOREPLACE` and hints (taken, so a program with
  another place for its memory goes there and runs at full speed), and
  any call that names the shadow's own host addresses.
- **Unmapped**, a low range's shadow is held inaccessible again and its
  translation goes. A fork child inherits the shadow; a process that
  moves into a fresh fwe takes its start from its translations. The
  ranges granted (`lowmem::GRANTED`) are held across a fork.
- A process that asked for low memory and ends with a nonzero status
  gets one note on its standard error saying so (not its fork children).

### 4 KiB pages

A program linked for 4 KiB pages (any loadable segment aligned to less
than 16 KiB) runs natively with them (`crates/native/src/small.rs`;
what the guest sees:
[linux-on-macos.md](linux-on-macos.md#4-kib-pages)). The choice is made
as fwe starts the program, by its own segments; an `execve` from such a
program, or of one, starts a fresh fwe.

- **The record:** `small.rs` keeps the guest's mappings at 4 KiB, each
  with its protection and backing (fwe's private memory, or a shared
  mapping's descriptor and offset), under one lock, `MEM`. The kernel's
  memory calls come to it through `Platform::memory`, as the VM's do,
  and the kernel records them for `/proc` as for any backend.
- **The host's pages** are made from the record after each change: a
  host page's memory (`mach_vm_remap`-ed shared memory, or fwe's own
  anonymous memory, contents copied in when its parts held different
  memories) and its protection (the parts' strictest, never executable;
  none while an exclusive pair to a page of read-only and writable parts
  is under way, `Mem::exclusive`). A new host page is taken from the room
  by the process's index of it alone (`room::claim_free`: the record is
  all of the guest's memory, which no other process shares), with no
  question to the host; one that is not the room's (fwe's own memory)
  fails the call with `ENOMEM`, nothing changed. A host page of fwe's
  own memory with no part left is held back, inaccessible
  (`Mem::held_back`, 8 at most, the oldest the room's again past them):
  free for the guest's next mapping, which makes it anew over itself.
  So a mapping made and let go at once costs the host one protection
  change and one map, where giving the page back to the room and taking
  it again costs two maps, each of which takes one entry of the host's
  map out and puts another in.
- **The second view** of a host page, at `MIRROR` above (`mach_vm_remap`
  of the same memory, inheritance none), is made as fwe first reaches
  into the page: by the check of an access through it (`small::valid`),
  by fwe's own writes of the guest's memory (a file's contents, zeros),
  by an access it completes; it goes with the page (`Mem::viewed`). A
  signal handler's access (another process's read of this one's memory,
  `uaccess::reached`) makes one for itself alone where there is none,
  `MEM` held. So a mapping made and let go that fwe never touches costs
  the host one call each way, as at 16 KiB. The second view's place is
  held from the start inaccessible at most (`Kept::Held`), one host
  region for all of it that a fork copies nothing of: held at most
  accessible, the host keeps it as a region of each 128 MiB, about 900
  that each fork copies.
- **Faults** in a host page whose protection is stricter than its part's
  are completed by `small::fault` with `crate::memop` on the second view,
  from `on_fault` after the translator's own check. One taken while
  another thread holds `MEM` returns to run the instruction again.
- **Code** runs by translation only: the translator's reads go through
  `uaccess` (the second view, checked against the record), a block stays
  within its 4 KiB page, and a fetch fault in a page the record says is
  executable is translated whatever the host's protection.
- **Locks:** the translator's lock comes before `MEM`; changes the
  translator hears of (code unmapped or made unwritable) are told after
  `MEM` is let go. Threads take `MEM` while they hold some of the
  kernel's locks (a futex word read under its table's lock), so a host
  `fork` takes it with them, all at once or not at all
  (`fwe_kernel::forklock::register`). The child starts with no second
  view, its place where its parent had one held inaccessible again, and
  makes it as fwe reaches into the memory (`small::forked`), as for
  memory made fresh: a child that touches little of it remaps little.
- **Placement:** a shared mapping fwe places goes where its offset falls
  on the host's page as the host maps it, its host pages its own; private
  memory goes against its neighbours, in no shared mapping's host page.
  A program goes at the offset within a host page that starts one where
  its memory is writable from for its whole run (the end of its
  `PT_GNU_RELRO`, else its first writable segment), so that its data
  shares no host page with memory made read-only. A
  shared mapping made of several pieces of a file reserves its range as
  shared memory placed so (`Platform::shared_reservations`).
- **`vfork`:** the child shares the host pages the guest's memory is in
  (`small::host_ranges`).
- **Guest memory access** translates through the second view and checks
  against the record (`uaccess::set_translations`, `set_validator`), as
  in the VM ([Guest memory access](#guest-memory-access)).

### The system-call gate

A rewritten `svc #0` calls the gate (`crates/native/src/gate.rs`) through
a stub of its own; the trap handles only what the gate does not finish
([linux-on-macos.md](linux-on-macos.md#system-calls-svc-calls-fwes-gate)
shows the stub).

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
flowchart TD
    svc["guest svc #0"] --> stub["its stub"]
    stub --> gate["gate: block active,<br/>gate stack"]
    gate --> plain{"plain call?"}
    plain -->|no| trap["trap: brk #0x4c5a"]
    plain -->|yes| run["trap::fwe_gate_call:<br/>run_syscall or<br/>blocking_syscall"]
    run --> quiet{"only x0 and mask changed,<br/>nothing to deliver?"}
    quiet -->|yes| back["return to the guest"]
    quiet -->|no| trap
    trap --> handler["handler installs the block's<br/>state, delivers what is pending"]
```

- **State:** each guest thread has a block and a 1 MiB gate stack, mapped
  as it first enters guest code (`trap::prepare_guest_entry`); a TSD slot
  points to the block, and a forked child keeps its copy. The block holds
  the guest's `Regs` and the stub's return address, an `active` flag, a
  count of signals recorded for it, and its `quiesce` slot, marked as the
  call leaves and re-enters guest code.
- **Thread pool** (`crates/native/src/pool.rs`): a thread that ends
  through the gate leaves its host thread waiting, every host signal
  blocked, for the next `clone` (up to sixteen wait). The new thread runs
  on it with its block, stacks and every per-thread state of the kernel
  and backend reset as for a new host thread (`fwe_kernel::thread_reused`).
  A host thread that ends returns its gate and signal stacks
  (`crates/native/src/stacks.rs`); a new one takes a pair whose thread
  has gone (its Mach thread port is dead) before mapping new ones.
- **The mask:** guest code runs under the host mask its guest mask calls
  for, and so does the call. A call that changes the guest's mask sets
  the host thread's to match before the gate returns.
- **Plain calls only:** the Rust half (`trap::fwe_gate_call`) runs a call
  through `Kernel::run_syscall` or `fwe_kernel::blocking_syscall`, as the
  trap does.
  - It leaves to the trap: a call a tracer stops at (`PTRACE_SYSCALL`),
    any call once a seccomp filter is set, a traced thread's
    `clone`/`clone3` (its tracer's fork events), and the calls the trap
    runs its own way (`execve`, `pidfd_getfd`, `rt_sigtimedwait`).
  - An untraced thread's `clone`/`clone3` makes the thread, or the
    process, from the block's registers. A fork's child goes into the
    program from inside the call, its block inactive; only the parent
    returns through the gate. A thread's `exit` ends it with every host
    signal blocked.
  - `wait4`, `waitid` and the IPC waits wait without the kernel lock, as
    the trap runs them. A wait for a host child looks with `WNOHANG`, then
    waits on the thread's kqueue of `SIGCHLD`s (`EVFILT_SIGNAL`) and its
    wake pipe, so a signal for the guest ends it however soon it lands;
    where the host sends no `SIGCHLD` for what is waited for (ignored, or
    a stop under `SA_NOCLDSTOP`) it looks again each 20 ms.
  - The gate returns straight to the guest only when the call changed
    nothing but `x0` and the mask and nothing is to be delivered.
  - After an `rt_sigreturn` with nothing to deliver, the gate leaves
    through the exit gate's way out (`fwe_exit_gate_out`) into the
    translation of the place the frame names (`jit::resume`), which runs
    until its function returns to code that runs as it is. A place first
    returned to goes through the trap once; one returned to again is
    translated.
  - Otherwise it takes the trap (`brk #0x4c5a`), whose handler installs
    the block's state and delivers what is pending.
- **Signals:** a host signal is taken at once only where the thread is in
  guest code: not in the gate's instructions, nor while the block is
  active. Elsewhere it is recorded and counted; the call looks for one to
  deliver as it ends, and the gate's way out compares the count with the
  one the call saw. A signal landing on the way out restarts it
  (`gate::rewind`), so it is delivered there, not at the thread's next
  call.

## Memory bookkeeping

Both backends carry out the guest's memory calls (natively with host
calls, in the VM on its page tables;
[linux-on-macos.md](linux-on-macos.md#memory)). The kernel crate keeps
the records Linux would:

- **Ownership:** every guest range (images, stubs, stack, break,
  mappings) is recorded (`fwe_kernel::mm::track`) and removed when
  unmapped; fwe's own memory never is, so `execve` discards exactly the
  old program.
- **Linux's view** (`crates/kernel/src/maps.rs`): each successful memory
  call, with the guest's protections and sharing and the file and offset
  mapped. The loaders add the program, its dynamic linker (file-backed as
  far as the file has contents, zeroed beyond) and the stack; the break is
  the heap. Memory fwe maps that the guest did not ask for (code stubs, a
  guard page) is listed as anonymous with the host's protections, so a
  program looking for free space does not pick it. `prctl`'s anonymous
  memory names are kept with each mapping (`[anon:name]` in `maps`).
- **Open files:** a file's mapping records the open file description it
  was mapped through, and two side by side merge only if it is the same,
  as Linux merges only mappings of one open file. Every description has
  a number no other of any fwe process has (a count of the process
  store's), kept in its descriptor's record (`crates/kernel/src/fdmarks.rs`):
  an `open` (and a reopen through `/proc/self/fd`) makes a new one, and
  `dup`, `fork`, `execve` and a descriptor sent to another process of
  fwe's (`SCM_RIGHTS`, `pidfd_getfd`) keep it. Each loader's open of a
  program and each System V attachment is one of its own. A descriptor
  fwe did not open (one the first process started with, one a process of
  the host's sent) is numbered as it arrives, as the description of
  another descriptor of the same file the process has if the two are one:
  the host reports no identity of a description, so fwe asks whether a
  change of the description's no-cache flag (`F_NOCACHE`, which changes
  only the host's caching) through one shows through the other, and puts
  it back.
- **The latest mapping waits** beside both records, outside their locks
  (`fwe_kernel::deferred`), until anything else changes or reads them. A
  buffer the host placed (not `MAP_FIXED`), mapped and unmapped at once,
  with no range marked by `madvise`, `MAP_GROWSDOWN` or a file view, so
  takes neither lock and changes neither record.
- **What the host keeps:** natively, the parts of the guest's address
  space the host keeps (`room::kept`) are listed as inaccessible
  anonymous mappings where the record has none. They hold no resident
  pages and are not asked about; only the parts of fwe's tracked ranges
  the record leaves (code stubs, a guard page) are looked up region by
  region for a listing.
- **Other processes:** each process publishes its record, with its start
  time and what the host keeps of its address space, in an entry of its
  own in the
  [process store](#process-records-and-the-process-store), before its
  next system call that is not a memory call and before a `fork`, so a
  run of mapping calls publishes once; it removes the entry as it ends.
  Another process's `/proc/<pid>/maps` and `smaps` read it (an entry left
  by an earlier process of the pid is ignored), with resident pages from
  the host (`proc_pidinfo`). `PROCMAP_QUERY` answers for any of them, with
  the mapped file's GNU build ID.
- **`vm.max_map_count`** (65530 by default): an `mmap`, or an `munmap`
  that splits a mapping, past it fails with `ENOMEM`.
- **Locking** (`mlock`, `mlock2`, `mlockall`, `MAP_LOCKED`): marked in the
  record for `smaps`, `VmLck` and the next lock's `RLIMIT_MEMLOCK` check;
  the calls' behaviour:
  [linux-on-macos.md](linux-on-macos.md#memory-calls).
- **Sealing** (`mseal`): a flag on the mapping, carried across `fork`.
  `munmap`, `mprotect`, `mremap`, a `MAP_FIXED` `mmap` over it and a
  discarding `madvise` of read-only anonymous memory fail with `EPERM`.
- **Nameless file views:** natively, a private mapping of a file with no
  name (a memfd, or a file unlinked once opened) is mapped shared and not
  writable on the host (`file_views` in `crates/kernel/src/mm.rs`). A
  page becomes a private copy of itself at its first write: the guest's
  (`Kernel::view_fault`), or the host's for the guest, which
  `mm::host_writes` runs first (as it lets the translator drop
  translations of a page it is about to write).

### The guest's room

Natively (`crates/kernel/src/room.rs`), the guest's address space is
reserved as the backend starts, before fwe's file store or the host's
libraries map more:

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
flowchart LR
    low["below the floor:<br/>the host's"] --- r1["room"]
    r1 --- win["host's window:<br/>1 TiB + 4 GiB to 4 TiB,<br/>then fwe's page"]
    win --- r2["room"]
    r2 --- top["TASK_SIZE:<br/>128 TiB"]
```

The room holds every free range from the host's floor to the guest's top
(`TASK_SIZE`, 128 TiB) but the host's window, 1 TiB + 4 GiB to 4 TiB and
a page past it.

- **Reservation:** inaccessible, tag 242. Nothing changes its protection;
  a guest's `mprotect` of unmapped space fails before the host is asked.
- **Maximum protection:** none as first held, all where a `munmap` gives
  memory back. The host's `mach_vm_map` is a trap only with maximum
  protection all (otherwise a Mach message, several times as long), but
  all costs time in proportion to the size of every range that can be
  made accessible as a process forks, execs and ends: most of a second for
  the whole room.
- **The window** is the only free space below the top. The host places
  there what it maps anywhere (fwe's views of files, its code cache,
  thread stacks, `malloc`'s regions), from its bottom up. fwe's
  translation tables take their fixed places first, and the
  `rt_sigreturn` trampoline its page below fwe's page at the end
  (`room::TRAMPOLINE`), the same in every fwe: a process that moves into
  a fresh fwe maps it back there, where nothing is yet. Code stubs are
  never in the window, whose bottom a fresh fwe's own first mappings
  take.
- **fwe's page at the window's end** (`room::ANCHOR`, 4 TiB), beside
  which the guest's mappings that fwe places start, keeps their last-level
  host page table (32 MiB of addresses) alive, as a Linux program's vDSO
  does: the host frees a table with the last page mapped through it and
  zeroes a new one at the next, so a mapping alone in its 32 MiB, made and
  let go again and again (a buffer, a System V segment attached and
  detached), would pay for that each time. Places fwe takes read the page
  first, as a fork child's page tables start empty. The benchmarks
  measure the cost ("64 KiB mapping made and given back").
- **What the host keeps** is fixed as the backend starts (`room::kept`):
  below the floor, the window, what it had mapped (fwe's image, the
  shared cache, macOS's range from 63 GiB and its GPU
  carveout, `malloc`'s nano region at 96 TiB), and whatever lies past the
  highest address the host maps. `/proc/<pid>/maps` lists all of it as
  inaccessible anonymous mappings.
- **Every other address is the guest's for good:** what a program finds
  free in its listing, or in another process's (gVisor's Sentry, for its
  stub processes), it can map.
- **Placing guest memory.** To the guest the room is unmapped space:
  - A fixed mapping or a free hint takes part of it (`room::claim`, which
    `host::reserve_fixed` and the stub placement use too).
  - A program's interpreter, its stack and a stub region near code are
    placed with `room::place`: the first free place at a hint or above it,
    from an index of the room's free ranges, checked with the host before
    it is taken. A place held for a mapping about to be made carries tag
    243, which the mapping made over it replaces.
  - A mapping the guest leaves to fwe is placed from the index alone, with
    no host call (`room::take`), the kernel's mapping calls being one at a
    time. The only memory the index can miss there, the guest's own
    mappings at addresses of its choosing, `maps` lists. A process whose
    address space others share places with `room::place`, as they map in
    it too.
  - Guest memory let go goes back to the room (`room::unmap`) at once,
    never to the host.
  - The index's edits, its places and how a range let go is split between
    the room and the host are `crates/addrspace/src/room.rs`'s, proved in
    Lean (`verify/lean/Fwe/Addrspace/Room.lean`): a place taken was free,
    aligned and outside the host's window, no later place overlaps it
    until it is let go, and a range let go goes back to the room only
    where the room is, the rest to the host. The index refuses a range of
    the host's window noted free (it panics), so the window stays out of
    it whatever a caller passes. The guest's record of its
    mappings (`crates/kernel/src/vmas.rs`) edits with
    `crates/addrspace/src/regions.rs`, proved there too: mappings never
    overlap, and each edit maps or unmaps exactly its range. Both proofs
    hold for any index that keeps the index's laws, which
    `IndexModel.lean` shows are not contradictory by building one.
- **fwe's own memory** is a `hostmap::HostMap`, which takes no address:
  the host places it in its window, and it is unmapped as its owner drops
  it. Its anonymous memory carries tag 240; the guest's carries none.
  `clippy.toml` bars `libc::munmap` elsewhere, so no call can leave a hole
  in the room for the host to fill.
- **Group members** (`mmgroup`) each hold their own, and count no
  member's room as its memory. A process that runs its program in the VM
  lets it go first (`room::release`).
- **The floor** (`room::floor`) is the start of fwe's own image, the
  task's lowest region: macOS arm64 maps nothing below it, neither its
  4 GiB `__PAGEZERO` nor the slide ASLR leaves between 4 GiB and the
  image. To the guest everything below is the host's: a fixed mapping
  there is `ENOMEM`, and `MAP_FIXED_NOREPLACE` finds the place taken
  (`EEXIST`).
- **macOS's allocator** would take part of the room before fwe runs
  (`room::ALLOCATOR_BAND`). fwe's processes start under
  `room::HOST_ALLOCATOR_ENV`, which keeps it out: `fwe`'s `main` starts
  fwe again under it when the band is taken (`--host-allocator`, the entry
  first in the environment), `reexec` starts every fwe so, and the entry
  is taken out of the guest's environment.

## Processes

The fork, vfork, execve and wait models are drawn in
[linux-on-macos.md](linux-on-macos.md#processes). This section covers how
fwe makes and replaces processes, and the state it keeps for each.

### Fork

A native fork (sequence in [linux-on-macos.md](linux-on-macos.md#fork))
is a host `fork` with the kernel's locks held:

- **Locks:** `fwe_kernel::fork_locked` holds, across the host `fork`, the
  kernel lock for writing, every registry lock, and the locks threads take
  outside the kernel lock (epoll interest lists, pipe states, the user
  namespace...; `crates/kernel/src/forklock.rs`).
  - The registries' locks are taken in a fixed order, waiting for each:
    the descriptor numbers first, then the epoll sets, then those of the
    kinds of file (`fwe_kernel::fork_holding`). The locks threads take
    outside the kernel lock are then tried all at once, all let go and
    tried again while any is held. A thread holding one of those MUST NOT
    wait for a registry's lock: the fork would hold that lock and wait
    for its own.
  - The child has only the forking thread, so inherits none held by a
    thread it lacks; it clears the kernel lock's reader counters.
  - `RwLock`s among them are replaced in the child rather than unlocked:
    on macOS unlocking one walks a queue of waiting threads the child
    lacks. Every `RwLock` is a `forklock::ForkRwLock`, and `clippy.toml`
    refuses `std::sync::RwLock` elsewhere.
  - A single-threaded process takes none of them: none can be held, and
    taking them would touch, and copy in both processes, the pages they
    are on.
- **Other threads:** those running guest code are suspended
  (`crates/native/src/quiesce.rs`). One in fwe's code (which might hold
  `malloc`'s lock) runs on and waits before re-entering guest code until
  the fork is done.
- **The child** goes on only once the parent has unblocked signals, so a
  signal it sends its parent keeps its sender. It enters the guest
  directly with `x0` = 0 rather than through the inherited trap frame,
  whose signal mask macOS would not restore. It holds every signal but
  `SIGSEGV`, `SIGBUS` and `SIGSYS` across the host `fork`; one of those
  sent to it before it is set up (it might not know its pid yet, and it
  forgets its parent's pending signals) is kept and posted once it is
  (`trap::post_early`).
- **Cost:** a fork costs the pages each process then touches, each a
  fault, so both touch few:
  - The code a child runs as it starts and ends is laid out together in
    a section of its own (`__TEXT,__fwe_fork`, by `link_section`); what a
    plain fork's child does not run (a tracee's stops, shared tables' and
    address spaces' work, an init's duties, `FWE_TIMING`'s counts) is out
    of line (`#[inline(never)]`) and out of the section, behind a cheap
    check inside it. The host `fork` is a function of its own
    (`process::host_fork`), as a closure's code lies apart from its
    function. A release build has no unwinding code (`panic = "abort"`).
  - The child reads only what was ever used (the timer and signal-slot
    tables up to the highest slot taken) and writes only what holds
    something: a lock never taken (`crates/kernel/src/firstlock.rs`) keeps
    the value it was made with. It keeps its ancestors, bound and foster
    flag as its parent made them, so it ends without reading its record
    or touching the heap.
  - The small blocks the forking thread allocates during the fork (the
    child's namespaces, record, limits and view) come from a heap of their
    own (`crates/kernel/src/forkheap.rs`), packed on a few pages and
    reused by the next fork, where `malloc` gives each size pages of its
    own. A reaping parent reads the child's real user, which its
    `SIGCHLD` names, from a word beside the record
    (`procstore::task_user`).
  - The child is held until its parent has written its record: the parent
    sets the child's go word in the process store
    (`procstore::let_child_go`), which the child reads
    (`procstore::wait_to_go`). The host's fork handlers in the child take
    longer than the parent's writing, so neither usually asks the host
    anything; a child that comes first waits on the word (a shared
    address wait). A child whose parent ended first writes its own record.
  - The host's fork costs more for every page of `malloc`'s regions
    written, and for a high descriptor ([Descriptors](#descriptors)): fwe
    maps its blocks of 32 KiB and more on their own
    (`crates/fwe/src/alloc.rs`), which a fork leaves to copy as written,
    and grows such a block where it is when the host pages after it are
    free, neither copying nor zeroing its pages again.
- **A process with a VM** refuses the native fork (`ENOSYS`). A VM fork
  carries its state in a snapshot (`Kernel::save_for_fork`,
  `crates/kernel/src/snapshot.rs`), whose format is private to one fwe
  binary: the kernel's signal dispositions, the forking thread's mask and
  alternate stack, the break, filesystem view, credentials, descriptor
  limits, every descriptor registry and the translated guest ranges; the
  backend's registers, thread pointer, PAC keys, mapping records and slab
  use. The child is handed the parent's host descriptors but kqueues and
  those of fwe's own a native fork child closes as it starts
  (`Kernel::fork_private_fds`: threads' wake pipes, the POSIX timers',
  FIFOs opened ahead, a shared table's server and what it was handed, the
  bundles of messages in flight and their lifelines).

A re-exec carries its state the same way (`Kernel::exec_state`); what
crosses: [linux-on-macos.md](linux-on-macos.md#execve). Of the descriptor
registries it carries only the descriptors without close-on-exec, which
the host's `execve` keeps. fwe's own descriptors behind them (an
eventfd's pipe and counter, a signalfd's pipe end) are cleared of the
flag for it and marked again in the new program; the kqueues it closes
(epoll sets, timerfds, process descriptors) are made again at their
numbers, an epoll set's duplicates too.

### Shared address spaces

A process made with `CLONE_VM` and without `CLONE_THREAD` or
`CLONE_VFORK` (gVisor's systrap stubs) shares its maker's address space
but is a host process of its own (model in
[linux-on-macos.md](linux-on-macos.md#shared-address-spaces)). Such
processes form a group (`crates/kernel/src/mmgroup.rs`,
`crates/native/src/mmgroup.rs`).

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
sequenceDiagram
    participant S as sender's thread
    participant L as group lock
    participant H as member's helper
    S->>L: take before looking<br/>at the address space
    S->>S: note touched ranges,<br/>run the call
    S->>H: mmgroup::Change per range
    H->>H: drop translations there
    H->>H: mach_vm_remap the<br/>sender's memory over
    H->>H: protections, inheritance,<br/>mm::adopt the record
    H-->>S: answer
    S->>L: let go
```

- **Forming:** `do_fork` puts the maker in a group of its own if it is in
  none (a name, a helper thread with a Mach receive right), writes the
  code it prepared whole (`lazycode::settle`) and takes the group's lock.
  - A group keeps no file views: each page of one becomes a copy of what
    it shows (`mm::own_all_views`). A private mapping of a file with no
    name is a copy from the start in a group: a view's first write, made
    outside the group's lock by a host call, could reach no other member.
  - The maker's waiters on private futexes, keyed by the process until
    then, are keyed by the group (`sharedfutex::group_formed`).
  - The child's bootstrap port, for the fork, is a receive right of the
    maker's. The child sends its task port and its helper's port there;
    the maker tells every member of it, then answers with the real
    bootstrap port and every member's ports.
  - The maker holds its record of the members across the host `fork`, so
    no thread holds it in the child.
- **The lock:** one per group, in the process store's `MmGroups` area
  (`keylock`, taken over from a holder that ended). Every call that can
  change the address space (`mmgroup::changes_memory`, `io_setup` and
  `io_destroy` among them, whose ring is memory), a stack's growth, a
  file view's first write and any other fork of a member take it before
  looking at the address space, so none comes between a change and its
  passing on.
- **A change:** `Kernel::in_shared_space` notes the ranges the call
  touches before and after it runs, and how (`mmgroup::Kind`: the record
  alone, the protections, the memory).
  - It sends each member a `mmgroup::Change` per range: the record's areas
    there (the files they hold travel as file ports), fwe's sets of
    ranges, the break and the ranges whose code runs by translation. A
    failed `MAP_FIXED_NOREPLACE` changed nothing, and sends none.
  - The member's helper drops what it translated there and maps the
    sender's memory over its own in the range at once (`mach_vm_remap`
    from the sender's task, shared, with `VM_FLAGS_OVERWRITE`), so its
    threads and the host calls fwe makes for them see the range before
    the change or after it, never a hole. What the sender unmapped goes
    back to the room.
  - It gives the memory the sender's protections and inheritance (a
    `MAP_SHARED` mapping's is sharing, which keys a futex in it by its
    memory) and takes the record (`mm::adopt`).
  - The call returns once each member has answered. A member whose task
    ended is let go; one that cannot be told, or cannot make the change
    its own, is killed (`SIGKILL`), so no member runs on in a space unlike
    the others'.
  - A member's stops are fwe's (its parent is a member), so its helper
    answers while it is stopped.
- **Placement:** a mapping without a fixed address goes where every
  member's task is free (`Kernel::place`), at its hint where that is the
  guest's room in each. A fixed one over fwe's own memory in any member
  fails (`ENOMEM`).
- **Code:** what a member maps executable after the group formed runs by
  translation, and an instruction-cache invalidation drops the
  translations made from the line in every member (`mmgroup::flush`).
- **Futexes:** a private futex in a group waits in the shared table keyed
  by the group (bit 62 set), and a wake reaches a waiter queued in the
  process's own table before the group formed too.
- **Leaving:** `execve` (once the exec is certain) and the end of a member
  tell every other member, under the lock, and end its helper. A fork
  child of a member is in no group; a `vfork` child of a member is a
  member until it execs or exits.

In the VM backend (`crates/native/src/hv/group.rs`), each member is a VM
process with a VM of its own, and the group's address space is the same
in each member's VM:

- **Memory:** every member's slab is one memory object (`window::reserve`,
  a named memory entry, not inherited by a host fork) at the same host
  address, so at the same IPA in each VM. A shared segment is the same
  file's pages in each, at the same IPA. A part of a file a live segment
  with the same access holds is mapped through that segment (keyed by the
  guest's device, inode and offset), so the VM maps it once however often
  the guest maps it.
- **The clone:** the maker (in a group of its own if it was in none)
  holds the group's lock until the child has joined. The child is started
  as a fork child is (`hv::fork`), given the slab's object in place of a
  copy and the maker's records, and joins through the native transport
  (`mmgroup::join_spawned`).
- **A change** is made under the group's lock (kernel lock, then group
  lock, then the backend's memory lock). Its maker settles its own TLBs
  (`vm::settle`: every vCPU stopped once, counted before it reads the
  flush generation, so each runs the TLB stub before guest code). It
  sends each member the kernel's records of the ranges it touched and the
  VM's: the mappings there, the slab ranges claimed and given back, the
  segments made and let go (`group::share`). Each member makes them its
  own (`group::adopt_change`) with every vCPU stopped from before the
  first edit to after the last, and each vCPU flushes before it runs
  guest code again, before the change returns. So what the change gave
  back is given back in every member at once, their records stay alike,
  and no vCPU sees the range half made; releases in a group are
  synchronous for that reason. A member that cannot make a change its
  own is killed, its vCPUs stopped for good first.
- **Order:** the slab's ranges and the segments change only under the
  group's lock (a change outside it is fatal). Whatever was changed under
  it and not yet passed on (by a call that failed, or one nested in
  another hold) is passed on as the lock is let go
  (`mmgroup::on_release`), so the members make the changes in the order
  the lock made them. A fork first passes on what is pending, so the
  child's records hold it and nothing is passed on to it twice.
- **Leaving:** `execve` and the end of a member take it out, once its
  vCPUs are stopped for good. A fork child of a member is a process of
  its own, its memory a copy; a `vfork` child of a member is a member
  until it execs or exits.

### Shared descriptor tables

Processes made with `CLONE_FILES` and without `CLONE_THREAD` (gVisor's
Sentry and its stub processes) share one descriptor table, each a host
process with its own host table (model in
[linux-on-macos.md](linux-on-macos.md#shared-descriptor-tables);
`crates/kernel/src/fdgroup.rs`).

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
sequenceDiagram
    participant A as process A
    participant T as shared table
    participant B as B's server
    A->>T: before a call: read<br/>the record
    T-->>A: number open,<br/>held by B
    A->>B: FETCH number
    B-->>A: its copy, SCM_RIGHTS
    A->>A: put at its number,<br/>run the call
    A->>T: after the call: enter<br/>descriptors made
```

- **The table:** a shared record (`fdgroup::Table`, journaled as
  `crate::shared` records are) of the members and, for each open number,
  its serial, its close-on-exec flag and the processes holding a copy.
  Each process keeps the serial of each number it holds (`HELD`).
- **Forming:** `fork_begin` makes the record from the maker's descriptors
  when it is in none. The child, as it starts, enters itself as a holder
  of each copy the fork gave it that is still current. At its first call
  it closes the others (closed since, or made by another of the parent's
  threads and not yet entered, which it fetches once the table names it).
- **A server per process:** a thread on a Unix datagram socket at the
  process's reply path 0 (`signote::service_path`) answers three
  requests:
  - `FETCH` a number: its copy, as `SCM_RIGHTS` with what fwe keeps for it
    (`crates/kernel/src/scm.rs`);
  - `DROP` its copy of a number another process closed: a descriptor of
    `/dev/null` opened for events only takes its place, so nothing else
    takes the number before the next call closes it;
  - `ADOPT` what a process that ended handed it: out of the guest's range,
    taken in at the next call.

  It takes in what comes, and puts what it answers in place, with fwe's
  hold on descriptor numbers (`fdtable::NUMBERS`), so a guest `close` or
  `dup3` never comes between; an answer it cannot send keeps the copy. It
  never takes the kernel lock, so no process waits on another that waits
  on it.
- **Before a call** (`KernelLock::before_call`, from every entry of both
  backends, the calls made without the kernel lock too): if the record
  changed, copies of numbers closed or reused elsewhere are closed, and
  what was handed over is put at its numbers. Then each descriptor the
  call names that is open in the table and not held here is fetched from
  a holder and put at its number: each argument that names one
  (`fwe_abi::fdargs`: a call's `fd` and `dfd`, `mmap`'s file, `waitid`'s
  pidfd), and each number in a `ppoll` or `pselect6` set or a `sendmsg`'s
  `SCM_RIGHTS`. A holder stopped on the host (by a stop its parent sees,
  not one of fwe's own) answers nothing until it is continued: it is asked
  after every other, and waited for only while every holder is.
- **After a call** (`Kernel::fds_after`, under the kernel lock; a process
  in a table runs every call under it):
  - Each descriptor the call made (`fdtable::made`, a `recvmsg`'s, a
    clone's `CLONE_PIDFD` and the namespace `ioctl`s' too) is entered.
  - One whose number another process holds is moved by `F_DUPFD` to the
    lowest number free here at or above it that the table has free (a
    call of another thread's that makes a descriptor meanwhile takes
    another number). The result, the `pipe2` or `socketpair` array or the
    message is changed to match.
  - A `close`, a `dup3` over a number and `close_range` remove numbers,
    and each other holder is told to drop its copy.
  - `F_SETFD` and `CLOSE_RANGE_CLOEXEC` set the table's flag, which every
    other holder sets on its copy before its next call.
- **Leaving:**
  - `execve` and `unshare(CLONE_FILES)` (and `CLOSE_RANGE_UNSHARE`) fetch
    each number not held here (the close-on-exec ones but for `execve`)
    and leave with copies of all. A fork child that does not share the
    table gets the same copies, fetched by its parent before the fork.
  - A VM fork child, a fresh process, is handed the table's record and the
    serials of what it holds in its state, and joins the table as it
    starts.
  - A process that leaves (ends, execs or unshares) hands each number only
    it holds to another member, and waits for that member's server to say
    it holds it before the table names the member as its holder: until
    then only the sender's reference keeps the descriptor's bundle from
    macOS's collection of sockets in flight, which the sender's own
    sockets set off as it ends. The members are tried in turn, those that
    run first, until one takes it in; each is waited for while it runs and
    stays in the table. The leaving process first stops its own server,
    under the lock that server takes hand-overs in under, and hands on
    what came to it and was not taken in yet. A guest `SIGKILL` waits
    until the table names the new holders (`procstore::Holding`). A call
    of the member's that finds itself named and the number not yet put at
    its place waits for its own server (never for the ending process).
  - A fetch from a holder is waited for while the table names it a
    holder: one that leaves meanwhile answers no more, and the numbers'
    new holders are asked instead.

### Process records and the process store

Each process has a record (`crates/kernel/src/procreg.rs`), one per host
pid, with its start time (so a record never outlives its process into
another with the same pid); cgroup, namespaces, name, command line,
program, ancestors and subreaper flag; nice value, scheduling policy, CPU
affinity, limits and `oom_score_adj`.

Records live in the process store (`crates/kernel/src/procstore.rs`),
memory every fwe process of the user maps: a POSIX shared memory object,
since a file's dirty pages would be written back to disk as each process
holding them ends.

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
flowchart LR
    w["writer: holds the entry's lock,<br/>writes new blocks, links them,<br/>frees the old"] --> entries
    r["reader: no lock, rereads<br/>if the sequence number changed"] --> entries
    subgraph store["process store: one POSIX shared memory object"]
        entries["an entry per pid and kind"]
        blocks["the records' bytes,<br/>in chained 4 KiB blocks"]
        entries --> blocks
        bitmap["bitmap of pids<br/>with a record"]
        ends["how processes ended,<br/>with a count of those kept"]
        cpu["the CPU's features"]
        other["thread-number blocks,<br/>signal mailboxes,<br/>ptrace pages, shared cells"]
    end
```

- **Entries:** one per pid and kind (record, threads, mappings...), each
  with a lock, a sequence number, where its bytes are, and the end
  status; a pid's entries of each kind sit side by side. The lock names
  its holder's pid and is taken over from one that died holding it (gone
  or a zombie); a process that waits for it marks it so, and only a
  marked lock's holder wakes anyone as it lets go (a wake is a host
  call). A process ends only once none of its threads holds a lock, and
  from then on a thread that holds none waits rather than take one
  (`procstore::end_holding_nothing`; a guest's `SIGKILL` that comes
  before the program runs ends it as it lets the last go,
  `procstore::kill_holding_nothing`), as Linux ends a task only on its
  way back to user mode: ended holding one, it would leave its change
  half made, and the lock held for good by its pid if another process
  took the pid before anyone looked
  ([verify/tla/SharedLock.tla](../verify/tla/SharedLock.tla)). The
  sequence number is odd while the record changes.
- **A read** takes no lock and can follow a chain whose blocks a writer
  is giving back and another taking: the reader completes its reads of
  the bytes before it looks at the sequence number again, and a writer
  completes its taking of a block before it writes into it (an acquire
  and a release fence; the bytes are plain loads and stores), so bytes of
  a later write always come with a changed number. The protocol, apart
  from the store's memory (`procstore/chain.rs`), and a fork child's go
  word (`procstore/go.rs`) are model-checked with loom, as are the
  private futexes' queues (`futex.rs`: no wake lost, a requeued waiter
  woken where it went, a waiter leaving and a wake agreeing on it). The
  protocol's model takes its words with acquire and release, as loom
  runs sequentially consistent operations in one order of them all,
  which hides the torn read; controls without the fences, a go word's
  wake or a futex's, fail the check.
- **The table of how processes ended** counts those kept, so most looks (a
  parent reaping its child) read no table.
- **The CPU's features** are asked of the host by the first process after
  boot.
- The thread-number blocks, mailboxes, ptrace pages and cells are
  described under [Threads and futexes](#threads-and-futexes),
  [Signals](#signals) and [ptrace](#ptrace).

**A start** writes its record once:

- A native fork's parent makes the child's whole record after the fork,
  while the child, which waits for it, is still in the host's own fork
  handlers (`procreg::Prepared`, with the child's view of its filesystem
  and limits), and writes it with the child's start time
  (`Kernel::fork_write_child`). Making it in the child would fault in
  every page of the code and memory the making needs.
- Where the parent wrote none (another process wrote the child's record
  meanwhile, or a thread has a view of its own, which the child takes),
  the child makes its own.
- The parent marks the record still to write before its `fork` returns;
  until then every listing has it, and a look at it waits.
- A reaper's watcher, which the host does not tell of the orphan of a
  parent that ended at once, does not wait: while a listed record is
  still to be written it looks again every 5 ms, and follows the orphan
  once its record names the reaper an ancestor.

### Per-process state

- **Process descriptors** (`crates/kernel/src/pidfd.rs`): a kqueue
  watching the process's exit, marked with what it names
  ([linux-on-macos.md](linux-on-macos.md#waiting-and-events)).
  `pidfd_send_signal` is `kill`, `tgkill` or `rt_sigqueueinfo` of that
  process. `PIDFD_GET_INFO` gives its pid, parent and ids, and once this
  process has reaped it, its wait status. The `PIDFD_GET_*_NAMESPACE`
  requests and `setns` use its namespaces as `/proc/<pid>/ns` has them.
  `pidfd_getfd` queues a request in the target's mailbox and wakes it;
  its wake handler sends the descriptor as `SCM_RIGHTS` to a datagram
  socket the caller bound beside the process store (or, where that path
  is too long for a socket address, in `/tmp/fwe-<uid>-fd`, which only
  the user can use).
- **Priorities, policies and limits** (`crates/kernel/src/sched.rs`,
  `rlimits.rs`) are kept in the record with Linux's checks; how each maps
  to the host:
  [linux-on-macos.md](linux-on-macos.md#time-scheduling-and-limits).
  `RLIMIT_NPROC` counts the tasks (threads) of the user's fwe processes:
  each process keeps its real user and thread count in a word of the
  process store, so a check reads one word per process, and only a count
  at the limit looks at which of them are alive.
- **Core dumps** (`crates/kernel/src/coredump.rs`): a signal whose default
  dumps core leaves an ELF core (the thread's registers, the process, and
  the mappings Linux's default `coredump_filter` dumps, less memory given
  `MADV_DONTDUMP`), named by `kernel.core_pattern` and `core_uses_pid` and
  cut short at `RLIMIT_CORE`. The host's own core limit is 0.
- **End status:** a process a signal ends leaves its Linux wait status in
  its entry (`procreg::ending`), so its parent reads the signal and core
  bit Linux would report, even for a signal the host lacks.
- **POSIX timers** (`crates/kernel/src/posixtimer.rs`): a thread of fwe's
  per process ([linux-on-macos.md](linux-on-macos.md#time-calls)).
- **Orphans** ([linux-on-macos.md](linux-on-macos.md#orphans-and-reapers)):
  a reaper's `SIGCHLD` for an adopted process is raised inside the reaper
  (pending with a child's `siginfo`; disposition, mask and `SA_NOCLDSTOP`
  act on it), not sent through the host, where a held one would absorb
  it. It replaces the former parent's while that is pending, and absorbs
  one after it, as Linux sends them. An orphan keeps the adopter it had
  when its parent ended.

## Threads and futexes

A guest thread is a host thread running guest code, scheduled by the
host; fwe adds Linux's thread identity and futexes
([linux-on-macos.md](linux-on-macos.md#threads-clone-and-futexes)).
Guest threads run at the host's user-interactive quality of service, so
a busy host wakes them on time, as Linux wakes a sleeping task. A thread
whose policy is `SCHED_FIFO` or `SCHED_RR` (`crates/kernel/src/sched.rs`)
takes the host's time-constraint policy, its audio threads': a
user-interactive thread can still wake tens of milliseconds late on a
loaded host (a 2 ms sleep woke up to 97 ms late on CI's runners, where a
time-constraint one never woke 20 ms late), and a sound server's
real-time thread then misses its cycle. A new
thread starts with its creator's thread pointer (without
`CLONE_SETTLS`), name, signal mask and floating-point control and status
registers.

**Thread ids:**

- The main thread's is the pid. Every other thread takes a number, its
  `Tid`, from a counter all fwe processes share, numbered from 100000
  (past every macOS pid, so a thread number never names another process)
  and wrapping below 4194304: the number Linux's initial pid namespace
  gives it.
- Outside a pid namespace of fwe's, the `Tid` is also its thread id. In
  one, its thread id is a number of the namespace, whose record keeps the
  `Tid` beside it, so a caller's number for a thread is translated to the
  `Tid` and back.
- `Tid`s are taken in blocks of 64, each block's process recorded in the
  process store. A process that has had more than its main thread
  publishes its threads' `Tid`s and robust-list heads in entries of its
  own there, which `/proc/<pid>/task`, `cgroup.threads` and
  `get_robust_list` read in the reader's numbers.

**Futexes** (`crates/kernel/src/futex.rs`) wait outside the kernel lock.

- A wake takes waiters oldest first and marks each woken, so it reports
  exactly how many it woke.
- `FUTEX_WAIT_BITSET`/`WAKE_BITSET` match by bits; `FUTEX_CMP_REQUEUE`
  moves waiters.
- `FUTEX_WAKE_OP` changes its second word with a compare-and-swap loop and
  wakes that word's waiters too when the old value meets its comparison.
- `futex_waitv` waits on up to 128 at once, private ones in the process's
  queues and shared ones in the shared table, and returns the index of the
  one woken.
- Waiters check every 20 ms for a signal they would take, and return
  `EINTR` for it.

**Priority-inheritance futexes** (`FUTEX_LOCK_PI`, `LOCK_PI2`,
`TRYLOCK_PI`, `UNLOCK_PI`): the word holds its owner's thread id.

- A lock takes a word with no owner (`FUTEX_OWNER_DIED` kept). Otherwise
  it marks it `FUTEX_WAITERS` and waits in the same queues and table, with
  its thread id and no bits, so no wake takes it.
- An unlock hands the lock to the oldest waiter, writing its thread id
  with `FUTEX_WAITERS`, as Linux does; a shared slot is held while the
  word changes.
- A waiter whose owner has gone takes the lock (Linux's
  `exit_pi_state_list`).
- A lock a signal interrupts runs again after the handler, `SA_RESTART` or
  not (`signal::restarts_always`).
- The host schedules no thread by its priority for the guest, so no owner
  is lent one.

**Shared futexes** (`crates/kernel/src/sharedfutex.rs`): waiters are in a
slot table every fwe process maps, keyed as Linux keys the page: a shared
mapping of a file by the file's device, inode and offset (from the
process's record of its mappings); other shared memory by Mach memory
object and offset; private memory by process (or address-space group)
and address. A slot carries a generation, so a wake never claims one
freed and reused; a dead owner's waiting slot is freed by the next process
that looks (not one being filled in, whose owner is still its last one's
until its taker writes its own). A waiter takes the first free slot, and
the header keeps the highest slot ever taken, which bounds a wake's
search. Taking a slot, and holding one while a requeue or a
priority-inheritance hand-off moves it (which every wake waits for), are
each one step to a guest's `SIGKILL` (`host::kill_waits_for`): a process
killed partway would leave a slot taken, or held, for good
([verify/tla/FutexTable.tla](../verify/tla/FutexTable.tla)).

**Robust futex lists** (`set_robust_list`): as a thread ends, and for
every thread as its process ends (by `exit_group`, a signal's default
action, `SIGKILL`'s too, or a fault) or runs another program, each word
on its list it still owns is marked `FUTEX_OWNER_DIED` (by a
compare-and-swap that survives a fault in guest memory) and a waiter
woken, as Linux's `exit_robust_list` does. A process that ends holds its
other threads out of the program's code first, so none changes its list
as it is walked, as Linux's threads leave user mode before each walks its
own; one thread ends the process, and another that comes to its own end
meanwhile waits for it (`procstore::end_alone`); it dies once no thread
holds a lock of shared memory
([verify/tla/ProcessEnd.tla](../verify/tla/ProcessEnd.tla)). Each thread's list is in its
registry entry for the process's other threads, and in the process store
for other processes' `get_robust_list` (by host pid for a main thread, by
number for another), cleared as the process starts and ends.

## Signals

The Linux side (numbers, dispositions, frames, sending) is in
[linux-on-macos.md](linux-on-macos.md#signals), and how a host signal
reaches the guest in
[linux-on-macos.md](linux-on-macos.md#host-signals). The machinery is in
the kernel crate (`crates/kernel/src/signal.rs`, `thread.rs`,
`signote.rs`), fed by the backends' handlers.

### Pending signals and the host

- **Pending sets** are atomics in host thread-locals (the host handler
  records into them), registered by tid so another thread can target one.
  - Each signal's slot is claimed by a compare-and-swap of its state
    (empty, written, full or being taken), so posts and takes from many
    threads and handlers at once (every thread takes from the process's
    set) take each signal once, with the `siginfo` it was posted with.
  - A take blocks its thread's host signals while it holds a slot, so a
    post that finds the slot being taken waits only on another running
    thread.
  - A post that finds a standard signal pending, or being written, is one
    with it. A real-time signal already pending is queued behind it, with
    its own `siginfo`, in a lock-free pool the process's sets share (4096
    entries), oldest first.
- **`RLIMIT_SIGPENDING`** bounds a count of the signals pending in the
  process: each number pending and each queued, with one for each POSIX
  timer, as Linux allocates its signal with it. Past it, a real-time
  signal sent with a code other than `SI_USER` (`sigqueue`, `tgkill`) and
  `timer_create` fail with `EAGAIN`; a `kill`'s is merged into the one
  pending; one another process queued in the mailbox is left there until
  room is freed (a signal taken, a timer deleted). The handler marks the
  hold before it looks for room, and whatever frees room clears the mark
  and wakes the process (a process-directed wake, which a thread not
  blocking it takes): a TLA+ spec of the hold,
  [verify/tla/SignalHold.tla](../verify/tla/SignalHold.tla), shows none
  stays queued for good, and each other order stuck.
- **fwe's handlers** start and end with every signal blocked, so the
  backend always knows whether it interrupted guest code or its own. Each
  thread otherwise runs under a host mask that blocks only the
  guest-blocked signals the host acts on itself. A handler that
  interrupted fwe only records the signal. That code might be in the host
  allocator, so nothing there allocates or frees (`host::NoAllocation`
  marks it; a debug build's allocator ends the process if something does,
  so the tests find it). Calls that might allocate are split from those
  that cannot (`procstore::mailbox` finds a mailbox, `mailbox_or_make`
  can make one; `signote::continuing_own` beside `continuing`).
- **Host masks put back by scope:** a change of a thread's host mask for a
  scope is a `host::MaskGuard`, which puts the mask back as it is dropped,
  on every path out (`sigsuspend`'s and `sigtimedwait`'s checks, a call's
  temporary mask, a fork, a stop). A change for good is one of `host.rs`'s
  named calls. `clippy.toml` refuses `libc::pthread_sigmask` and
  `libc::sigprocmask` anywhere else.
- **Guards:** an inaccessible `host::GUARD` lies below fwe's own stacks
  (each thread's signal stack, and its gate's stack below the gate's
  block), and on each side of the shared memory of every fwe process (the
  process store, the file store's arenas) (`host::map_stack`,
  `host::map_shared_guarded`). A stack that overflows (a handler nested
  without bound, a guest thread's stack made with no guard of its own)
  faults there and its process ends, instead of writing over the mapping
  beside it, which can be memory every fwe process shares.
- **Parked signals:** a process-wide signal the host holds can sit on a
  thread running fwe's handlers. A native thread entering a system call
  with such a signal parked on it, one the guest catches, takes it off the
  host and records it against the process, and the others are woken. The
  look is a host call: a call that neither waits nor reads signal state
  (ids, clocks, futex wakes) looks at most every 100 µs, every other call
  each time.
- **Wake pipes:** every host signal a thread takes writes a byte to that
  thread's pipe (`thread::poke_wait`). The sleeps, `poll`, `select` and
  the `epoll` waits watch it beside the guest's descriptors
  (`thread::wait_ready_ns`), so a signal landing between the check for
  pending ones and the host wait still ends the wait; for `poll` and
  `select`, `wait_ready_urgent_ns` also watches TCP sockets for urgent
  data on the thread's kqueue. Their time is kept by a kqueue timer of the
  thread's with `NOTE_CRITICAL`, which the host does not coalesce. A futex
  wait close to its deadline sleeps the same way, a wake writing to its
  pipe.
- **Before a re-exec,** the whole guest mask goes on the host, and pending
  signals the guest blocks are re-raised on the thread, which the host
  `execve` keeps.
- **Frames** are built as Linux builds them
  ([linux-on-macos.md](linux-on-macos.md#dispositions-masks-and-frames)):
  a handler already on the alternate stack continues from its `sp`; the
  `rt_sigreturn` trampoline is mapped by the backend at startup.

### Between processes

- **One process per host signal:** a host process is a `HostPid`
  (`crates/kernel/src/ids.rs`), a pid above 0. The host's `kill` is
  reached only through `host.rs` with one (`kill_process` for fwe's own
  ends, `signal_named` for the guest's, `probe` to ask whether a process
  is there), so no number fwe holds reaches a process group or every
  process on the host. A guest's group or `kill(-1)` is sent to each
  member. `clippy.toml` refuses `libc::kill` anywhere else.
- **The wake signal:** a signal recorded without a host signal
  (real-time, emulated faults, caught `tgkill`) wakes its target thread,
  or every thread, with `SIGEMT`. Another process is sent it only if it is
  a live fwe process, one with a record (`host::kill` checks every send):
  the host's default action for `SIGEMT` would end any other.
- **Mailboxes:** a pool of 4096 in the process store. A pid gets one from
  its first sender (most processes are sent nothing), and gives it back
  with its record, or when the pool is full and its process is gone.
  - Signals the host lacks are queued in the target's mailbox (up to 64,
    with sender, code and value) and the target woken with `SIGEMT`; its
    wake handler moves them onto its pending sets.
  - In the order sent (`signote::drain`): one drain at a time per process
    (one asked for meanwhile is left to the one under way, which looks
    again), and a drain takes only what was ticketed before it began
    looking, none behind one still being written. A sender's next signal
    can land in an entry the look has passed; its wake brings the next
    drain.
  - A send (the entry claimed, written, and the target woken) is one step
    to a guest's `SIGKILL` of the sender, whose relay waits for it, as
    Linux's `kill` is done before its caller dies
    ([verify/tla/Mailbox.tla](../verify/tla/Mailbox.tla)). An entry a
    sender the host itself killed left half written is taken back by the
    next drain once the sender is a zombie or gone.
  - One for a thread of another process (`tgkill`, ptrace's attach) is
    queued with the thread's `Tid` and posted to that thread through a
    table of the threads' pending sets, by `Tid`, which the handler reads
    without a lock.
- **Sender notes:** a sender of a host signal writes a note in one of
  eight slots per signal in the target's mailbox (pid, uid, time, and for
  `SI_MESGQ` the code and value), a free one or else the oldest. The
  target's handler takes the note of the sender the host names, or the
  oldest. Each slot and queue entry is claimed and taken by a
  compare-and-swap of a word holding a generation (for the queue, its
  ordering ticket) and the sender, so the handler takes notes without a
  lock, whatever its thread was doing.

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
sequenceDiagram
    participant S as sender
    participant M as target's mailbox
    participant T as target's handler
    alt signal the host has
        S->>M: sender note
        S->>T: host signal
        T->>M: take the note
    else signal the host lacks
        S->>M: queue signal,<br/>code, value
        S->>T: SIGEMT
        T->>M: move queued signals<br/>to pending sets
    end
```

### Stops

Stops (`SIGSTOP`, the default action of `SIGTSTP`, `SIGTTIN`, `SIGTTOU`,
`cgroup.freeze`) take no lock with them.

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
sequenceDiagram
    participant O as other threads
    participant S as stopping thread
    participant M as its mailbox
    participant P as parent
    S->>O: publish the stop, hold<br/>the program's code, wake
    O->>M: each parks on park_word<br/>at its signals
    S->>S: wait until none runs<br/>the program's code
    S->>M: note the stop
    S->>P: SIGCHLD through<br/>the parent's mailbox
    S->>M: park on park_word
    Note over O,M: a continue, a kill or<br/>an attach wakes each
```

- **The other threads:** each woken comes to its signals (one in the
  program's code in its wake's handler, one in a host call as the call
  ends), where it sees the stop and parks, holding no lock, as the
  stopping thread does (`signal::park`). One with nothing to deliver (a
  call through the gate) is held at its entry into the program's code
  (`quiesce::hold`), which sends it to its signals first. The stop is
  published before the hold, and each thread marks itself in the
  program's code before it reads the hold, so none runs the program's
  code through the stop ([verify/tla/JobStop.tla](../verify/tla/JobStop.tla),
  [verify/tla/GroupStop.tla](../verify/tla/GroupStop.tla)).
- **Where a process stops:** only where each thread takes its signals, at
  the end of a call or in its handler, where it holds no lock of shared
  memory (`procstore::Holding`: the process store's records and areas,
  the file store's arenas, the shared records, the seqpacket locks); one
  that holds one goes on to let it go first. A fork child counts none of
  the locks its parent held: a group member's child keeps its copy of the
  group's lock held for the parent (`keylock::Held::leave_held`), not as
  its own.
- **`SIGSTOP` between fwe's processes** goes through the mailbox, dated by
  the target's count of `SIGCONT`s, so a stop sent before the latest
  `SIGCONT` is not taken, traced or not (Linux's `do_signal_stop`). The
  count a pending stop signal was sent at is kept beside that count in the
  process's mailbox: a new process starts both afresh, an `execve` keeps
  both.
- **The stop is fwe's** (`signal::begin_group`, `signal::park`), as Linux's
  group stop:
  - The stopping thread publishes the stop under the kernel lock, holds
    the program's code and wakes the others, then parks without the lock.
  - It waits until none of them runs the program's code (each thread's
    flag of `crates/native/src/quiesce.rs`), waking again any still
    there: Linux tells of a group stop only once every thread has
    stopped.
  - It notes the stop in its mailbox (its signal, and a count of stops and
    of continues, which a `wait` takes each once) and tells its parent
    with `SIGCHLD` through the parent's mailbox.
  - Each thread sleeps on a word of its mailbox that every continue, every
    `SIGKILL` and every tracer's attach move on and wake
    (`signote::park_word`), taking the signals queued for the process
    each time it looks. One thread takes the queue out at a time, and one
    that posts a signal to another thread moves the word on after it, so
    a thread whose look came while another took its signal out wakes to
    see it.
  - A continue ends the stop: the first thread to see it lets every
    thread back into the program's code and tells the parent, once. A
    tracer's attach takes only its thread out of the stop, which then
    stops for the tracer's `SIGSTOP` (or, seized, a group-stop), and runs
    on once resumed; the others stay stopped. A thread traced as the stop
    begins stops for its tracer once, a group-stop. A `SIGKILL` ends the
    process from the stop as from anywhere: its relay, pending on the
    host, ends the sleep, and so does its posting for the process by
    whichever thread the relay landed on, which moves the word on, so a
    look between the two misses neither
    ([verify/tla/StopKill.tla](../verify/tla/StopKill.tla)).
- **A parent's `wait`** for stops or continues (`WUNTRACED`, `WSTOPPED`,
  `WCONTINUED`) looks at its children's mailboxes beside what the host
  reports (`reaper::take_own_change`), woken by any `SIGCHLD`, whichever
  of the process's threads it comes to (`reaper::wake_waiters`); an
  adopter's watcher sees an adopted one's.
- **Host stops:** only a process whose parent is a living process that is
  not fwe's (the first of a run, under a shell that needs to see it stop)
  stops on the host, which then ends the stop at the host's `SIGCONT`
  alone, once none of its threads holds a lock of shared memory (a thread
  that holds none takes none meanwhile, `procstore::stop_holding_nothing`).
  macOS's own stop can leave a process suspended though shown as
  running when a `SIGCONT` comes as it stops (macOS sets the process
  stopped before it suspends it).
- **The host's `SIGCONT`** is caught: one from a process that is not fwe's
  (a shell's `fg`, a host `kill -CONT`) is the guest's `SIGCONT`, and ends
  a stop of fwe's too. fwe's own processes send the guest's through the
  mailbox (`signal::host_continued`).

### ptrace

`crates/kernel/src/ptrace.rs`. macOS lets no process read another's
memory or threads, so a tracee does its tracer's work itself.

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
sequenceDiagram
    participant E as tracee
    participant M as mailbox page
    participant R as tracer
    E->>M: stop: wait status,<br/>registers, siginfo
    E->>R: generation, SIGCHLD,<br/>wake signal
    R->>M: wait4 reads the stop
    loop until told to go on
        R->>M: request
        E->>M: result
    end
    R->>M: go on, with a signal
    E->>E: resume with the<br/>registers left
```

**The mailbox** is a page per traced thread in the process store, kept
while its tracer lives. It is named by the host pid for a main thread and
the `Tid` for another, so tracers in pid namespaces whose threads have
the same numbers never share one. It names the thread's process and
holds the stop's wait status, the general and FP registers, the
`siginfo`, the options, and one request at a time with its result,
handed over through shared host address waits. A tracee detached or
ended marks it so, and its tracer frees it as it next looks, so no
tracer's request lands in a page made again for another tracee. A page
is made, made over to another tag and freed only under the store's lock
for its pages, a free only while the page is as its freer saw it: a
tracer freeing the mailbox an ended tracee left, or a process finding a
page whose owner is gone, never frees the page a new tracee given the
same pid links meanwhile. A stopped tracee serves a request only while
its tag still names its page.
`PTRACE_DETACH` returns once the tracee has marked it, as Linux unlinks
the tracee in the call: an attach right after it finds the tracee
untraced.

**Stops:** a tracee stops for a signal about to be delivered (every one
but `SIGKILL`; the host catches even ignored ones while traced, and
`SIGSTOP` sent to a tracee becomes fwe's), a fault (a breakpoint's
`SIGTRAP`), the program after `execve` (or the exec event), and each
system call's entry and exit under `PTRACE_SYSCALL`. It writes its state,
tells its tracer (the page's generation, `SIGCHLD` and the wake signal)
and serves requests until told to go on, with the signal the tracer
chose and the registers as the tracer left them. A stop is made under the
kernel lock and served without it (`ptrace::Stop`,
`KernelLock::serve_stop`), as Linux stops a task only on its way back to
user mode: the process's other threads go on, and each stops for its
tracer in its turn. The exit event's stop is the exception, served
holding the lock as the process ends.

**The tracer:**

- reads and writes registers, `siginfo`, options and the signal mask in
  the mailbox (`PTRACE_GET_SYSCALL_INFO` too, from the registers and
  whether the stop is an entry or exit);
- asks the tracee for memory: `PEEK`/`POKE`, and up to 2 KiB at a time for
  another process's `/proc/<pid>/mem` and `process_vm_readv`/`writev` of a
  stopped tracee, written as `/proc/self/mem` writes (code too, its
  instructions fetched afresh, in the VM as well);
- in its `wait4` and `waitid`, sees a tracee's stop from the mailbox
  before the host's children, looking again as tracees stop. They also
  report the end of a tracee that is not its child, which the tracee
  leaves in its mailbox, even once the tracee is gone. A child's group
  stop is not reported to a parent that traces it: the child stops for it
  as a tracee, and that stop is reported once, as Linux's `wait` hides the
  group stop from such a parent;
- in a wait for a process group, matches a traced thread by its process's
  group; a wait for a thread looks only at its mailbox (it is no host
  child).

The rest:

- **Events:** a fork, vfork or clone a tracer follows
  (`PTRACE_O_TRACEFORK` and the like, or `CLONE_PTRACE`) stops the parent
  with the event (`CLONE_PTRACE` alone raises none) and starts the child
  traced, stopped by `SIGSTOP`, with its parent's options.
  - The child is the tracer's before the clone returns, as Linux's
    `ptrace_init_task` links it. What it is to be traced with is the
    forking thread's, so another thread's fork meanwhile is not followed.
  - The native fork's parent makes its mailbox while the child waits to go
    on (`ptrace::link_child`); the VM's child links itself from the fork's
    snapshot before it tells its parent it is ready.
  - A followed thread (`PTRACE_O_TRACECLONE`) starts traced the same way,
    stops on its own while the process's other threads go on, and its end
    is reported by its tid.
  - The exit event comes before a process ends, and `PTRACE_O_EXITKILL`
    ends a tracer's tracees with it.
- **Seizing** (`PTRACE_SEIZE`) marks the mailbox seized and nudges the
  tracee with a `SIGSTOP` of fwe's own queue and code, which no guest
  sees, ending a wait it is in (the call restarts), so it starts being
  traced without stopping.
  - `PTRACE_INTERRUPT` sets a word and nudges it the same way: it stops
    with `PTRACE_EVENT_STOP` and `SIGTRAP`, at once or as soon as its
    current stop ends.
  - A tracee's group-stop is its tracer's: an event stop with the stop
    signal for a seized tracee, the signal's stop for an attached one,
    ended as the tracer restarts it.
  - Under `PTRACE_LISTEN` a seized one stays stopped until `SIGCONT` comes
    (its count of continues moves on, or one is pending) or the tracer
    interrupts it, then reports `PTRACE_EVENT_STOP` with `SIGTRAP`.
  - A process or thread a seized tracee starts begins with that stop
    instead of `SIGSTOP`, and an `execve` stops it only for the exec
    event.
  - A pending guest `SIGKILL` ends any stop.
- **Single-stepping** plants fwe's breakpoint (`brk #0x4c59`) wherever the
  instruction can go next (a branch's target and the next instruction, a
  register's address), stops when one is hit, and puts the instructions
  back.
- **Attaching** makes the target's mailbox and sends `SIGSTOP` as fwe's
  to the thread attached to (a process's main thread, for an attach of
  the process, as Linux sends it to the task); the target starts being
  traced as it takes it. A thread of a process in a job-control stop
  starts being traced there, the others stopped still: its stop goes on
  as one its tracer sees (the `SIGSTOP`'s stop for an attach,
  `PTRACE_EVENT_STOP` for a seize), and its parent is told of no
  continue. Only a process of fwe's can be traced.
- **A tracer that ends** leaves its tracees detached: a stop its `wait`
  took goes on with no signal, one it did not take with the signal it was
  for, as on Linux.
- **Access** (`Kernel::may_access`, Linux's `__ptrace_may_access`), to
  attach (`ptrace`, `/proc/<pid>/mem`, `process_vm_readv`/`writev`,
  `pidfd_getfd`) or read (`get_robust_list`, a pidfd's namespaces), takes:
  - the target's real, effective and saved ids all equal to the caller's
    (its file-system ids for a `/proc` file), the target dumpable, and its
    permitted capabilities within the caller's; each else `CAP_SYS_PTRACE`
    in the target's user namespace;
  - to attach, Yama's `kernel.yama.ptrace_scope` too (1, the default: a
    descendant, or the process the target named with `PR_SET_PTRACER`; 2:
    `CAP_SYS_PTRACE`; 3: none);
  - the target in the caller's Landlock domain or one nested in it.
- **What others check of a process** is in its record
  (`procreg::Security`: capabilities, dumpable, named tracer,
  `no_new_privs`, seccomp), written when one of the calls that change it
  changed it. Dumpable is set again by `execve` (to 1, or to
  `fs.suid_dumpable` after an exec that changed the ids, gained
  capabilities or ran a program its caller cannot read) and lost to
  `fs.suid_dumpable` by a change of effective or file-system ids. An
  undumpable process's `/proc/<pid>` files are root's of its user
  namespace. `/proc/<pid>/status` shows `TracerPid` from the mailbox.

## Files

A file operation starts with a guest path or descriptor and ends with a
host call on a host descriptor. In between, fwe resolves the path in the
guest's root and mount table, keeps its own descriptors out of the
guest's reach, and translates what comes back. The per-call mapping:
[linux-on-macos.md](linux-on-macos.md#file-calls).

### Paths and mounts

- **The root** is a host directory (`fwe --root DIR`, else the host's
  `/`), with its mount namespace's table on it: by default the rootfs at
  `/`, and `/proc`, `/sys`, `/sys/fs/cgroup`, `/dev/pts`, `/dev/mqueue`
  and `/dev/shm`.
- **Resolution** (`crates/kernel/src/fs.rs`) goes component by component:
  symlinks followed by fwe (absolute targets re-rooted), mounts entered,
  `..` clamped at the process's root. `*at` calls start from where their
  descriptor was opened.
- **A trailing slash** names a directory, as on Linux: a lookup follows a
  final link and finds anything else `ENOTDIR`; a call that removes or
  renames the name needs a directory there, and one that makes a file
  there finds `ENOENT` (or `EEXIST`).
- **Fast paths:**

  ```mermaid
  %%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
  flowchart TD
      p["guest path"] --> q{"under no mount but the<br/>root's, no search<br/>permission to check?"}
      q -->|yes| one["one host call from the root:<br/>stat or open to read"]
      q -->|no| walk["walk: each run of plain<br/>names crossing no mount<br/>in one host openat"]
      one -->|"host refuses:<br/>a link on the way"| walk
      walk -.->|"the link learnt:<br/>next time through it"| one
  ```

  - A run of plain names that crosses no mount is looked up in one host
    `openat` (`O_NOFOLLOW_ANY`, opened to search, not to read).
  - A path under no mount but the root's, needing no search permission
    checked, is found in one host call from the root: a `stat`
    (`AT_SYMLINK_NOFOLLOW_ANY`), or an open only to read or name the file
    (`O_PATH`; `O_NOFOLLOW_ANY`) of a regular file or directory whose mode
    and owner are the host's and that is not one of fwe's device nodes,
    while no lease is held. An `O_PATH` open without `O_DIRECTORY` looks
    at the name first (`fstatat`), so a FIFO is never opened. A node's
    `stat` is its device's. That `stat` comes before the look for fwe's
    own files, which it never reaches (it crosses no mount or link).
  - With no root filesystem, the links at the top of macOS's sealed system
    volume (`/tmp`, `/var` and `/etc`, into `/private`) are followed
    without reading them.
  - Another link on the way, which the host refuses (`ELOOP`), is learnt
    (`fs::links`): the first link the walk would follow, its target read
    from its directory opened with no link followed on the way. A later
    lookup through it looks at the link with one call that follows none,
    and if it is the same file, unchanged (device, inode, change time),
    looks up its target's path with the rest after it in one call; a link
    changed is forgotten and walked. Wine's way to every file
    (`dosdevices/z:`, a link to `/`) so takes two calls, not a walk.
  - A `readlinkat` of a name the one-call lookup reaches is one `fstatat`
    that follows no link: `EINVAL` for a name that is no link, as musl's
    `realpath` asks of each name of a way; a link is read from its
    directory, opened with no link followed on the way.
  - An `openat` resolves its path once: the look for a FIFO to wait for,
    made without the kernel lock, hands its resolution to the open while
    the view it was made in (root, working directory, mount table) is
    unchanged.
- **Mount origins** (`crates/kernel/src/fdmarks.rs`): every open file
  remembers the mount it came through, followed through `dup`, `close`,
  `fork` and `execve` and dropped once the descriptor names another file.
  `fstatfs` reports that mount, `/proc/self/fd` its path, and a
  `/proc/self/fd/N` link reaches the file after the mount or path is gone.
- **Mount flags on paths:** read-only mounts fail writes with `EROFS`
  (devices, FIFOs and sockets still open for writing; a socket's node is
  not made; fwe's `/proc` and `/sys` files are not written through one).
  A bind mount keeps its source's per-mount flags (read-only, `nosuid`
  and the rest; an unbindable submount stays behind), which a remount
  changes. A rename or link across mounts fails with `EXDEV`; removing a
  mount's root, with `EBUSY`.
- **`openat2`** (`crates/kernel/src/openat2.rs`) walks the path itself for
  its `resolve` rules (no symlinks, no `/proc` magic links, no mount
  crossed, nothing above the directory, the directory as the root), then
  opens what it reached as `openat` would.
- **A host symlink into fwe's `/proc` or `/sys`** (`/etc/mtab`, say) is
  opened and `stat`ed as the file it leads to.
- **`/dev/shm`** is reached by any path that leads there, symlinks
  included, whether or not the rootfs has a `/dev`; its files report their
  `/dev/shm` path.

### Descriptors

Guest descriptors are host descriptors, so I/O is direct. The work is in
keeping fwe's own descriptors apart and Linux's limits exact
(`crates/kernel/src/fdtable.rs`):

- **fwe's own descriptors** (the rootfs handle, which every process holds,
  pipe ends behind eventfd and signalfd, a vfork parent's pipe, the signal
  mailbox, in the VM every file mapping's file) live in a reserved range
  from just above the guest's up to the host's limit. No limit the guest
  sets reaches them, and `/proc/<pid>/fd` leaves them out. Every process
  holds the range's first descriptor, so the host's `close` of one of
  fwe's finds the next one open close by rather than looking down slot by
  slot.
- **Limits:** at startup fwe raises its host soft limit as far as macOS
  allows and gives the guest a virtual `RLIMIT_NOFILE`: soft 1024, hard
  leaving fwe an eighth of the host's descriptors, at least 64 and at most
  8448, as many as LTP's `pipe15` opens: the whole 8448 with the 10240 a
  Mac gives a process with none of its settings changed, which leaves fwe
  1792. The cap is for the host's fork:
  the host's table grows to the highest descriptor, a host `fork` copies
  it all and the child's end walks it, each thousand slots about 2.5 µs.
  The soft limit holds as on Linux: a new descriptor at or above it is
  closed again and the call fails with `EMFILE` (`dup3` onto one with
  `EBADF`, `F_DUPFD` from one with `EINVAL`).
- **The guest never reaches the range:** `close_range(3, ~0)`, closing up
  to the limit and listing `/proc/self/fd` stop below it; a call naming
  one fails with `EBADF`, as does `dup2` onto one. Root can raise the
  limit past it, up to `fs.nr_open`, as Linux allows; the guest's
  descriptors stay below it. When the range is full, what needed one
  fails as Linux would (`EMFILE` for an `eventfd`, `ENOMEM` for an `mmap`,
  `EAGAIN` for a `fork`).
- **A new descriptor is the lowest free number:** the directory fwe holds
  while resolving a path is moved into the reserved range first. A
  descriptor of fwe's made outside the kernel lock at the lowest free
  number (a file port a group member's helper receives) is moved into the
  range under a lock the guest's `close`, `dup2`, `dup3` and `close_range`
  share (`fdtable::made_aside`), so none closes or replaces it meanwhile.
- **An `O_CREAT` open** that macOS fails with `ENOENT` because another
  process is unlinking the name is retried. One without `O_EXCL` of a
  name another process makes after fwe looked at it opens the file that
  is there, as Linux's does
  ([verify/tla/OpenCreate.tla](../verify/tla/OpenCreate.tla)).
- **`O_PATH`** descriptors are marked and refused what Linux refuses
  (`EBADF`). An `O_PATH` open of a FIFO, a device or socket the host
  cannot open, or a symlink itself is a stand-in that names the file: its
  `fstat` (kept mode and owner too), `readlinkat`, `faccessat2`,
  `utimensat`, `fchownat` and `fchmodat2` (`AT_EMPTY_PATH`),
  `name_to_handle_at` and fdinfo are the file's, and its `/proc/self/fd`
  link reopens it. One of a link in fwe's `/proc` or `/sys` names that
  link.
- **Per-descriptor `fcntl` state** (`crates/kernel/src/fdstate.rs`): owner
  thread, `F_SETSIG`'s signal, `F_CREATED_QUERY` and pipe sizes
  (`F_SETPIPE_SZ`, `fs.pipe-max-size`), checked as Linux checks them. A
  host `SIGIO` for a descriptor with a chosen signal arrives as that
  signal, with `si_fd` and `si_band`.

### Modes, owners and permissions

- **Modes** (`crates/kernel/src/modes.rs`):
  - A mode that denies its owner, or set-ID bits (which the host drops
    from a file of a group its user is not in, and on any write), is kept
    in `org.fwe.mode`, the file flagged `UF_NODUMP`; `stat` reports it.
  - A regular file `open` makes has its mode itself on the host where only
    the owner's read or write bits are denied (a repository's read-only
    objects, which are never written again). Such a file, or one made by
    something else, is converted the first time the host refuses what fwe
    allowed (an open, an attribute, a kept owner).
  - The kept mode and owner are read once a process per file and change
    time. Attributes are read and written by path, from the directory
    where the path is too long.
  - A write by a caller without `CAP_FSETID` clears a file's set-ID bits,
    as on Linux: through any descriptor of the file, a `truncate`,
    `fallocate`, `copy_file_range`, `sendfile` or `splice` into it, or a
    shared writable mapping of it, as it is made.
- **Owners** (`crates/kernel/src/owners.rs`):
  - A file whose owner is not root (fwe's user) keeps it in
    `org.fwe.owner`, under the same flag; `stat` reports it. A new file is
    its maker's (its file-system user, and group or a set-group-ID
    directory's), and `chown` changes the record under Linux's rules.
  - A new file, directory, node or link given more than the host gives it
    as it is made (an owner other than root, a mode kept) is made under a
    hidden name (`.fwe-making-`, left out of listings as `O_TMPFILE`'s
    are), given its owner and mode there, and renamed onto its name only
    if none is there (`RENAME_EXCL`, `fsops::make_whole`). Linux never
    shows a name before its owner is set; otherwise another process of the
    user making the same name, or making something in it, would find it
    root's and be refused.
  - A Unix socket node takes no extended attribute on macOS: its owner is
    a file in fwe's directory for the user, named by the node's device,
    inode and birth time (`crates/kernel/src/socketowners.rs`), removed
    with the leftovers once the node is gone.
- **Sockets themselves** (`crates/kernel/src/net.rs`): a socket is its
  maker's (the file-system ids that made or accepted it), every permission
  bit set until its owner's `fchmod`; `fstat` reports both, and a node
  `bind` makes takes that mode less the umask. They are kept by the host
  socket's inode number, in the process.
- **Inode flags** (`FS_IOC_GETFLAGS`, `FS_IOC_SETFLAGS`, and as XFS's
  `FS_IOC_FSGETXATTR`, `FS_IOC_FSSETXATTR`):
  - Immutable and append-only are the host's user flags of the same
    meaning, which it enforces. Setting them takes `CAP_LINUX_IMMUTABLE`,
    and such a file's extended attributes cannot change. An append-only
    file's times can be set to the current time (fwe lifts the flag for
    the change, which the host would refuse), not to a given time.
  - The no-dump flag (`chattr +d`) is recorded apart, in
    `org.fwe.nodump`, so the inode flags and `statx` report only the
    guest's, and changing them keeps the mark. The no-access-time flag
    (`chattr +A`) likewise, in `org.fwe.noatime`; a file with it is read
    as through `O_NOATIME`.
  - `O_NOATIME` (a descriptor's own; the host has none) leaves the access
    time as a `noatime` mount does.
  - Case folding (`FS_CASEFOLD_FL`, `chattr +F`) is reported for each
    directory of a case-insensitive host volume, whose names are looked
    up regardless of case and kept as made, as in ext4's case-folded
    directories; it is the volume's, so a change of it is `EOPNOTSUPP`.
    Wine skips its case-insensitive search of a directory that has it.
- **Permission checks** are fwe's (`creds::Access::permits`), by the
  owner's, group's or others' bits against the caller's file-system ids,
  `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH` passing them.
  - Checked: opening a file, `faccessat` (by the real ids unless
    `AT_EACCESS`, the walk too), changing a directory's entries (with the
    sticky bit's restriction, in an overlay too), searching each directory
    of a path, `chdir`, `chmod`, `utimensat`, extended attributes,
    `execve` (root too needs an execute bit) and `O_NOATIME` (owner only).
  - Checks outside the kernel lock (the path walk, a connect or send to a
    Unix socket's node, the directory a `bind` makes one in) use the
    credentials published after each system call (`creds::access`).
  - `fs.protected_symlinks` (an overlay's links too) and
    `fs.protected_hardlinks` act as
    [linux-on-macos.md](linux-on-macos.md#what-fwe-enforces) lists, read
    again only when a sysctl changes.
  - Without a root filesystem the host's own files and directories
    (root's, no owner kept) are left to the host's checks.
  - fwe's own umask on the host is 0: fwe applies the guest's umask.
- **Extended attributes** (`crates/kernel/src/xattr.rs`):
  - A list shows only Linux's namespaces; `trusted.` ones are hidden from
    callers without `CAP_SYS_ADMIN`; `user.` ones are for regular files
    and directories only.
  - Writing a `security.` one needs `CAP_SYS_ADMIN`, or `CAP_SETFCAP` for
    `security.capability`.
  - A `security.capability` value other than revision 2 or 3 of its size
    fails with `EINVAL`. It is kept as revision 3 for the root of a
    writer's user namespace of fwe's and read back as the reader's
    namespace sees it. It goes with a change of owner and with the first
    write to the file (any write call, a truncation, a copy or splice into
    it, a shared writable mapping) once this process opened it to write,
    by its host identity as a set-ID file is watched (`modes::CAPS_FILES`).

### fwe's file store

fwe's file store (`crates/kernel/src/filestore/`, `storeops.rs`,
`storenodes.rs`) holds the files of every tmpfs, of `/dev/shm`, of memfds
and of the cgroup tree.

- **Metadata:** a filesystem's names, inodes, owners, modes, times,
  attributes, flags, seals, holders and locks are in a shared memory arena
  of its own (`arena.rs`, `tree.rs`), changed under its lock. The lock
  names its holder's pid and is taken over from one the host killed
  holding it. A change is undone whole if its holder dies partway: before
  it overwrites what the arena held as it began, it keeps those bytes in
  the arena's journal, which it empties once the change is made; one that
  takes the lock over with the arena marked changing puts them back, last
  first ([verify/tla/ArenaRecovery.tla](../verify/tla/ArenaRecovery.tla)).
  What a change writes into memory it took from what was free needs no
  keeping, and pages a change gives back to the host go once it is made.
- **Data:** a regular file's data lies in host shared memory objects, its
  extents (`data.rs`). The first is sized to the file when it first holds
  data (at least 2 MiB), each further one as long as all before it, up to
  16 TiB in all. Each extent's object is sized to the end of its range and
  holds only that range, so a mapping maps it at the file's own offsets.
  Extents keep macOS's memory compressor small: it keeps a wired index of
  each object's pages sized to the object, so one object of 16 TiB would
  cost 64 MiB of it; that allocation fails and the compressor then panics
  the host. Each process that reads or writes the file maps the extents
  it needs; the pages are counted against the filesystem's size as they
  are first written.
- **Descriptors:** a guest's descriptor of a store file stands on
  `/dev/null`, which keeps the description's offset and status flags. The
  store keeps which process holds which file through which description
  (`desc.rs`), so a file with no names goes once its last holder lets go,
  a fork child holding what its parent held. A store file passed by
  `SCM_RIGHTS` to another fwe process is the same description; to a
  process of the host's (an X server), the data's object.
- **Path calls** in a store directory run Linux's checks in Linux's order
  (`storeops.rs`); a FIFO or socket made in one has a host node in fwe's
  private directory behind it. `stat` puts a store file on its
  filesystem's own device, which `/proc/<pid>/mountinfo` gives its mount,
  in page-sized blocks.
- **memfd** (`crates/kernel/src/memfd.rs`): a file with no name in the
  store's filesystem of memfds. `F_SEAL_SHRINK`/`GROW` are checked by
  every write, `ftruncate` and `fallocate`; `F_SEAL_EXEC` by `fchmod`. A
  mapping of a file with no name holds a descriptor of it
  (`maps::HeldFile`), so `mremap` and `remap_file_pages` map more of it
  as Linux's mapping, which holds its file, does.

### Pipes and copying

- **Copying** (`crates/kernel/src/splice.rs`): `splice`, `tee` and
  `vmsplice` copy, since the pipes are the host's. From a pipe they take
  what it holds, into one what room it has, waiting unless asked not to,
  without the kernel lock. A pipe's data is taken only as far as it can be
  written: all of it, the rest put back through a write end the process
  holds (as `tee` puts back all it copies), or else no more than the
  output takes at once. A pipe or socket with no reader fails with
  `EPIPE` before anything is taken.
- **Smaller pipes:** a pipe given less than the host's capacity holds no
  more. The writing process keeps the page buffers its writes made, as
  Linux fills them: a write's tail shorter than a page joins the last
  buffer if it fits whole; a read frees a buffer once it has read all of
  it. It learns how far reads have gone from the bytes the host pipe
  holds, and cuts each write to the room left, waiting while blocking. A
  full pipe is not writable to `poll`, `select` and `epoll`, which recheck
  it each millisecond.
- **Whole pipe writes** (`crates/kernel/src/pipelock.rs`): a write of up
  to Linux's `PIPE_BUF` (4096 bytes) arrives whole, never interleaved,
  where the host keeps only 512 whole. A pipe's writers take turns through
  a lock of that pipe's own in a page every fwe process maps (one whose
  holder has ended is taken over). A non-blocking writer writes whole or
  fails with `EAGAIN`.
- **FIFOs** (`crates/kernel/src/fifo.rs`): `epoll` and `ppoll` on a
  FIFO's read end wait in short slices and probe with `select` between
  them (reading nothing), reporting `POLLHUP` once the buffered data is
  read (once to an edge-triggered or one-shot `epoll` entry). `select`
  finds data and the writers' going alike, and the bytes waiting tell
  them apart. macOS forgets the writers' going, for every reader, at the
  first read of the FIFO that returns nothing (the end, or `EAGAIN` or
  `EINTR` as the last writer closes): after each such read of fwe's, the
  reader opens the FIFO to write and closes it, which marks the end again
  if no other writer is there and changes nothing if one is. A read of
  the FIFO that overlaps the two looks, by any thread of any fwe process,
  leaves the probe unsure, and the next slice looks again: each read of a
  named FIFO is under way, until the end is marked again, in an entry of
  a table every fwe process of the user maps (its process and the FIFO's
  key, of 256 slots its device and inode pick), and raises the slot's
  count of reads as it starts. An entry whose process has ended or is a
  zombie is freed by the probe that finds it, which marks the end again
  for the read that did not. A read asks the host whether its descriptor
  is a named FIFO's once for each file at the number (`close`, and each
  call that makes the number, forget it), and again on each read of a
  FIFO (verify/tla/FifoHangUp.tla). Each slice is an ordinary wait, which
  a signal ends and which moves a signal blocked for a `signalfd` onto
  it. An anonymous pipe, whose writers' going the host reports, is told
  from a named FIFO by its `fstat` (the host gives it no device), and an
  epoll set skips the sockets and pipes it recorded as such.
- **FIFO opens** (`crates/kernel/src/fs.rs`, `open_fifo_unlocked`): an
  open that waits for the other end runs without the kernel lock. As fwe
  keeps the end marked while any reader holds the FIFO open, a blocking
  reader's open takes data or an end there as its first end opened, or
  an end marked since by one put back, for writers gone before it, as
  Linux does: it waits for a writer unless one of fwe's opened the FIFO
  since (fwe's opens to write are numbered in the same table). Before it
  waits it marks the end itself and looks again for a writer that came;
  let through by another reader's marking
  (a writer's open, as any other), the end marked and no writer of fwe's
  since, it waits again. A reader opened with `O_NONBLOCK` while no
  writer is there is not hung up until a look finds one there or a writer
  of fwe's has opened the FIFO since, as Linux's (verify/tla/FifoOpen.tla).

### Other file state

- **`stat`/`statx`** are translated to the arm64 Linux layout; a mount of
  host files has in `mountinfo` the host device its files report.
- **`getdents64`** is built from `getdirentries`, re-reading from the
  directory position when translated entries outgrow the guest's buffer.
- **Programs run from a descriptor** (`execveat(fd, "", AT_EMPTY_PATH)`,
  `/dev/fd/N`, a `/proc/self/fd` path, as crun runs its sealed copy) are
  read through it. fwe keeps a descriptor of every running program, as
  Linux keeps a process's `exe_file`, which `/proc/self/exe` reaches
  whatever has become of the program's path (renamed, removed, or outside
  the root).
- **Record locks** (`crates/kernel/src/reclocks.rs`): macOS, as Linux,
  drops all of a process's record locks on a file when the process closes
  any descriptor of it, so fwe never opens a guest's file for its own
  ends. Its attributes, flags, times, `truncate` and an overlay's copy-up
  go by path (from the directory, `pthread_fchdir_np`, where the path is
  past the host's 1024 bytes). A process that has taken a record lock
  opens to read the whole way, never one host call that opens to look.
- **`O_TMPFILE`** (`crates/kernel/src/tmpfile.rs`): the file is made under
  a hidden name in its directory, which `getdents` and its link count
  leave out; `rmdir` of a directory holding only such names removes them.
  It is removed when the last of its maker's descriptors of it is closed
  or the maker ends (a fork child's close leaves it), or at once with
  `O_EXCL`. `linkat` gives it a name through `/proc/self/fd` or
  `AT_EMPTY_PATH`.
- **File handles** (`crates/kernel/src/handles.rs`): a handle names the
  host file system and inode, which the host turns back into a path
  (`fsgetpath`) for `open_by_handle_at`, so it survives a rename and goes
  stale (`ESTALE`) with the file or on another file system. A file fwe
  makes up has an identifier handle (`AT_HANDLE_FID`) only. The file is
  opened as `openat` opens it, at the path the caller sees it at: under
  the host directory of `mount_fd`'s mount (or an overlay's layer), at
  that mount's place, under the caller's root, and the same file there.
  Anything else is stale, so a handle never reaches past the guest's
  view.
- **Leases** (`crates/kernel/src/leases.rs`): a record all fwe processes
  share. An open or truncation that conflicts with a lease, as its holder
  has it, signals its holder and waits until the lease is released or
  downgraded, or for `fs.lease-break-time` seconds, after which the lease
  becomes what the break makes it (`EWOULDBLOCK` if non-blocking).
  Meanwhile its holder changes it only to what the break makes it or
  releases it (`EAGAIN` otherwise). A signal the opener takes ends the
  wait with `EINTR`
  ([LeaseBreak](../verify/tla/LeaseBreak.tla)).

### /proc and /sys

`/proc` and `/sys` are generated; which files exist and where their
contents come from:
[linux-on-macos.md](linux-on-macos.md#proc-sys-and-dev).

- **Serving:** a path in a `proc` or `sysfs` mount is answered by
  `crates/kernel/src/procfs.rs` (`procpid.rs` for another process's
  `/proc/<pid>`, `syscpu.rs` for `/sys/devices/system/cpu`) from an
  anonymous seekable descriptor. `crates/kernel/src/synthdir.rs` serves
  `getdents64`, `lseek`, `fstat` and `close` of the directories from an
  in-memory list. An unknown path is `ENOENT`.
- **Identity:** each entry has its mount's device number (as `mountinfo`
  gives it) and an inode number of its own, which `stat` and `getdents64`
  agree on: 1 for the filesystem's root, as Linux numbers `/proc`'s, and
  otherwise one made from its path, the reader's process named by its pid
  (`fs::synthetic_ino`). Tree walks (glibc's `getcwd` fallback, `find`,
  `du`) tell the entries apart by them.
- **Paths through a descriptor:** an open directory of fwe's is kept by
  its path in the mount namespace's view, so a path relative to it
  resolves in its mount whatever the root has become (Chromium's sandbox
  reads `/proc` through a descriptor it opened before emptying its root).
- **Ownership:** a process's `/proc/<pid>` and its contents are owned by
  its effective user and group (root's while it is not dumpable).
- **Another process's files** come from its records in the process store
  (it shares its mount namespace, root, working directory and limits
  there as they change) and the host. A zombie keeps its record until
  reaped, so its `/proc/<pid>` exists with state `Z` (the host answers for
  a zombie only in its `kinfo_proc`). A host process fwe did not start
  (outside a pid namespace any number names the host's, 1 its `launchd`)
  has what the host tells of any process: `stat`, `status` and `comm` from
  its `kinfo_proc` (its ids mapped as a file owner's are, so another
  user's are `nobody`'s), and `cmdline` from `KERN_PROCARGS2`, empty for
  another user's process, whose arguments the host keeps from fwe's.
- **`environ`** is the environment strings in the initial stack, between
  the arguments and `AT_EXECFN`'s string, read from memory (another
  process's as `process_vm_readv` reaches it); **`auxv`** the vector the
  program started with.
- **Thread names:** writing `comm` names the thread as `PR_SET_NAME` does;
  any thread of the process can name another so (`pthread_setname_np`).
  Each thread's name is in the thread registry
  (`crates/kernel/src/thread.rs`), inherited by a thread it starts and by
  a fork child, and published in the process store for
  `/proc/<pid>/task/<tid>/{comm,stat,status}`. `execve` names the thread
  after the last component of the path it was given.
- **The state in `stat`** is the main thread's: `S` while it waits in a
  system call a signal ends; `D` while the host brings in a page for it;
  `R` while it does fwe's own work, as a Linux task doing its kernel's
  work is not asleep. A host wait is the guest's only inside such a call:
  the calls that can block (`blocking_call`, the System V and message
  queue waits, `rt_sigtimedwait`, `wait4` and `waitid`) mark their thread
  as in one (`thread::InCall`), and a wait outside one (a `clone` waiting
  for the thread it made to start) is fwe's. Inside one, fwe's own work
  is waiting for one of fwe's locks, the host's reading and writing of
  fwe's records, or not yet having gone into the program (a fork's child
  whose making waits; `procstore::entered` marks it as it goes in). Both
  are marks in the process store (`procstore::Busy`, and the call's bit
  beside it), which also count the times they were set: read before and
  after the host's state, they tell a wait of fwe's, or a call, that
  began or ended between the two. A sleep or shared-word wait of fwe's
  takes a `Busy` (`Busy::sleep`, `shared::busy_wait_word`); one of the
  guest's is named so (`procstore::guest_sleep`,
  `shared::guest_wait_word`), and `clippy.toml` refuses
  `std::thread::sleep` elsewhere.
- **A thread's state** in `task/<tid>/stat` is the process's for the
  main thread, and another's its host thread's (`R`, `D` or `S`, as
  above: `S` only all through one call a signal ends with none of fwe's
  own work under way in it, by a count in its pending set the call and
  fwe's work (`procstore::Busy`) move on, and a count of that work)
  unless the process is stopped or ended. A
  thread is held by a reference to its port taken under the thread
  registry's lock (`host::HeldThread`), and asked about with the lock let
  go: a thread waiting for the registry (a `clone` recording the thread
  it made) would otherwise wait for the look itself.
- **`cpuinfo`** is Linux's arm64 format: BogoMIPS from the host's timer,
  the features of the hwcaps the program was given, the implementer and,
  for a chip Linux knows, the part from `hw.cpufamily`.
- **`/proc/net`** is `crates/kernel/src/procnet.rs`, for the reader's
  network namespace.
- **`/proc/sys`** is `crates/kernel/src/sysctl.rs`:
  - `fs.nr_open` bounds `RLIMIT_NOFILE` and the copy of a shared
    descriptor table `unshare(CLONE_FILES)` makes.
  - `net.core.somaxconn` caps `listen`'s backlog; `rmem_max`/`wmem_max`
    the socket buffers.
  - The `user.max_*_namespaces` limits are each user namespace's own (no
    limit in a new one until set, Linux's in the initial one). A new
    namespace counts against its maker's user namespace and each above it,
    and one past a limit, or a user namespace nested more than 32 deep,
    fails with `ENOSPC` (`crates/kernel/src/ns.rs`).
  - `vm.drop_caches` and `fs.pipe-user-pages-*` are kept and read back:
    the page cache and the pipe buffers are the host's.
  - `kernel.yama.ptrace_scope` at 3 and `kernel.unprivileged_bpf_disabled`
    at 1 stay so.
  - `hostname` and `domainname` are written as `sethostname` sets them.
- **`oom_score_adj`** is inherited; going below the last value a
  privileged process set takes `CAP_SYS_RESOURCE`.
- **`/proc/self/fd` links** name the file's guest path, or `pipe:[ino]`,
  `socket:[ino]`, `anon_inode:[eventfd]` and the like. Opening one reopens
  the file or, for an object with no path, duplicates the descriptor.

## Event descriptors and inotify

The Linux event descriptors are built on kqueues and pipes (mapping in
[linux-on-macos.md](linux-on-macos.md#waiting-and-events)):

- **epoll** (`crates/kernel/src/epoll.rs`):
  - `epoll_ctl` checks as Linux does, in its order (`EBADF`, `EPERM` for a
    regular file or directory, `EINVAL`, `ELOOP` for loops and nesting
    past Linux's limit, `EEXIST`, `ENOENT`).
  - A duplicate of an epoll descriptor is the same set: the tables know a
    set by one open number of it, which each duplicate maps to
    (`ALIASES`). Closing that number hands the set to a duplicate's, and a
    fork child gets its duplicates again.
  - The host's edge-triggered read filter fires after a read of a pipe
    too. An edge-triggered set reports a pipe's read end readable once it
    holds more than when last reported, less what the process has read
    through that descriptor since (`read_from`), so a write that refills a
    drained pipe is an edge, as on Linux.
  - Changes to a set and the taking of its events, with the disarming of
    the one-shot entries they report, are made one at a time (`SETS`), as
    Linux's epoll lock makes them: an `EPOLL_CTL_MOD` that re-arms an
    entry while another thread takes the set's events stays armed.
  - What a watched descriptor is (a socket, a pipe or FIFO, or another
    file), on which a report depends, is recorded as its filters are
    registered (`KINDS`). The host's `close` drops the filters, so a
    report always names the descriptor recorded, and a wait's reports
    look nothing up.
  - A mounts file (`/proc/<pid>/mounts`, `mountinfo`) reports
    `POLLERR | POLLPRI` once its namespace's mounts changed since it was
    opened or last polled (`crates/kernel/src/mountwatch.rs`: the
    namespace record's generation, checked in slices).
- **eventfd and timerfd** (`crates/kernel/src/specialfd.rs`) live in a
  process-global registry that `read`, `write` and `close` consult first.
  - An eventfd's counter is a host shared memory object with no name,
    mapped, with a lock word: a host fork's child keeps its parent's
    mapping, and a VM's fork child or a program an `execve` started maps
    it again. The counter counts its writes too: an edge-triggered set
    sees the eventfd readable anew on each, as Linux wakes its waiters on
    each, though the pipe holds its one byte throughout.
  - A duplicate (`dup`, `dup3`, `F_DUPFD`) is the same open file: an
    eventfd's holds the pipe's write end and the counter as the original
    does, and a timerfd's shares the schedule and the kqueue.
  - A fork child rebuilds the epoll and timerfd kqueues (one for a timerfd
    and its duplicates). A timer keeps its schedule, and one with an
    expiry due and unread is readable in the child at once.
- **NT synchronization objects** (`crates/kernel/src/ntsync.rs`,
  `/dev/ntsync`; `verify/tla/NtSync.tla`):
  - An open of the device is an instance, whose memory (a host shared
    memory object with no name) holds its lock and a slot for each wait
    that sleeps; each object it makes is an anonymous descriptor and a
    host shared memory object holding its state as one word. A process
    given a descriptor (`fork`, `SCM_RIGHTS`, `execve`) is given that
    memory with it, and the host frees it with the last descriptor.
  - Every change of an object is one store under the instance's lock,
    which a process takes over from a holder that has died. A wait takes
    what it waits for under the lock, or fills in a slot marked waiting
    and sleeps on the slot's word. A post serves the waiting slots that
    list the object, oldest first, under the lock: a wait whose owner
    runs and that can have what it waits for is given it, as Linux's
    driver hands objects to its waiters. A wait for all of objects the
    posting process does not all map is woken to try again itself (a
    pulse counting its event as set for that try).
  - A sleeper looks at its objects again at each slice's end, so a poster
    killed from outside fwe between its store and its serving leaves it a
    slice late, not asleep for good; a slot whose owner has gone is freed
    by the next process looking for one, and a process frees its own as
    it runs another program.
- **`EPOLLEXCLUSIVE`** (`crates/kernel/src/exclusive.rs`): a page every
  fwe process maps counts, for each pipe a set watches exclusively, its
  writes and the writes a waiter took. A set a write woke reports it only
  if it takes one; the others try again at each write counted from then on
  (the writer counts its write once the host's call returns, after the
  host woke every set). An edge-triggered set sees such a pipe readable
  anew when written to.
- **signalfd** (`crates/kernel/src/signalfd.rs`): a call interrupted by a
  signal moved onto a signalfd runs again.
- **inotify** (`crates/kernel/src/inotify.rs`): every fwe process's file
  calls raise Linux's events for a watched file and a file in a watched
  directory.
  - The events: open, access, modify, truncate, close (write or not),
    attribute changes, create, delete (for the last link `IN_ATTRIB`,
    `IN_DELETE_SELF`, `IN_IGNORED`), moves with one cookie,
    `IN_MOVE_SELF`, `IN_UNMOUNT` (for watches made in the mount namespace
    of the unmount).
  - The watches are a shared record naming each file by host device and
    inode. An overlay's file is named by the overlay and its lower file (a
    copy-up records that), so watches survive a copy-up.
  - A count in the process store of the times the record was made lets a
    file call cost one word's read while nothing is watched. The events
    the watches ask for, all together (`watched_events`, read again only
    when the record changes), let a call that raises none of them skip
    finding what it acts on.
  - Shared words of each instance (a cell of the process store) count
    what is queued (to `fs.inotify.max_queued_events`, then
    `IN_Q_OVERFLOW` once the rest is read) and keep the last event, so an
    identical one is merged.
  - `IN_ONESHOT`, `IN_EXCL_UNLINK`, `IN_MASK_ADD`, `IN_MASK_CREATE`,
    `IN_ONLYDIR`, `IN_DONT_FOLLOW` and the `fs.inotify.*` limits act;
    `/proc/self/fdinfo` lists the watches.
- **dnotify** (`crates/kernel/src/dnotify.rs`): an `F_NOTIFY` watch is a
  watch in inotify's record naming its owner and descriptor, so the same
  events reach it. `DN_RENAME` hears a rename within the directory only,
  as on Linux.
- **AIO** (`crates/kernel/src/aio.rs`): `io_submit`, `io_getevents` and
  `io_cancel` run without the kernel lock; a context is not a fork
  child's.

## IPC

System V IPC, POSIX message queues and keys are fwe's own, kept in shared
records ([linux-on-macos.md](linux-on-macos.md#other-ipc-calls) has the
calls).

**Changes and waits:** a change is made under the record's lock. A call
that has to wait sleeps on the record's mapped generation word until
another process changes it. Any change wakes every waiter in the
namespace; a waiter woken tries its operation on the data read without
the lock first, and takes the lock only if it can go on, so a change
costs the lock once for each waiter it lets go. What a process that has
gone leaves (attachments, `SEM_UNDO` adjustments) is cleaned up by the
next process that looks; a process is known by pid and start time.

The kinds:

- **System V** (`crates/kernel/src/sysvipc.rs`, `ipcops.rs`): the record
  holds keys, owners, permissions, times, semaphore values and undo
  adjustments, messages, and the namespace's limits (`kernel.shmmax`,
  `kernel.sem`, `kernel.msgmni`…, which root can change). The initial
  namespace's record is the host boot's: no process names it, and the
  collector keeps it until the host restarts. A fork child counts its
  parent's attachments; `execve` and exit detach. Each change is
  journalled as the objects it changed, and an index (by key, by slot,
  and of the objects that name processes) finds objects directly, so a
  call in a namespace of thousands of objects costs what it changes.
- **POSIX message queues** (`crates/kernel/src/mqueue.rs`): each queue
  counts against `fs.mqueue.queues_max` and the creator's
  `RLIMIT_MSGQUEUE`; messages by priority, oldest first; checks in Linux's
  order. A descriptor reads as the queue's status line; `/dev/mqueue`
  lists the namespace's queues. A `SIGEV_THREAD` registration ends with
  `mq_notify` or the owner closing a descriptor (`execve` included). Its
  netlink socket is a host datagram socket bound in the namespace's
  directory.
- **Keys** (`crates/kernel/src/keys.rs`, `keytypes.rs`, `keycrypto.rs`):
  a fork child holds its parent's session keyring; `execve` drops the
  thread and process keyrings. An unreachable key goes, invalidated keys
  at once and revoked or expired ones after `kernel.keys.gc_delay`.
  Possession adds possessor permissions; root bypasses no key permission
  but `CAP_SYS_ADMIN` changes owners. Quotas count each user's keys and
  bytes (description, payload charge, four bytes a link) against
  `kernel.keys.maxkeys`/`maxbytes` (`root_*` for root). Payload rules are
  Linux's; `KEYCTL_DH_COMPUTE`, the public-key operations and
  signature-checking restrictions use fwe's own cryptography.

## Sockets and terminals

Sockets and terminals are the host's; fwe translates their interfaces
(mapping in [linux-on-macos.md](linux-on-macos.md#sockets)):

- **Translation** (`crates/kernel/src/net.rs`, with
  `crates/kernel/src/sockopt.rs` for the IP, IPv6 and TCP options):
  addresses, flags and options, each call's arguments checked in Linux's
  order before the host sees them. The socket calls run without the
  kernel lock, so the process's root, working directory and file access
  (`creds::access`, which a connect, send or bind to a Unix socket's node
  is checked by) are published after each system call.
- **What the host has no place for** is kept per socket
  (`crates/kernel/src/sockstate.rs`): the options fwe keeps; multicast
  groups a TCP socket joined, with their source filters
  (`crates/kernel/src/tcpmcast.rs`); whether `IPV6_ADDRFORM` made an IPv6
  socket IPv4; a Unix socket's peer when it was connected; the process
  that made or connected each end, which a `fork` child or a process it
  was passed to is not (`SCM_CREDENTIALS`). Each socket gets a number when
  it is made, accepted or received. Its descriptors map to it through
  `dup` and `close`, `execve` carries the table, and a socket sent with
  `SCM_RIGHTS` carries its state in the message's bundle. Bytes
  `MSG_MORE` holds back are kept per descriptor.
- **`AF_UNIX` paths** resolve like file paths (`fs::resolve_host`). `bind`
  follows no final symlink and takes an existing name as in use
  (`EADDRINUSE`), then refuses a read-only mount (`EROFS`).
- **`SOCK_SEQPACKET`** (`crates/kernel/src/seqpacket.rs`): buffers hold
  two of the largest messages, and that odd size marks the socket, so one
  received with `SCM_RIGHTS` is recognised. A message is sent or taken
  under the socket's lock for that direction (a mutex within a process, a
  lock in the process store between processes), held only while the frame
  goes: a receive waits for a message, and a send for room for its frame,
  holding neither, and a nonblocking call waits for a lock another holds.
  So `EAGAIN` means no message or no room, as on Linux: a program that then
  waits for epoll's next edge gets one.
- **Control messages** (`crates/kernel/src/scm.rs`,
  [linux-on-macos.md](linux-on-macos.md#socket-calls)): a descriptor fwe
  stands in for travels with a bundle.

  ```mermaid
  %%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
  sequenceDiagram
      participant S as sender
      participant B as fwe-bundles<br/>thread
      participant R as receiver
      S->>R: message + bundle socket<br/>+ lifeline end, sent last
      Note over S: holds the bundle
      R->>R: take the manifest and<br/>host objects, close lifeline
      R->>R: guest sees the message
      B-->>S: lifeline closed:<br/>message left flight
      S->>S: let the bundle go
  ```

  - The bundle is a host datagram socket sent with the message, holding a
    manifest and the host objects behind it, which the receiver takes
    before the guest sees the message. Past the host's 254 descriptors a
    message (the bundle and lifeline among them), the guest's last ones
    travel in the bundle too, and the receiver puts them back in their
    places.
  - The sender holds the bundle until the message has left flight. A
    lifeline sent last (a stream socket pair's end, closed by the receiver
    as it takes the message and by the host as it disposes of one never
    read) tells a thread of the sender's, `fwe-bundles`, waiting on the
    other end.
  - The manifest also carries what fwe keeps of a file sent: the overlay
    it is a file of, its mount's flags and type, its path, whether it is
    `O_PATH`, and what it is where the host object alone does not say: an
    open of a DRM node (a node file of fwe's), a sync file (a pipe) or
    `/dev/full`. So a directory of an overlay walks every layer in the
    receiver too (runsc's gofer sends its Sentry the container's root so),
    and the render node Xwayland sends an X client (DRI3) takes the
    client's DRM calls. The mount is the sender's namespace's, so the
    receiver records the file as in no mount of its own.
- **Netlink** (`crates/kernel/src/netlink.rs`): the guest's descriptor is
  one end of a host datagram pair; fwe writes each reply to the other. A
  socket's `SOL_NETLINK` options and the groups it joins are kept with it,
  and travel with it across `fork`, `execve` and `SCM_RIGHTS`.
- **Network namespaces** (`crates/kernel/src/netns.rs`, mapping in
  [linux-on-macos.md](linux-on-macos.md#namespaces)): each has a record
  of its own, with its port table (a namespace port of IPv4 or of IPv6
  to a host loopback port, the address it was bound at, and whether a
  dual-stack IPv6 socket holds it, which holds the port of both), its
  loopback's state and sysctls.
  - **Links** (`crates/kernel/src/netlinks.rs`): veth ends and bridges
    are rows of one record every fwe process shares, each naming its
    namespace (the namespace record's directory; the initial namespace's
    is empty), index, name, kind, state, MTU, addresses and routes. A
    veth end names its peer, a bridge port its bridge; a link goes with
    its namespace. A namespace lasts while a process or thread is in it,
    or holds it by a namespace descriptor or a socket (each process's
    record lists what it holds), or a live mount table binds it to a path.
    The bindings are taken from the mount tables at each change of the
    links and as a binding goes: one counts while its table's namespace
    lasts (an initial table always).
  - **Reaching an address** (`netlinks::reach`): hop by hop, at most 16,
    the namespace's routes find the link and the segment the veth pairs
    and bridges that are up join, and the namespace on it with the
    address or gateway; each namespace's rules run at Linux's hooks on
    the way (`crates/kernel/src/nfeval.rs`), and a namespace passes it on
    only while it forwards. The result is a host loopback port, which the
    guest's `connect` or `sendto` goes to.
  - **Paths:** a connection between namespaces records, by the host port
    it left from, each side's address and port as the namespaces number
    them, in a shared record; `getsockname`, `getpeername`, `accept` and
    `recvfrom` show those.
  - **Rules** (`crates/kernel/src/nftables.rs`): each namespace's
    nf_tables ruleset is a record (in the namespace's own record
    directory; the initial namespace's named `nftables`). A batch is
    checked and applied under its lock, whole or not at all. Whether a
    namespace has any table is asked of each connection, from a ruleset
    each thread keeps at hand.
  - **Published ports** (`crates/kernel/src/forward.rs`): a listening
    socket of the initial namespace whose port its rules translate, as a
    process listens on it or starts holding it (`execve`, a fork child),
    is forwarded by a thread of fwe's, `fwe-forward`. One process forwards
    each socket: a shared record names it, by the socket's address, and
    another holder takes over within a second once it has ended or let
    go. The thread waits on a kqueue with a duplicate of the socket out of
    the guest's range, and takes a connection only when one waits, holding
    the guest's descriptor numbers while it makes the new descriptor. It
    connects a socket of its own where the rules send it, records the
    path before connecting, and relays both ways on a thread per
    direction.
  - **Interface settings** (`crates/kernel/src/sysctl.rs`): each
    interface of the caller's namespace, with `all` and `default`, has a
    directory under `/proc/sys/net/ipv4/conf` and `ipv6/conf`; a value
    written is kept in the namespace's sysctls by interface index (so it
    follows a rename), IPv4's `all/forwarding` as `ip_forward`. A new or
    moved-in link takes `default`'s values, and `all/forwarding` sets
    every interface's, as on Linux. An opened file names its interface by
    index, so one gone fails with `ENOENT`.
- **Terminals:** `termios` translation in `crates/kernel/src/term.rs`, the
  terminal requests in `Kernel::sys_ioctl`, ptys in
  `crates/kernel/src/pty.rs` (mapping in
  [linux-on-macos.md](linux-on-macos.md#terminals-and-key-strokes)). A
  closed pty master keeps its number mapped, since another process might
  still hold it. fwe tells a slave's hang-up itself, by looking at the
  guest processes' descriptors.

## Displays, sound and the GPU

How a Linux program's display and GPU map onto the Mac's:
[linux-on-macos.md](linux-on-macos.md#displays).

### The X display

`crates/kernel/src/x11.rs`: a guest `connect` to the host's display
(`net::root_unix_path`) reaches the server's socket.

- **Following a connection:** fwe follows the client's bytes as it writes
  them: the setup (its authorization), then each request's header and
  length. A write finds its connection by the socket's number in fwe's
  table of sockets (`sockstate::Followed`), with no question to the host;
  the following ends with the socket's last descriptor. A process with no
  connection followed pays one load per write.
- **`ShmAttach`** names a System V segment, which the server would look up
  among the host's. fwe's are files of its own, so it is sent as
  `ShmAttachFd` with the segment's file, which the server maps as the
  guest has it. Whether the server takes descriptors (MIT-SHM 1.2) fwe
  asks once, on a connection of its own with the client's authorization;
  a server that does not gets the `ShmAttach` as it was.

### The GPU

Vulkan runs through fwe's own Linux Vulkan driver
(`crates/kernel/src/vulkan/`, `driver/vulkan/`), which passes each
command a program makes to the Mac's Vulkan driver in fwe's process.

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
flowchart TD
    prog["program and its<br/>Vulkan loader"] --> lib["libvulkan_fwe.so:<br/>a stub per command"]
    lib -->|"one ioctl on<br/>/dev/fwe-gpu"| host["fwe kernel:<br/>vulkan/"]
    host --> drv["the Mac's Vulkan driver:<br/>KosmicKrisp or MoltenVK"]
    drv --> metal["Metal"]
```

- **The guest side** is `libvulkan_fwe.so`, an aarch64 Linux library
  built with fwe (`crates/kernel/build.rs`: clang, freestanding, and
  `rust-lld`). It is served with its manifest from `/etc/vulkan/icd.d`, a
  directory fwe answers itself where a Mac Vulkan driver is installed
  (`vulkan/files.rs`), so a program's own Vulkan loader finds it beside
  the root's drivers. It exports the loader's interface (version 5 to 7)
  and nothing else, and binds to itself (`-Bsymbolic`), so the loader's
  functions of the same names in the process's global scope never stand
  in for its own. Every command is a stub that packs its arguments into
  64-bit words and makes one ioctl on `/dev/fwe-gpu` (char 10:241, mode
  0666).
- **The DRM device** (`vulkan/drm.rs`, `vulkan/external.rs`): where the
  GPU is, `/dev/dri/card0` (char 226:0) and `/dev/dri/renderD128` (char
  226:128) are its DRM primary and render nodes, as Mesa, libdrm and
  WebKit find a GPU (Linux gives every DRM device a primary node; WebKit
  stops at a device without one).
  - Their device in `/sys` is `fwe-gpu`, a platform device of the driver
    `fwe` (`/sys/devices/platform/fwe-gpu`, linked from
    `/sys/dev/char/226:*` and `/sys/class/drm`), so `drmGetDevices2` finds
    one device with both nodes; its uevent's modalias
    (`platform:fwe-gpu`) gives its names (Firefox's `gfxtest` reads them
    without checking). fwe follows `/sys`'s links in every path it
    answers, not only in the last name.
  - Their ioctls are Linux's DRM core's for a driver whose buffers are
    dma-bufs alone: the version (`fwe` 1.0.0), the capabilities (monotonic
    timestamps, PRIME import and export), the unique name, a magic number
    and the client's record. An open's buffer handles are dma-bufs'
    (`PRIME_FD_TO_HANDLE`, `PRIME_HANDLE_TO_FD`, `GEM_CLOSE`,
    `GEM_CHANGE_HANDLE`), each held by a descriptor of fwe's until closed;
    they are the process's, so a fork child, a new program or a process
    the open is sent to has the open but not them. Global names, sync
    objects and modesetting give `EOPNOTSUPP` (dumb buffers `ENOSYS`),
    unknown ioctls `EINVAL`; the render node refuses the calls not allowed
    it (`EACCES`). The device's master is the Mac's display: the master's
    calls give `EACCES` and `DRM_IOCTL_SET_MASTER` `EBUSY` (`EACCES`
    without `CAP_SYS_ADMIN`); an open by a process with `CAP_SYS_ADMIN` is
    authenticated, as Linux's is.
  - The Vulkan device names them (`VK_EXT_physical_device_drm`), so Zink,
    which Mesa takes for a render node with no driver of Mesa's, matches
    the render node to the device.
  - Memory by descriptor (`VK_KHR_external_memory_fd`), which Zink
    requires of such a device, holds dma-bufs and no opaque descriptor
    (the Mac's GPU memory is not a descriptor's): an allocation that
    imports or exports an opaque one fails
    (`VK_ERROR_INVALID_EXTERNAL_HANDLE`).
  - Images are shared as dma-bufs (`VK_EXT_external_memory_dma_buf`,
    `VK_EXT_image_drm_format_modifier`, `VK_EXT_queue_family_foreign`;
    `vulkan/dmabuf.rs`, `dmabuf.rs`), where the Mac's driver gives an
    image a Metal texture of fwe's and exports its Metal device
    (MoltenVK):
    - A dma-buf is a file of fwe's store made as a memfd is, of a size
      that stays, so its data is one host shared memory object. The
      driver's memory holds it on a descriptor of fwe's out of the guest's
      range; an export gives the guest a duplicate of it, as Linux's
      `dma_buf_fd` does; an import takes the guest's descriptor.
    - Its image is of one modifier, `DRM_FORMAT_MOD_LINEAR`, of 2D formats
      Metal has a linear texture of, one mip level, layer and sample: a
      linear Metal texture on a Metal buffer made on fwe's mapping of the
      object, with no copy (an Apple GPU's memory is the processor's). The
      image is bound to memory of a type the processor does not map, so
      the driver never copies over the texture; a mapping of the memory is
      fwe's of the dma-buf.
    - The GPU's writes are ordered as Linux's implicit fences order them:
      a page of the object past the pixels records each process's work
      submitted on a device with such memory and the work done (a thread
      of fwe's waits for a fence after each submission). A submission
      waits for the other processes' work, `DMA_BUF_IOCTL_SYNC` for all of
      it, and the display waits for it, at most a second, before it shows
      a buffer. `DMA_BUF_SET_NAME` names one.
    - Sync files (`crates/kernel/src/syncfile.rs`) are pipes whose reading
      end the guest holds (`anon_inode:sync_file`, readable once the work
      is done) and whose writing end fwe signals.
      `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` gives one signaled once the
      record's work counted so far is done; `IMPORT_SYNC_FILE` counts the
      work of one as the process's writing the dma-buf. The driver offers
      `VK_KHR_external_semaphore_fd` of `SYNC_FD` handles, as Zink takes a
      driver with dma-bufs to: a semaphore's export follows the queue's
      work with a submission of no work that waits for the semaphore and
      a fence the device's thread signals the file at; an import waits for
      the file (not for one standing for the process's own work alone,
      which its queue does first) and signals the semaphore with a
      submission of no work. fwe's own submissions take a lock every
      submission takes, as a queue is used by one thread at a time.
  - fwe's display names the node in its `linux-dmabuf` (version 4)
    feedback, with four linear 32-bit formats, and imports a buffer of
    one plane of a linear dma-buf, mapped as a memfd's pool is; another
    descriptor, modifier or plane count fails (`failed`). Mesa's EGL on
    Wayland takes the node from there, and so does its Xwayland, which
    draws with glamor (Mesa's GBM and Zink) and offers X programs DRI3,
    which Mesa's GLX takes Zink to need; with no GPU it draws in shared
    memory.
  - Mesa has no driver of its own for the node's kernel driver (`fwe`):
    fwe answers `/etc/drirc` in the root (`vulkan/files.rs`), a driconf
    file whose `dri_driver` option names Zink for that kernel driver, so
    Mesa draws on the node with Zink, presenting through Vulkan's window
    system.
- **Generated calls:** the stubs, and fwe's typed calls of the Mac
  driver's functions, are generated from Vulkan's registry
  (`tools/gen-vulkan.py`, which checks every layout it relies on against
  the headers), so the Mac's calling convention is the compiler's to
  apply. A timed wait's stub passes an absolute `CLOCK_MONOTONIC`
  deadline, so a wait restarted after a signal ends when it would have.
- **The host side** (`vulkan/mod.rs`, `driver.rs`, `objects.rs`) loads the
  Mac's driver itself, with no loader between: the one
  `FWE_VULKAN_DRIVER` names (a manifest), else KosmicKrisp (Homebrew's
  `mesa`), else MoltenVK (Homebrew's `molten-vk`). It negotiates the
  loader's interface 7 with it (MoltenVK gives 5). Handles are the
  driver's; each object's functions are those its instance or device
  gave. The guest's pointers are the process's, so the driver reads and
  writes the guest's memory itself; pages fwe has yet to make writable
  there are made so first.
- **Instances and devices** are made from copies of the guest's create
  infos whose chains keep only the structures fwe lays out, with no
  layers, the window systems' extensions replaced by the driver's they are
  built on, and a portability driver's enumeration (where the driver lists
  it) and subset added. No host code calls guest code: allocators reach
  the driver as NULL, and the extensions whose structures hold callbacks
  are not offered.
- **Locking:** most commands run without the kernel lock
  (`vulkan::device::io`), so a program's threads call the driver at once.
  Those in which the driver opens descriptors of its own (Metal's caches,
  read-write and not close-on-exec, as a device is made and pipelines are
  compiled) run under it with every free number of the guest's range
  taken (`fdtable::plugged`), so those land in fwe's reserved range. A
  descriptor a call without the lock makes meanwhile (`accept`, one
  received, a pre-open) moves into the guest's range once the plug is
  gone (`fdtable::into_range`).
- **Waits and signals:** waits with a timeout (fences, semaphores,
  acquiring an image) run in 5 ms slices and end with `EINTR` when a
  signal comes for the thread; the stub makes the call again. The
  driver's threads begin with every signal blocked where fwe starts them
  (making an instance or device). One started later in a guest's call
  that takes a signal hands it to the process, wakes the guest's threads
  to take it, and blocks every signal from then on (`thread::foreign`,
  `trap::take_async`). A fault in the driver on a bad guest pointer ends
  the process with `SIGSEGV`, as a fault in a Linux driver's code in the
  process does.
- **Window systems** are the guest library's (`driver/vulkan/wsi.c`):
  - A surface of an X window (xcb or Xlib) or a Wayland surface is the
    library's; its swapchain is the driver's, on a surface of no window
    (`VK_EXT_headless_surface`), so acquiring images, fences and
    semaphores are the driver's own. Present copies the image to memory
    the process reads, on the program's queue after its semaphores, shows
    the pixels and gives the image back.
  - An X window's pixels are put with `xcb_put_image`; asking the
    window's size after each frame paces frames to the X server and
    reports a resize (`VK_SUBOPTIMAL_KHR`). A Wayland surface's are copied
    to one of three `wl_shm` buffers in a memfd, on an event queue of the
    library's own; in the FIFO modes a frame is committed once the
    compositor's frame callback for the last has come.
  - The library finds the program's xcb, Xlib and libwayland-client with
    `dlopen`, and frees xcb's replies with the `free` of the global scope,
    the one xcb's `malloc` pairs with (the program's own where it has one,
    as Chromium and Firefox do).
- **Shaders MoltenVK translates wrong** are rewritten before the driver
  sees them (`vulkan/fixes.rs`), in every module made and every inline
  module of a pipeline's stage, keeping their meaning:
  - a function call's argument of an array or structure type goes
    through a variable of the caller's: MoltenVK's translation passes an
    array loaded from a buffer as the buffer's own (`const device
    float4[2]`) where the function takes `spvUnsafeArray`, which Metal's
    compiler refuses (naga's shaders, as Zed's are, pass arrays so);
  - a location that a vertex shader's outputs or a fragment shader's
    inputs split into components (as Mesa packs them) becomes one
    four-component variable, copied from or to private variables of the
    parts' types: MoltenVK names a component's variable apart
    (`user(locn1_3)`) and a whole location's by the location alone
    (`user(locn1)`), so Metal would not link a component read to the
    whole location written.

  A pipeline the driver refuses is noted in the trace file, when the run
  traces to one, with each stage's entry point and code as the driver
  got it.
- **Null descriptors** (robustness2's `nullDescriptor`, which Zink needs)
  are fwe's where the driver lacks them (MoltenVK, `vulkan/null.rs`): the
  feature is reported, taken out of the device's create info, and the
  device gets stand-ins (a zeroed buffer, two texel buffer views and a
  1×1 2D image's view), put in the place of every null handle a
  descriptor write, update template, push descriptor or vertex buffer
  binding has.
- **Transient attachments' memory types** are Vulkan's where the driver's
  differ (MoltenVK, `vulkan/transient.rs`): Vulkan gives every transient
  image of optimal tiling the same memory types, the lazily allocated
  ones among them, and ANGLE allocates its multisampled images from
  those alone; MoltenVK leaves them out for one that is an input
  attachment too, which Metal reads through a texture that memoryless
  storage cannot back. fwe asks the driver each transient image's
  requirements as it is made, adds the lazily allocated types to those of
  an image without them, and binds such an image, where the program binds
  it to lazily allocated memory, to device-local memory fwe allocates for
  it alone, freed with the image.
- **Last-vertex provoking** (`VK_EXT_provoking_vertex`'s
  `provokingVertexLast`, which ANGLE's ES 3.0 and Zink's OpenGL need) is
  fwe's where the driver has only the first (MoltenVK,
  `vulkan/provoking.rs`): Metal takes a flat value from a primitive's
  first vertex, so a pipeline in the last-vertex mode whose fragment
  shader has a flat input is drawn with each primitive's vertices
  rotated, its last first and its winding kept.
  - The extension is listed where the driver lists none (Homebrew's
    MoltenVK lists it only on Metal's private interfaces) and taken out of
    the names the driver gets; the feature is reported and taken out of
    the device's create info. The device gets buffer device addresses and
    64-bit shader integers, the guest's index and indirect buffers device
    addresses, and its memory is allocated with them. Below Vulkan 1.2
    (the program's API version) fwe calls the extension's command
    (`vkGetBufferDeviceAddressKHR`).
  - A shader module's fragment entry points with flat inputs are found in
    its SPIR-V (`vulkan/spirv.rs`, its tables generated from Khronos'
    grammar by `tools/gen-spirv.py`) when it is made; a pipeline's mode
    is the first for the driver, and one drawing strips, fans or with
    restart has a variant of fwe's drawing lists without restart (or,
    with those states dynamic, they are set for each draw and set back).
  - A draw that is not indexed is drawn indexed from fwe's table of
    rotated indices for its topology, its first vertex the vertex offset.
    An indexed or indirect draw writes a job; before each render pass
    instance, fwe dispatches its compute shader
    (`vulkan/shaders/provoking.comp`, compiled by `tools/gen-shaders.py`)
    over the instance's jobs, which reads the guest's indices at their
    device addresses, takes restarts out and writes the rotated lists and
    the draws' indirect commands; the draw is then drawn indirectly from
    them. A secondary command buffer's jobs join its primary's pass.
- **Transform feedback** (`VK_EXT_transform_feedback`, which Zink's
  OpenGL 3.0 and ES 3.0 need) is fwe's where the driver has none
  (MoltenVK, `vulkan/xfb.rs`): one stream, four buffers, and its queries,
  offered where the driver has buffer device addresses, 64-bit shader
  integers, stores from vertex shaders and several indirect draws in one.
  - The extension and its feature are taken out of the device's create
    info and what fwe's capture takes turned on; transform feedback
    buffers and counters are storage buffers with device addresses for
    the driver, vertex buffers get device addresses, and its stages and
    accesses in barriers and events are the vertex and compute shaders'.
  - A vertex shader's captured outputs (`XfbBuffer`, `Offset`,
    `XfbStride`) are found in its SPIR-V; the driver gets the shader
    without them, and each pipeline of it a capture pipeline of fwe's: the
    vertex shader rewritten to store each captured output at its buffer's
    device address, slot and offset, drawn as points with the rasterizer
    discarding, its vertex index the original's from fwe's list.
  - Each draw while transform feedback is active writes a gather job and
    an event. Before its render pass instance, fwe dispatches
    `vulkan/shaders/xfb_gather.comp`, which unrolls each draw's vertices
    in Vulkan's order (restarts taken out) and gathers its vertex-rate
    records in that order, then `vulkan/shaders/xfb_account.comp`, which
    goes through the instance's events in order: where each buffer is
    written (from its counter buffer at a begin), how many of a draw's
    primitives fit every buffer it writes (whole ones), the counters at
    an end, and the queries' primitives written and needed. After the
    guest's draw, its capture draw is drawn from the commands the
    accounting wrote: the whole instances that fit, then the rest of the
    last.
  - Its query pools are fwe's, standing for a pool of the driver's: each
    query's record holds the primitives written and needed and whether
    it is available, read by `vkGetQueryPoolResults` and copied by
    `vkCmdCopyQueryPoolResults`.
- **Host image copy** (`VK_IMAGE_USAGE_HOST_TRANSFER_BIT`) is offered for
  an image only as the driver's memory requirements back it
  (`vulkan/hostcopy.rs`): MoltenVK takes the private memory type from an
  image with host transfer (a depth-stencil attachment then has none,
  other images move to shared memory) while its queries report it free,
  and Zink adds it wherever a format offers it. fwe answers a format
  query of host transfer from `vkGetDeviceImageMemoryRequirements` on a
  device of its own (made at the first query, under the kernel lock with
  the guest's range plugged, destroyed with the instance): no memory type
  makes it unsupported, other memory types make `optimalDeviceAccess`
  and `identicalMemoryLayout` false, so Zink makes such images without
  it.
- **MoltenVK on Apple's virtual machines' paravirtual GPU** (GitHub's
  macOS runners) draws nothing from a vertex or index buffer bound 64 KiB
  or more into memory it made a Metal placement heap, as Zink binds an
  OpenGL display list's. There, recognised by the driver's ID and the
  device's name on a process's first instance (made again so), fwe sets
  `MVK_CONFIG_USE_MTLHEAP` 0 through `VK_EXT_layer_settings`
  (`vulkan/objects.rs`, after the program's own settings).
- **`execve` and fork:**
  - `execve` from a process with the driver loaded starts a fresh fwe,
    with the driver's descriptors made close-on-exec
    (`vulkan::device::before_exec`).
  - macOS's libraries work in a process only once it has been exec'd: in
    a host fork child, a pipeline Metal has not compiled before fails with
    `XPC_ERROR_CONNECTION_INVALID` (its shader compiler is out of reach),
    and the driver's threads and objects in its memory are its parent's.
    So a fork child's copies of its parent's opens fail with `ENODEV`.
  - A fork child's own first open moves the process into a fresh fwe
    ([Moving into a fresh fwe](#moving-into-a-fresh-fwe)), where the open
    runs again and works (Chromium forks its GPU process from its zygote
    without an `execve`). A fork child's `execve` starts a fresh fwe, as
    every fork child's does
    ([execve in linux-on-macos.md](linux-on-macos.md#execve)), whose opens
    work too.
  - In the VM backend there is no device.

#### Moving into a fresh fwe

A host fork child (not exec'd since) whose program opens the GPU becomes
a fresh fwe, exec'd in place (`posix_spawn` with `POSIX_SPAWN_SETEXEC`),
its pid kept, so its host parent waits for it as before
(`crates/kernel/src/moving.rs`, `crates/native/src/moving.rs`). A fork
that never opens the GPU costs what any fork costs.

- **The request.** The open fails inside fwe with an error no Linux call
  returns; the call is left to run again, and the thread that made it
  moves the process on its way back to the program, holding no lock.
- **Threads.** fwe's wake signal brings every other guest thread to where
  the kernel delivers signals, with the program's registers (a wait it is
  in ends, and its call runs again, as after a signal the program does
  not see). Each parks there with its registers, thread pointer and own
  state (thread id, masks, alternate stack, robust list, the signals
  pending for it), every host signal blocked, so one sent meanwhile stays
  pending across the exec.
- **Memory.** Every region of the guest's room but the room's own
  reservations, and the `rt_sigreturn` trampoline in the host's window,
  becomes a Mach memory entry of the region's most protection:
  copy-on-write for private memory, the memory itself for shared (an entry
  that shares asks for no more than the region's protection then). macOS
  refuses shared memory writable and executable at once, so a shared
  region whose most is both keeps, of the two, what it has now (writable,
  if it has neither). No port name survives an exec, so a keeper holds
  them: an fwe process the moving one starts (a grandchild, detached, so
  no `wait` of the program's reaps it; the `SIGCHLD` of the process
  between them is dropped by pid). The new image finds the keeper through
  a registered port (`mach_ports_register`, which an exec keeps; the
  bootstrap port stays the real one, which `libxpc` reads before `main`)
  and maps each entry back at its address. No page is copied.
- **The new image's own mappings.** The room starts past the band a
  fresh process's start-up mappings fall in (its image at 4 GiB and a
  slide, the dynamic loader, `malloc`'s first regions, the main stack:
  below `0x1_7000_0000` over 400 starts), and that band's free parts are
  held as the room is, so the new image's land clear of the guest's
  memory wherever ASLR puts them.
- **What names the old image.** The stubs' literal of the system-call
  gate's address is set to the new image's gate, and each load of the
  exit gate's address into `x17` (a call stub's, a `br x18` stub's,
  always a `movz` and three `movk`s) to the new exit gate's; the
  thread-specific data keys the stubs use are taken with the same
  numbers; translations are made anew, and the code that runs by
  translation is noted again.
- **What fwe knows of the code it prepared** goes with the memory that
  holds it: the stubs' regions and sites, the copies of code it moved,
  the writes still owed to pages not run yet
  (`crates/kernel/src/lazycode.rs`), and the call sites linked to call
  stubs, so a call through a register the program linked before the move
  runs its stub after it.
- **The kernel's state** is what a fork child started as a fresh fwe
  takes (as the VM's fork child), with the process's pending signals,
  whether it holds record locks, and which opens of the GPU are its
  parent's. Descriptors are inherited, close-on-exec ones too (the flag
  cleared for the exec and set back), but kqueues, which the kernel
  rebuilds.
- **What it costs:** about 7 ms once in a debug build, most of it the
  keeper's start and the exec.
- **What is not carried** fails the move, and the open with `ENODEV`,
  its reason in the trace: a traced process, one sharing its address
  space or descriptor table with another, a thread with its own
  namespaces or file-system view, POSIX timers, AIO contexts, an ended
  main thread.

### Sound

How a Linux program's sound maps onto the Mac's:
[linux-on-macos.md](linux-on-macos.md#sound). The guest's PulseAudio
server is fwe's own where its sound add-on is installed, else the Mac's
(`crates/kernel/src/pulse.rs`).

#### fwe's sound server

`crates/sound`, the program `fwe-sound`: a PulseAudio server, playing on
the Mac's default output and recording from its default input.

- **An add-on** (`crates/kernel/src/addon.rs`), as fwe's display is:
  - A fresh fwe starts each add-on installed beside it (the path fwe was
    run by) that is not running, from a process of its own that ends at
    once, out of the program's session, before the guest runs. It hands
    on the add-on's lock (`--lock-fd=N`), which the add-on holds for its
    life.
  - The add-on's socket (`native`), its test interface (`control`), lock
    and log are in `sound` in fwe's directory for the user, private to
    the user. A socket is bound under another name and renamed into
    place, so one found listens.
  - A guest `connect` made while it starts waits for its socket, up to
    10 s (`Addon::connect_waits`).
  - Every 5 s with no client connected it checks its program file: once
    it has been replaced (fwe upgraded), it runs the new program in its
    place, its lock held throughout, so a fresh fwe that found it running
    is served by the new one; a `connect` meanwhile waits as for one
    starting. It ends where its program file is gone.
- **Connecting:** a guest `connect` to a name a client finds its server
  by (`/run/pulse/native`, `/var/run/pulse/native`,
  `/run/user/UID/pulse/native`) reaches the server's socket
  (`pulse::own_host_socket`, `net::root_unix_path`), unless the guest's
  root has a socket there. The connection is not followed: its packets go
  as they are. No Mac server is relayed (`pulse::set_host` sets none).
- **The protocol** (`server.rs`): PulseAudio's native protocol, version
  35, as libpulse 17 speaks it, its packets and memory blocks
  (`frame.rs`) holding tag structures (`tagstruct.rs`). `AUTH` is answered
  with no shared memory or memfds, whatever cookie it carries; the
  descriptors a client sends (fwe's bundle of its credentials) are closed
  as they arrive. Each command is answered as PulseAudio's server answers
  it; one it has no counterpart for (modules, cards, ports, extensions)
  with an error, so no client waits. A command that does not parse ends
  the connection. Changes reach the clients subscribed to their facility
  as events.
- **Streams:** a playback stream's queue (`queue.rs`) keeps PulseAudio's
  indexes and buffer attributes, with PulseAudio's defaults and fix-ups.
  - The server asks for what the sink took (`REQUEST`) once it reaches
    the stream's minimum request; says `UNDERFLOW` once as the stream runs
    dry and `STARTED` as it plays again; answers a drain once the stream
    has played out.
  - A stream's sound is decoded (`sample.rs`: every PulseAudio sample
    format), its volume applied (cubic, per channel), remixed by a matrix
    (a channel to the same position, else to its side, a centre one at
    -3 dB, an LFE one only to an LFE, each row scaled to sum to one) and
    resampled (`resample.rs`: a windowed sinc, a Blackman-Harris window
    over 16 zero crossings, its cut-off 3% below the lower Nyquist
    frequency) to the sink's 32-bit float stereo at 48 kHz.
  - The streams and samples playing are mixed, and the sink's volume
    applied: the mix is what the output plays and what the monitor
    records.
  - A record stream converts the other way and is sent in whole
    fragments; with `PEAK_DETECT` each frame is the peak of its span. One
    on a sink input (`direct_on_input`) records that stream alone.
- **The sample cache:** an upload stream's sound is kept by name;
  `PLAY_SAMPLE` plays it converted, as a sink input of no client.
- **The clock** (`engine.rs`): the sink mixes every 10 ms while anything
  plays or records.
  - With the output open, the device is the clock: the sink keeps 50 ms
    (or two of the device's largest requests and a tick) queued for it,
    and its latency is what is queued and a request's worth.
  - Without an output (none on a runner), while it opens, and after it
    takes nothing for 500 ms, the host's monotonic clock is: the sink
    makes its rate's frames for the time gone by.
  - The output opens as something plays and closes 5 s after nothing
    does; one that fails to open is tried again after 5 s, and one that
    stopped taking frames once the Mac's default output is another.
- **CoreAudio** (`device.rs`, plain FFI to AudioToolbox and CoreAudio):
  - Output: the default output unit, which follows the Mac's default
    output device and converts the sink's frames to its format. Its render
    callback takes them from a ring the mixer fills (`ring.rs`, lock-free,
    one producer and one consumer), and plays silence for what the ring
    lacks.
  - Input: a HAL unit on the default input device, opened while a stream
    records from `fwe.input` and opened again on a new default as it
    changes; its callback fills a ring, which the server converts from the
    device's rate and channels. Without an input device, `fwe.input` is
    silence at the sink's pace.
- **The test interface** (`control`): a connection sends one line and
  reads the answer. `record FILE [RATE [CHANNELS]]` records the monitor to
  a file of raw 16-bit frames, side by side with other recordings, until
  `stop FILE`; `streams` lists the streams, `status` what plays and
  records. CI's sound tests record what Linux's sound clients and
  browsers play through it.

#### The Mac's PulseAudio server

Without the add-on, the Mac's PulseAudio server is the guest's
system-wide one.

- **The server** is the one fwe's `PULSE_SERVER` names (a Unix socket;
  fwe passes it, and `PULSE_COOKIE`, on to the fwe an `execve` starts, as
  the X display), else the socket Homebrew's server makes in the user's
  home (`.config/pulse/HOST-runtime/native`), found when a guest first
  names it.
- **Connecting:** a guest `connect` to the system server's socket
  (`/run/pulse/native`, `/var/run/pulse/native`) reaches it
  (`net::root_unix_path`), and the connection is followed
  (`pulse::connected`, `sockstate::Followed`) until its first packet has
  gone.
- **The first packet,** the client's `AUTH`, is changed as it is written
  (`pulse::write`, before `x11::write` in `write`, `writev`, `sendto` and
  `sendmsg`): the Mac user's cookie (from `PULSE_COOKIE`, else
  `.config/pulse/cookie` in the home) goes in the guest's place, and the
  offer of shared memory and memfds is taken out, so the sound goes over
  the socket. A packet written in pieces is changed as each piece passes,
  and a short send keeps what was sent. Later packets go as they are.

#### Other sound systems

ALSA's programs play through ALSA's PulseAudio plugin; PipeWire's through
PipeWire's daemon in the guest and fwe's PulseAudio tunnel module to the
system server's socket. The module, `libpipewire-module-fwe-pulse-tunnel`,
is PipeWire 1.4's own `module-pulse-tunnel` with fwe's patch
(`tools/pipewire/`, built by `tools/pipewire/build.py` for Debian 13's
PipeWire), a file of fwe's in a Debian or Ubuntu root's PipeWire module
directory (`crates/kernel/src/pipewire.rs`), fetched from fwe's release or
named by `FWE_PIPEWIRE` the first time PipeWire loads it
(`crates/fwe/src/pipewire.rs`). PipeWire's daemon loads its
configuration's modules before its main loop runs, and runs what is
invoked on a loop not yet running in the invoking thread: PipeWire's own
tunnel, whose PulseAudio stream can be ready by then, has libpulse's
thread make the PipeWire stream alongside the main thread's use of the
same connection, which corrupts its messages. fwe's makes its PulseAudio
connection from the main loop once that runs, and drops what libpulse's
thread handed the main loop for a stream being destroyed. PipeWire's graph wakes on eventfds and timerfds it
duplicates, which share their counter and schedule
([Event descriptors](#event-descriptors-and-inotify)). Limitations are
under [Graphics and sound](#graphics-and-sound).

## Containers

Container runtimes need namespaces, mounts, cgroups, credentials, seccomp
and devices, none of which macOS offers an unprivileged process. How each
is mapped: [linux-on-macos.md](linux-on-macos.md#namespaces). The shared
records they are kept in (`crates/kernel/src/shared.rs`, collected by
`shared::collect`):
[linux-on-macos.md](linux-on-macos.md#kernel-wide-state).

### Namespaces

- **Creation:** the parent makes a child's namespaces before the host
  `fork`, so the child inherits them (a VM fork child from its snapshot).
- **Owners:** a namespace's record names the user namespace that owns it
  (in the note beside the record's data, `shared::set_note`; the mount
  table's `owner` for a mount namespace). `NS_GET_USERNS` reports it, and
  every capability check over what the namespace holds asks it
  (`Creds::has_in`, `userns::capable_in`). `Creds::has` is the initial
  namespace's; `Creds::has_over` a file's (its owner and group mapped in
  the caller's namespace). A mount copied into a less privileged
  namespace's table carries its locks (`Mount::locked`).
- **Namespace descriptors** (`crates/kernel/src/nsfd.rs`): a descriptor
  names a namespace's record. It stats as nsfs shows it (the identity is
  the inode), refuses reads and writes, answers `NS_GET_*` (type, parent,
  owner, a mount namespace's id), and is what `setns` joins. Bound to a
  file it is an `nsfs` mount whose source is the namespace (the mount
  table keeps its kind, identity and record), which the collector counts
  as live.
- **A view processes share** (`crates/kernel/src/fsshare.rs`): processes
  made with `CLONE_FS` share their root, working directory and umask
  through a shared record they hold. A `chdir`, `fchdir`, `chroot`,
  `pivot_root` or `umask` writes it. Each process takes another's change
  as its next call starts (a call made on the kernel lock's shared side
  is then made holding it); a call made without the lock takes it into the
  view such calls resolve paths in. `execve` and a VM fork carry the
  record; `unshare(CLONE_FS)` (or `CLONE_NEWNS`, `CLONE_NEWUSER`) leaves
  it. `setns` into a mount or user namespace is refused while another
  live process shares it.
- **A thread's own view** (`crates/kernel/src/threadfs.rs`): a thread that
  unshares `CLONE_FS` or changes a namespace while others run gets a copy
  of the process's filesystem view (root, working directory, umask, mount
  table and namespaces). All its path and namespace lookups use it; its
  sockets and IPC act in its namespaces through thread-local overrides. A
  copy made for a namespace alone follows the process's root, working
  directory and umask both ways, and is dropped once the thread is back
  in the process's namespaces. The process's record lists the namespaces
  such copies hold, which keeps them live.

### Mounts

- **Propagation** (`crates/kernel/src/mounts.rs`): a bind of a shared
  mount joins its peer group. A mount under a shared one is copied to the
  same place in the parent's peers and in the slaves of its group, on
  through shared slaves; an unmount takes each copy whose mounts are all
  copies of the unmounted tree's. A mount under a shared mount cannot be
  moved (`EINVAL`). Peer groups span namespaces, numbered across them. A
  namespace copied into a user namespace other than the original's owner
  (`unshare -Urm`) gets slaves of the original's shared mounts, and its
  mounts are locked there (flags, attachment).
- **Flags:** under `nosuid` a program's set-ID bits and file capabilities
  grant nothing; `nodev` refuses device opens (`EACCES`); `noexec`
  refuses running a program or mapping a file executable (`EACCES`,
  `EPERM`, and a later `mprotect`); `nosymfollow` refuses links
  (`ELOOP`); under `noatime`, `nodiratime` and `strictatime`,
  `crates/kernel/src/atime.rs` sets a read file's access time as Linux
  would, its change time left alone; `relatime` is the host's
  ([linux-on-macos.md](linux-on-macos.md#mounts)).
- **Busy mounts and roots:**
  - A mount is busy while something is mounted under it, the caller's
    working directory or root is in it, or a file opened through it is
    open in this process or (by host path) in another fwe process of the
    namespace. `MNT_DETACH` and `MNT_EXPIRE` act as on Linux.
  - A directory of fwe's `/proc` or `/sys` open past its mount's lazy
    unmounting (or with another mounted over it) keeps its filesystem: a
    path relative to it is looked up there (`synthdir`'s path in its
    filesystem), and a directory opened through it keeps it too, as
    Linux's descriptor keeps its mount (bubblewrap maps its inner user
    namespace through `/proc/self` of a `/proc` it opened before
    pivoting into its new root and letting the old one go).
  - `pivot_root` replaces the mount at the caller's root, the namespace's
    or a chroot's. A `chroot` that leaves the working directory outside
    the new root has `getcwd` report it `(unreachable)` until a `chdir`,
    as on Linux.
- **New mount API** (`crates/kernel/src/mountapi.rs`): `fsconfig` checks
  as Linux checks (an unknown parameter is logged, and reading the
  context's descriptor gives the log). `statx` reports mount ids (unique
  ones for `STATX_MNT_ID_UNIQUE`), which `statmount` and `listmount` use.
- **Overlays** (`crates/kernel/src/overlay.rs`):
  - A descriptor of a lower file changed through it (`fchmod`) moves onto
    the copy. A descriptor opened through an overlay keeps its layers
    after the mount moves or goes, and resolves from the mount it was
    opened through while that exists (a bind of the overlay, with what is
    mounted below it).
  - An opaque directory is marked `trusted.overlay.opaque`
    (`user.overlay.opaque` with `userxattr`).
  - What a name in a lower layer on the host is (missing, a whiteout, an
    opaque directory or not, another file and its status) is looked at
    once while the overlay is mounted, Linux's overlay requiring its lower
    layers unchanged (`crates/kernel/src/layercache.rs`). Each mount is an
    instance of its own, as Linux's superblock; what is kept of an
    instance is a record every fwe process maps (4096 names at most, then
    all let go), held by each process that used it and removed with the
    last mount and process. Each process keeps its own descriptors of the
    layers' directories, 128 at most, in fwe's reserved range, and a
    lookup shares them rather than copying them. A `stat` through an
    image's layers makes no host call once its names are known.
  - The overlay's own attributes are hidden; `metacopy=on`,
    `redirect_dir=on` and `index=on` are refused.
- **tmpfs** (`crates/kernel/src/tmpfs.rs`): a tmpfs mount is a new
  filesystem of fwe's store, of `size=` and `nr_inodes=` (half the memory
  and an inode for every two of its pages by default, as Linux's). Its use
  is the pages its files' data holds and its inodes, each file's names
  past its first counting as one more (Linux's `shmem_link`), counted as
  they change under the filesystem's lock. A write past the size (any of
  the write calls, a write through a shared mapping, or
  `copy_file_range`, `sendfile` or `splice` into a file) writes what fits
  or fails with `ENOSPC` (`SIGBUS` for a mapping); `fallocate` fits whole
  or fails; a name made past the inodes fails with `ENOSPC`. `statfs`
  reports both and what is left, and a remount with `size=` or
  `nr_inodes=` sets a new one. Its root is its maker's, or `uid=` and
  `gid=`'s, with `mode=`'s mode.
- **`proc` options** (`crates/kernel/src/procfs.rs`): `hidepid=` hides
  another process's `/proc/<pid>` from a reader that cannot trace it and
  is not in the mount's `gid=` (`invisible`, `ptraceable`: not listed,
  `ENOENT`; `noaccess`: listed, nothing in it reached, `EPERM`), checked
  at each open, `stat` and listing. `subset=pid` shows only the
  processes' directories and `self` and `thread-self`.

### cgroups, eBPF, devices and Landlock

- **cgroups** (`crates/kernel/src/cgroupfs.rs`): the tree is a filesystem
  of fwe's store that lasts as long as the user's fwe does. A file that
  reports the present state (`cgroup.procs`, `cgroup.events`,
  `pids.current`...) is made anew as it is opened where what it says
  changed, so a reader's descriptor keeps what it was shown. Device
  programs are attributes of the cgroup's directory no listing shows, so
  they outlive the runtime that attached them.
- **eBPF** (`crates/kernel/src/bpf.rs`, `bpfmap.rs`, `bpfcheck.rs`,
  `memobj.rs`; what runs is in
  [linux-on-macos.md](linux-on-macos.md#ebpf)):
  - Maps and loaded programs are each an object of fwe's in host shared
    memory its descriptors share, told apart by the name it was made with
    (which the host keeps, and tells for a descriptor). The name stays
    while anything can reach the object, so a process that holds no
    descriptor of a map (one sending to a socket whose filter uses it)
    opens it by name; a record every fwe process shares lists the names,
    and the collector unlinks each that no live descriptor, program or
    socket filter reaches. A program reaches a map's elements in memory.
  - A program keeps what Linux reports of it (type, name, license's GPL
    flag, loader's user, load time) beside its instructions, in its object
    and, attached, in the cgroup, so one found again by identity is the
    same. `/proc/self/fdinfo` and `BPF_OBJ_GET_INFO_BY_FD` show it with
    its id and tag (the first 8 bytes of its instructions' SHA-1), and a
    map its shape, flags and name. Program and map ids are counted, each
    from 1, in the process store, so no two of the user's processes give
    the same.
  - A socket filter is checked as it loads: each path is followed with
    what is known of each register, and a map access at a known offset
    outside the value is refused, as Linux's verifier refuses it; one at
    an offset only the run knows is checked by the interpreter.
  - A socket's filter (`SO_ATTACH_BPF`, or a classic one,
    `SO_ATTACH_FILTER`, `cbpf.rs`, checked as Linux's `bpf_check_classic`
    checks one) is the socket's, kept in a record every fwe process
    shares by the socket's host handle (`sockfilter.rs`): with its lock
    (`SO_LOCK_FILTER`), the address the socket is bound to, and the
    processes that hold the socket, which take it on through `fork`,
    `execve`, `accept` (an accepted socket has its listener's filter and
    lock) and descriptor passing, and let go with their last descriptor.
  - It runs on the packet Linux would hand it (headers built as
    [linux-on-macos.md](linux-on-macos.md#ebpf) lists) where the packet
    enters fwe:
    - a Unix datagram or `SOCK_SEQPACKET` socket's in the sender, as
      Linux runs it: dropped, the datagram is not sent and the sender is
      told it was; trimmed, it is sent cut;
    - a UDP socket's as the socket receives: a datagram it drops is taken
      from the host socket before `recv`, `poll`, `select` or `epoll` sees
      it;
    - a TCP socket's on the bytes not yet read, as one segment: what it
      drops is held back (the socket's low-water mark raised past them)
      until the filter lets it in; what it trims is read in pieces;
    - a TCP listener's on each SYN: for a connection of fwe's, in the
      connecting process, which sends a dropped SYN again on Linux's
      `TCP_SYNCNT` schedule from a thread of fwe's; for one from the Mac,
      at `accept`, which holds it back while its SYNs are dropped and,
      once one passes, queues it on the listener again behind a
      connection of fwe's that stands in for it;
    - a netlink socket's on each message fwe makes for it.
- **Loop devices** (`crates/kernel/src/loopdev.rs`): eight at first. An
  open device is its node's descriptor, marked, whose position the host
  keeps; reads and writes are in whole sectors from the attached file's
  offset within its size limit. A device `LOOP_CTL_GET_FREE` names is not
  named to another process for a few seconds unless attached, so tests
  run side by side get different ones.
- **Landlock** (`crates/kernel/src/landlock.rs`, checked by
  `landlockops.rs`; the rights and errors are under
  [linux-on-macos.md](linux-on-macos.md#debugging-and-sandboxing-calls)):
  - A ruleset is the process's, kept against its descriptor.
    `landlock_restrict_self` adds it to the process's domain as a layer,
    which `fork` and `execve` carry. While a domain is in force each call
    it restricts is checked first.
  - A file access is granted by a rule on the file or a directory above
    it, matched by host identity up the file's host path, or for a file of
    fwe's store by its store identity up to its mount and on from the
    mount point's nearest ancestor there is (`EACCES`, as for what
    resolves but cannot be placed).
  - A refused truncation or device `ioctl`, decided at open, is marked on
    the open file description (`host::mark_landlock_denied`, its
    no-`SIGPIPE` flag, which neither kind uses), so it holds for every
    descriptor of it in any process.
  - For the scopes each layer has an id, and a restricted process
    publishes its chain beside the process records. A signal to a process
    group or by `kill(-1)` is checked for each member, and `sendmmsg` for
    each datagram.

## Other calls

Calls whose behaviour is listed in
[linux-on-macos.md](linux-on-macos.md#system-calls-by-category) and that
need more than a translation:

- **`acct`** (`crates/kernel/src/acct.rs`): the accounting file's host
  path is kept in a record of fwe's in memory for the pid namespace. Each
  ending process appends its `struct acct_v3` to the nearest namespace's
  with accounting on, its own or one above: times, memory and faults from
  its usage, `AFORK` for a fork child that ran no program. The process
  store counts the namespaces with accounting on; while there are none,
  an ending process looks for no file.
- **`process_vm_readv`/`process_vm_writev`**
  (`crates/kernel/src/procvm.rs`): the caller writes the ranges (and data
  to write) to a request, a host shared memory object both map, and asks
  the other process through its mailbox. Its wake handler copies with
  `mach_vm_read_overwrite` and `mach_vm_write` on its own task (which fail
  for an address with nothing behind it) and wakes the caller on a reply
  socket. In the VM it translates guest addresses without waiting on the
  translation table (a request made while the table changes is retried).
- **`syslog`** (`crates/kernel/src/klog.rs`): the kernel log, which holds
  the audit records of logged seccomp actions and, as Linux on arm64
  prints them, the faults a process dies of with no handler of its own
  (the file and offset of its `pc`, its registers); a native process's
  crash report on the Mac carries the same lines and where its frames
  are.
- **`clock_settime`** and the rest (`crates/kernel/src/clockset.rs`), and
  the argument and permission checks of `getcpu`, `vhangup`, `readahead`,
  `sync_file_range` and `membarrier` (`crates/kernel/src/calls.rs`), are
  Linux's.
- **`cachestat`** counts a file's resident pages with `mincore` of a
  mapping of the range.

## Known limitations

Where fwe differs from Linux in ways a Linux program could notice. The
[roadmap](../ROADMAP.md) says which are to be lifted for 1.0. What fwe
does not implement at all:
[linux-on-macos.md](linux-on-macos.md#not-available). "Native" and "VM"
mark what holds in one backend only.

### Running guest code

- A non-PIE executable linked below 4 GiB, unless it is static, its link
  kept its relocations and its pages are 16 KiB or more, runs only in the
  VM backend, which needs `fwe` signed with the hypervisor entitlement
  and a bare-metal Apple Silicon Mac.
- Native, 4 KiB pages: a pointer-authenticated load (`LDRAA`, `LDRAB`)
  that a 4 KiB page allows but its host page refuses is not completed,
  and the program gets `SIGSEGV`. Linux's arm64 programs sign return
  addresses only (`paciasp`, `autiasp`); these loads are Apple's
  arm64e's.
- Native: the program shares its address space with fwe, so a `MAP_FIXED`
  mapping over memory fwe keeps for itself replaces it, and fwe fails:
  its own code, heap and stacks, the stubs, the code cache, the tables of
  translations and of returns and the near table at 2, 3 and 3.5 TiB.
  Mappings left to fwe never land there.
- Native: the memory-tagging instructions with an `sp` operand, `casp` on
  `sp`, an authenticated load written back onto `sp` and
  `blraa x18, x30` are left unrewritten when they name `x18` (`--strace`
  counts them). In code made executable at run time, those forms and the
  authenticated branches fault (`SIGILL`).
- A binary with neither section headers nor an unwind table has its whole
  executable segment taken as code.
- An inline jump table in code the unwind table covers can be patched.
- Native: a program reading its own code where fwe rewrote it (a system
  call, a thread-pointer access, a use of `x18`) reads fwe's branch to the
  stub, not its instruction. A copy it runs runs the instruction
  ([jit.md](jit.md#why-translation)); a copy of fewer than eight words
  around a site, or one changed there, runs the branch.
- Native: code made executable at run time costs a translation the first
  time each block runs (and a fault the first time native code enters it
  at a place) ([jit.md](jit.md#what-it-costs)); each instruction cache
  line the program flushes drops the translations made from it whose
  words changed, which are made again as the code runs.
- Native: code changed without a flush (`ic ivau`) keeps running as it was
  translated, as it can on Linux on a processor whose instruction cache is
  kept apart (`CTR_EL0.DIC` clear, as fwe reports). So does code another
  process writes through `/proc/<pid>/mem` other than its tracer's
  ([jit.md](jit.md#code-that-changes)).
- Native: the code cache holds at most 8 GiB of translations; filling it
  while fewer than half of them are dropped ends fwe.
- ptrace has no hardware breakpoint or watchpoint (their register sets say
  there are none), and no `PTRACE_PEEKSIGINFO` (`EIO`).
- A ptrace single step over an exclusive load and store loops, as a
  breakpoint between them clears the monitor.

### Processes and threads

- A `vfork` child of a process in no group shares the guest's memory but
  not its mappings (an `mmap`, `munmap` or `mprotect` in it stays in the
  child).
- A process sharing its address space with others
  ([Shared address spaces](#shared-address-spaces)) that is ended by a
  `SIGKILL` from outside fwe while it passes a change on leaves the
  members it had not reached without the change (a guest's `SIGKILL`
  waits until it has passed it on). A change waits for a member stopped
  on the host (the first process of a run, under a shell) until it is
  continued, where Linux's goes on.
- In a descriptor table shared by processes
  ([Shared descriptor tables](#shared-descriptor-tables)): a descriptor a
  call makes without the kernel lock in one thread, while another
  thread's call fetches one to the same number, is overwritten by the
  fetch; `/proc/<pid>/fd` lists the numbers the process holds, not every
  number open in the table; a holder ended by `SIGKILL` takes its copies
  with it (the numbers only it held close); a process that leaves while
  every other member is stopped on the host hands an eventfd, timerfd,
  signalfd, netlink socket, process descriptor or file of fwe's store
  only it holds to one whose server cannot take it in yet, and it can
  come as its bare host object.
- A thread that unshared `CLONE_FS` gives a child it makes with
  `CLONE_FS` a copy of its root, working directory and umask, not its
  own.
- Native: a thread inside fwe's code during a `fork` (in a system call) is
  not stopped, so a write it makes to guest memory then (a `read`
  completing) might or might not reach the child.
- In a fork child: a timerfd descriptor duplicated with `dup` is gone
  (only the original number is rebuilt); a timerfd's expiries are counted
  for parent and child apart; a signalfd gets a readiness pipe of its own,
  so its status flags (`O_NONBLOCK`) are no longer shared with the
  parent's.
- VM: a fork that fails after spawning its child can have that child
  reaped by another thread's `wait4(-1)`.
- `clone3` chooses no pid in the initial pid namespace (`EPERM`) nor a
  thread's (`EINVAL`).
- A `CLONE_PARENT` child is still its creator's child on the host, which
  the creator can `wait` for while it lives (Linux's cannot).
- A parent-death signal (`PR_SET_PDEATHSIG`) is sent when the parent
  process ends (Linux sends it when the parent thread does).
- `waitid` reports no `rusage`.
- A core file holds the dying thread's registers only, and a
  `core_pattern` piping to a program dumps none.
- A process ended by a signal the host lacks exits on the host with
  status 128 + the signal, which only a parent that is not fwe's sees.
- A process ended by a signal from outside fwe that the host applies (a
  host `kill -9`), or a fork child killed by a guest's `SIGKILL` while it
  moves into a fresh fwe for the GPU, leaves the robust futexes it held
  as they were (their next locker waits rather than getting
  `EOWNERDEAD`) and writes no accounting record. One a guest's `SIGKILL`
  ends while fwe sets it up (before its program's first instruction, or
  in a fork child before `fork` returns in it, which holds no robust
  futex yet), or while an `execve` hands it to a fresh fwe (its robust
  futexes released already), writes no accounting record.
- `FUTEX_WAIT_REQUEUE_PI` and `FUTEX_CMP_REQUEUE_PI` fail with `ENOSYS`
  (glibc's condition variables from 2.25 and musl's do not use them).
- `kcmp` takes two descriptors of the same file in another process for
  one open file.
- `PIDFD_GET_INFO` gives a wait status only to the process that reaped
  it, and no cgroup id.
- A `PIDFD_THREAD` descriptor names only a thread of the caller's own
  process; in a fork child, or passed to another process, it stands for
  the process.
- `pidfd_getfd` of a descriptor fwe stands in for (an eventfd, a timerfd,
  a signalfd) gives the host object behind it (the target answers from a
  signal handler, which cannot describe it), and waits while the target
  is stopped.
- `process_vm_readv`/`process_vm_writev` of a stopped process (other than
  in a ptrace stop of the caller's) waits until it runs again (its
  handler serves the request); of a process fwe did not start it fails
  with `EPERM`, as `pidfd_getfd` of one does.
- VM: a `process_vm_writev` to guest memory the guest maps read-only
  succeeds.
- A root or working directory in `/proc/<pid>` (outside its `fd` and
  `fdinfo`) of a process that has ended fails to open with `ENOENT`;
  Linux opens it and fails to list it.

### Limits and scheduling

- A process can hold descriptors below 8448 only: root can raise
  `RLIMIT_NOFILE` past it, as Linux allows, but an `open` past the
  8448th descriptor fails with `EMFILE`.
- The limit the host keeps (`RLIMIT_FSIZE`), and the CPU and
  process-count limits fwe keeps on top of the host's, cannot be raised
  past the host's hard limit, even by root.
- A limit set on another process with `prlimit` takes effect at its next
  system call, which it is woken to make if it waits in one. One running
  guest code without calls (a loop) takes it up only once it makes one.
- A process's nice value (its main thread's) is given to the host
  process, which lets a user raise it but not lower it: a guest's
  lowering stands in fwe's record and in what it reads back, while the
  host process keeps the highest value it had. Another thread's nice
  value is kept for it; only the process's reaches the host.
- A CPU affinity is checked and kept per process (a thread's is its
  process's), but threads run on any CPU: macOS has no affinity a process
  can set. `getcpu` reports the affinity's first CPU, macOS telling no
  thread the CPU it runs on. A process fwe did not start is reported to
  run on every CPU, and setting its affinity changes nothing.
- Scheduling policies: a real-time thread's priority orders nothing on
  the host; a deadline policy, and a policy another process sets for a
  process's main thread, change nothing in how the host schedules; the
  scheduling calls do not find another process's thread other than its
  main one (`ESRCH`).
- An I/O priority set for another process (`ioprio_set`) is accepted
  without a permission check, and not kept: `ioprio_get` reports that
  process's as (none, 0).

### Memory

- Native: a system call that hands the guest's buffer straight to the
  host without fwe checking it fails with `EFAULT` when it writes a page
  the host keeps from writes for fwe: a not-yet-written page of a private
  mapping of a file with no name (such as a memfd), or a page code was
  translated from. The program's own write, `read`, `pread64`,
  `recvfrom`, calls whose buffers fwe checks (the vectored reads,
  `recvmsg`) and fwe's checked copies make the page writable first.
- Native: `mremap` does not grow or move an executable mapping
  (`ENOMEM`).
- Native: memory below 4 GiB is given only to `MAP_FIXED`, not
  executable, not moved or grown by `mremap`, and each of the program's
  own loads and stores there costs a fault (microseconds); `/proc/self/maps`
  shows its shadow as the host's.
- Native: a grown shared anonymous mapping's new part is not shared with
  processes that share the rest.
- Native: `MADV_DONTNEED` on a private file mapping keeps modified pages
  where Linux restores the file's.
- Native: `PR_PAC_RESET_KEYS` fails with `EINVAL`: guest code runs with
  the host process's pointer-authentication keys, which macOS sets and no
  process can change.
- Native: a program's main stack is mapped as large as its
  `RLIMIT_STACK` from the start (the host committing pages as they are
  used), so `/proc/<pid>/maps` shows all of it where Linux shows what it
  grew to.
- VM: the main stack is 8 MiB whatever its `RLIMIT_STACK`.
- `MADV_REMOVE` zeroes the pages where Linux frees the file's blocks.
- `coredump_filter` is the default and cannot be changed.
- Another process's `/proc/<pid>/mem` reaches its memory as
  `process_vm_readv` does (or, for a stopped tracee of the reader's,
  through its ptrace mailbox).
- `pagemap` is the caller's own only. A `pagemap` entry tells whether a
  page is in memory, its frame number 0, as Linux shows it to a process
  without `CAP_SYS_ADMIN`.
- Huge pages: there are none (`vm.nr_hugepages` stays 0), so what
  reserves them fails. A `MAP_HUGETLB` or `SHM_HUGETLB` request that
  reserves none gets ordinary pages, where Linux would fault on first
  touch.
- VM: the guest's address space is 1 TiB (40 bits; Linux gives 256 TiB),
  so a program linked past it is refused, and mappings stay below it.
- VM: a fork child keeps the memory `MADV_WIPEONFORK` and `MADV_DONTFORK`
  were given.
- VM: a `MAP_GROWSDOWN` mapping does not grow.
- VM: the VM's `madvise` acts on `MADV_DONTNEED` and
  `MADV_DONTNEED_LOCKED` only: `MADV_HWPOISON` poisons nothing,
  `MADV_GUARD_INSTALL` guards nothing, `MADV_REMOVE` frees nothing, and
  `MADV_FREE` and `MADV_DONTDUMP` are ignored.
- VM: a private file mapping is a copy of the file when mapped, so later
  writes to the file do not show.
- VM: a shared segment cannot grow with `mremap`, and
  `MREMAP_FIXED`/`MREMAP_DONTUNMAP` are refused (`EINVAL`).
- VM: a buffer a host call takes whole that runs over the edge of a
  translated range fails with `EINVAL` (an `iovec`'s, `recvfrom`'s, a
  datagram socket's `read`). `read`, `write`, `pread64` and `pwrite64` on
  a file, pipe or stream are instead cut where the range ends (a shorter
  count, as Linux can give).
- VM: `ioctl`'s argument is translated but not checked against the
  guest's mappings.
- VM: a `MAP_FIXED` mapping placed exactly where fwe keeps another
  translated range's memory makes their addresses ambiguous within a call
  that translated a pointer into that range.
- VM and native with 4 KiB pages: residency (`mincore`, `Rss`) is by
  16 KiB host pages.
- Native, 4 KiB pages: a shared mapping has its 16 KiB host pages to
  itself, its file offset matching its address within 16 KiB; a layout
  that needs otherwise (a shared mapping a program places at an address
  its offset does not fall on as the host maps it, or beside another
  mapping in a host page) fails with `EINVAL`, its reason noted in the
  trace. `fwe --vm` runs such a program.
- Native, 4 KiB pages: every access to a host page whose parts are
  writable and not faults, and fwe completes it, some microseconds each.
- Native, 4 KiB pages: the address space is 512 GiB (39 bits), as
  Linux's arm64 kernels configured for it give.
- Native, 4 KiB pages: `clone` with `CLONE_VM` but neither
  `CLONE_THREAD` nor `CLONE_VFORK` fails with `EINVAL`, its reason in the
  trace: the guest's memory is fwe's record of it, which two processes
  cannot keep the same. A `vfork` child shares the memory, and a mapping
  it changes is its own, as natively with 16 KiB pages.
- Native, 4 KiB pages: a private file mapping's pages wholly past the
  file's end read as zeros, where Linux sends `SIGBUS`.
- VM: another process's `Rss` is exact for a mapping that is a host
  region of its own. For one inside a larger region (all of a VM
  process's guest memory) it is as much of the region as is resident,
  which can overstate it.

### Files and descriptors

- A root on a case-insensitive volume (macOS's default) holds one file
  for names that differ only in case: a lookup of `FOO` finds `foo`; an
  `O_CREAT|O_EXCL` open or `mkdir` of `Foo` beside `foo` is `EEXIST`; a
  `rename` of `foo` to `Foo` renames the one file; a listing shows the
  case each name was made with. fwe checks no name's case, and reports
  each such directory as case-folded (`FS_CASEFOLD_FL`). A
  case-sensitive APFS volume for the root avoids this.
- A process's record locks on a file are dropped, as macOS drops them on
  any close of the file, where fwe reads it through a descriptor of its
  own: the program `execve` runs, a file mapping grown by `mremap` or
  `remap_file_pages`, and a loop device's backing file at each of its
  reads and writes.
- A directory listing's positions (its entries' `d_off`, which `lseek`
  returns to) are counted per descriptor: a duplicate, or a fork child,
  listing the same open directory moves the host's place under the
  other's count.
- What fwe keeps of an open file for `fcntl` (owner thread, `F_SETSIG`'s
  signal) is per descriptor, so a duplicate's changes do not show in the
  original.
- A pipe holds at most what the host's does (64 KiB): a new pipe's
  capacity is that, not Linux's 16 pages, and one set larger with
  `F_SETPIPE_SZ` still holds no more.
- A smaller pipe capacity is kept by the process that writes: writes from
  two processes into a pipe sharing it are each held to the room one of
  them sees, and `splice`, `tee` and `vmsplice` into it count its room in
  bytes, not page buffers.
- A named FIFO's hang-up ([FIFOs](#pipes-and-copying)), where a process
  that is not fwe's reads or writes it: one that takes its data as a
  probe looks can make `poll` and `epoll` report a hang-up with the
  writers still there; one whose read returns the end makes the host
  forget it for every reader, whose waits then report none; a writer of
  one that opens and closes without writing while another reader holds
  the FIFO open is not taken for one by a blocking open of fwe's that
  began before it, nor by a reader opened with `O_NONBLOCK` with no
  writer there, which waits for the next. A reader killed from outside
  fwe (a host `kill -9`) as it reads, whose pid a process that is not
  fwe's takes before a probe of the FIFO looks, leaves the hang-up
  unreported while that process lives. The end is marked again only
  through a path the FIFO still has (not once it is unlinked) and whose
  mode lets its owner write. A blocking open of fwe's that begins to wait while
  data is left by writers gone, a read of another fwe process is under
  way, or the end is being marked again, returns at the next open of the
  FIFO to write, as Linux's would for a writer; a reader opened with
  `O_NONBLOCK` while data left by writers gone is waiting, or while a
  read of another fwe process is under way, is hung up once they are
  gone, where Linux's waits for a writer (a look then tells of no writer
  there or gone). The 513th read of named
  FIFOs under way at once, in all of a user's fwe processes, waits for
  one to end; one that takes the entry of a read whose process ended
  does not mark that read's end again.
- `tee` needs a write end of its input pipe (`EINVAL` otherwise).
- Without a write end of its input pipe, `splice` from a pipe to a file or
  waiting socket that a signal or error cuts short loses what it took and
  did not write.
- `pwritev2` with `RWF_APPEND` sets `O_APPEND` on the open file for the
  call, which another writer sharing it sees meanwhile.
- Descriptors received with `SCM_RIGHTS` are not held to the guest's
  `RLIMIT_NOFILE`.
- A reopened `/proc/self/fd` entry for a pipe or socket shares the
  original's file description.
- `fallocate` of a host file reserves space past the end (mode 0,
  `FALLOC_FL_KEEP_SIZE`) and punches holes, but does not fill a hole
  inside a sparse file; other modes are `EOPNOTSUPP` (a file of fwe's
  store takes `FALLOC_FL_ZERO_RANGE` too).
- `/dev/shm`'s files go once no fwe process on its root is left (fwe
  collects what no live process holds), where Linux keeps them until the
  machine stops.
- `F_SEAL_WRITE` is refused (`EBUSY`) for a writable shared mapping of
  this process only: another process's goes unseen.
- A file of fwe's store holds memory in 16 KiB pages: what a truncation
  or punched hole frees stays the data's (zeroed, the first memory macOS
  takes back when it runs short) until the file goes, though the
  filesystem counts it free.
- A file of fwe's store sent to a process of the host's (`SCM_RIGHTS`) is
  handed over as one shared memory object, which a file that grew past
  its first extent (its size when it first held data, at least 2 MiB) is
  not: sending one is refused (`EOPNOTSUPP`).
- `/dev` has `null`, `zero`, `full`, `random`, `urandom`, `tty`, `ptmx`,
  `pts`, the loop devices, `fwe-gpu`, `dri/card0` and `dri/renderD128`
  (where a Mac Vulkan driver is installed) and the `/proc/self/fd` links.
  A node `mknod` makes opens a device only for those numbers (`ENXIO`
  otherwise) and lists as a regular file in `getdents64`; `/dev`'s
  listing does not show fwe's own.
- A file owner other than fwe's user, not given by the guest, reads as
  65534.
- Where the GPU is, `/etc/drirc` is fwe's (Mesa's driver for the GPU's
  render node): a root's own is not read; Mesa's settings for a user go
  in `~/.drirc`.
- Without a root filesystem, the host's own files are not held to their
  bits for a guest that is not root.
- Access control lists are not kept, nor `fs.protected_fifos` and
  `fs.protected_regular`.
- A new file does not inherit its directory's no-dump and no-access-time
  flags (`chattr +d`, `+A`), as ext4's and tmpfs's do.
- The working directory follows a rename of its directory (or one above
  it) by the process itself, not by another process.

### Mounts and overlays

- Mountable filesystems are tmpfs, `proc`, `sysfs`, `cgroup2`, `devpts`,
  `mqueue` and overlays, none on a block device (ext4, XFS: `ENODEV`), so
  a loop device holds bytes but no filesystem to mount.
- `proc`'s `hidepid=noaccess` lets another's `/proc/<pid>` directory
  itself be opened, not only `stat`ed; what is in it is refused.
- Loop devices: a loop device's file MUST stay at its path while
  attached; `LOOP_CLR_FD` detaches at once even while another process has
  the device open; `LO_FLAGS_AUTOCLEAR` detaches nothing on the last
  close; a device maps only where its start in the file falls on a page.
- A detached mount or filesystem context is the process's (kept across
  `fork` and `execve` with its descriptor), so one passed over a socket
  is a plain descriptor of its directory.
- `fspick` and a remount reconfigure the one mount.
- A mount is not busy for a process fwe did not start, for another
  process's working directory, or for a file another process opened at a
  host path two mounts share (a bind, a lower layer two overlays have).
- Overlays:
  - a layer is a host directory or a tmpfs's (fwe's store), not a
    directory of another overlay;
  - a directory a lower layer has cannot be renamed (`EXDEV`, as with
    `redirect_dir=off`);
  - a rename leaving a whiteout, and a `bind` over one, are two host steps
    another process can see between;
  - a lower file that another was renamed over, changed through a
    descriptor of it, fails with `ESTALE`;
  - a lower file moved onto its copy-up (or copied up from another file
    system) loses its record locks;
  - descriptors of one overlay directory (`dup`, `fork`) each keep their
    own listing position.

### Namespaces, cgroups and sandboxing

- No packet passes through fwe, so nothing works at the packet level:
  - a namespace's rules run on each connection's first packet only (its
    later packets, and replies, pass by them);
  - no packet sockets (`AF_PACKET`), so gVisor's own network stack
    (`runsc --network=sandbox`) does not run, nor do TUN devices, macvlan
    or VXLAN links;
  - a port published by rules alone, with no socket listening on it in
    the initial namespace (Docker's `--userland-proxy=false`), is not
    reached from the Mac;
  - a guest process that itself accepts on a listening socket whose
    port its rules translate competes with fwe's forwarder for those
    connections (Linux's would get none), and can hold its process's
    descriptor calls until the next connection comes.
- A connection leaves for the Mac's networks only from one of the Mac's
  own addresses, so a namespace reaches beyond the Mac only through a
  rule that masquerades it.
- A port is freed when the last descriptor of its socket in the binding
  process closes.
- A datagram socket connected to a port nobody had bound stays connected
  to nobody when the port is bound later (Linux's reaches the new
  socket).
- The initial namespace's network sysctls are fwe's own copy, which root
  changes for fwe's processes and never for the host.
- A port below 1024 bound on a loopback address of the initial namespace,
  when fwe is not root, is reached by its number only from fwe's
  processes: the host keeps it for root, so it is an ephemeral port there.
- A new `proc` or `sysfs` mount in a user namespace is not held to
  Linux's rule that an unobscured one be mounted already
  (`mnt_already_visible`).
- A filesystem a user namespace mounts can hold device nodes another made
  (Linux's `SB_I_NODEV`): `mknod` of a device takes `CAP_MKNOD` in the
  initial namespace anyway.
- A pid namespace's init killed from outside fwe after its parent ran
  another program ends its namespace only once that parent reaps it or a
  reaper sees it gone.
- A reaper sees an adopted orphan's state after each signal it is sent,
  so a stop and continue sent together before it looks are not reported,
  and unreported stops are forgotten when the reaper runs another program.
- `/proc` in the initial pid namespace lists only fwe's processes; another
  host process is reached by its number, with only its `stat`, `status`,
  `comm` and `cmdline`. `/proc/net` there shows the host's interfaces but
  only fwe's processes' sockets.
- `/proc/<pid>/io` counts only storage bytes, and `statm` only the size
  and resident set.
- A thread's directory (`task/<tid>`) lists only `comm`, `stat`, `status`
  and `mem` (the caller's own, `ns` too); through one of the caller's own
  threads, the rest of its process's directory (`fd`, `maps`, ...) is
  reached too, as the threads share it. `/proc/<tid>` of a thread not its
  process's leader, which `/proc` does not list, is its process's
  directory with the thread's own `comm`, `stat` and `status`.
- cgroups: memory, CPU, I/O and other limits are kept and read back but
  not enforced (only `pids.max` and device programs are); a threaded
  cgroup cannot be made (`cgroup.type` refuses `threaded`); there is no
  cgroup v1; the tree is the user's, not the machine's; a frozen cgroup's
  members are stopped processes: a `SIGCONT` thaws one, and its parent
  sees the stop.
- seccomp:
  - filters apply to every thread (as with `SECCOMP_FILTER_FLAG_TSYNC`);
  - there is no user-notification listener:
    `SECCOMP_FILTER_FLAG_NEW_LISTENER` fails with `EINVAL` (so libseccomp
    reports `SCMP_ACT_NOTIFY` unsupported), `SECCOMP_RET_USER_NOTIF` with
    `ENOSYS`, and `SECCOMP_GET_ACTION_AVAIL` reports it unavailable
    (`EOPNOTSUPP`);
  - `/proc/sys/kernel/seccomp` is absent, the actions logged being Linux's
    defaults;
  - a destructive `syslog` read takes what is there without waiting for
    more.
- A connection from the Mac that a listener's filter holds back wakes a
  `poll`, `select` or `epoll` waiting on the listener once, and the
  `accept` that follows finds nothing (`EAGAIN`): the host's listener
  was readable, and only taking the connection shows it is held. The
  Mac's client is connected from the start (the host answered its SYN),
  where Linux's would still be waiting.
- Landlock: a domain is the process's, not the thread's that made it (the
  process's other threads are restricted with it); its file rules follow
  a file's host path, so a bind mount's files are under the rules of the
  directory they are bound from; a device fwe makes of a host socket or
  pipe, opened without `IOCTL_DEV`, keeps no mark: its `ioctl` is not
  refused.

### Signal delivery and timing

- Another process's `/proc/<pid>/status` (and its threads') lists no
  signal sets (`SigQ`, `SigPnd`, `ShdPnd`, `SigBlk`, `SigIgn`,
  `SigCgt`) while it is stopped (by the host, a job-control stop or a
  ptrace stop) or a zombie, nor while it does not answer within two
  seconds (hung, or its handlers held up): they are its own to tell,
  asked through its mailbox and answered from its wake handler without a
  lock (`procvm::remote_signals`).
- `RLIMIT_SIGPENDING` counts the signals pending in each process, not in
  all of a user's processes as Linux does, and so does `status`'s
  `SigQ`. A process queues at most 4096 real-time signals whatever its
  limit. A process at its limit leaves another's signals in its mailbox,
  so that sender gets `EAGAIN` only once 64 more wait there.
- A signal the host lacks reaches only fwe's processes (`EINVAL` to any
  other).
- A blocked signal whose action the host applies (ignored, or a default
  that ignores or continues) loses its sender, which matters only if a
  handler is installed before it is unblocked.
- A signal from outside fwe (or to a process group) that arrives while an
  fwe handler runs comes with no sender.
- A blocked signal pending across an `execve` arrives with fwe's own pid
  as sender.
- A signal arriving between a blocking call's start and its host wait is
  noticed only when the call ends, except for `poll`, `select`, the
  `epoll` waits, `rt_sigsuspend` and `rt_sigtimedwait`; a futex wait
  notices one within 20 ms.
- A call rerun after an interruption the guest does not see starts its
  timeout over.
- A fault signal sent by a process fwe did not start is taken as a fault:
  in the VM it ends the process, with the signal's default action.
- A process-wide signal left at its default action and sent while every
  thread blocks it stays with the thread macOS parked it on rather than
  acting when another thread unblocks it (a caught one is handed on,
  except in the VM).
- A sleep or timeout ends tens of microseconds late (the host's timer
  wake and fwe's return to the guest), and on a loaded host it, or the
  gap between two successive calls, can stretch to milliseconds. On a
  virtual Mac (a CI runner) the host's own `NOTE_CRITICAL` timers, and so
  fwe's, end up to half the wait late (10 ms at most).
- A `CLOCK_REALTIME` timerfd set for an absolute time does not follow a
  later change of the host's clock, and `TFD_TIMER_CANCEL_ON_SET` never
  cancels.

### Event descriptors

- `/dev/ntsync` is native only: a process in fwe's VM has none (Wine there
  keeps its objects in wineserver). An NT synchronization instance has 256
  slots for waits that sleep at once; a wait past them fails with
  `ENOMEM`. A pulsed event lets go a
  wait for all of objects the pulsing process does not all map only if
  the others are there when the woken wait tries again, not when the
  event was pulsed.
- `EPOLLEXCLUSIVE` wakes one waiter only for a pipe, and counts only the
  writes fwe's processes make with `write` and `writev`. A socket (a
  shared listening socket among them) or a pipe another program writes to
  wakes every waiter, which then race for what is there (a non-blocking
  `accept` the others lose fails with `EAGAIN`); the host tells no waiter
  that another took it.
- An edge-triggered set sees a pipe written to anew only by what it holds
  and what the process read through the descriptor it watches: reads
  through a duplicate of the read end, or by another process sharing it,
  go uncounted, and a write that leaves the pipe holding no more than
  when last reported is no edge.
- `EPOLLPRI` reports a TCP socket's urgent data (and a mounts file's
  change); on another socket it reports nothing.
- inotify:
  - a change by a program fwe does not run raises no event;
  - `IN_DELETE_SELF` comes as the last link goes, not the last
    descriptor;
  - a close raises its event once no descriptor of the open file is left
    in the process, and one by `dup2` or `close_range` raises none (exit
    and `execve` do);
  - an instance goes when the process that made it closes it or ends, even
    if a child holds it;
  - two processes raising events at once can leave an identical event
    unmerged, or merge one with an event already read.

### IPC, sockets and keys

- System V: `SHM_INFO` reports no resident pages; a segment stays
  attached in a VM fork child without being counted for it; `SHM_LOCK`
  charges a user's locked segments within the IPC namespace, not across
  namespaces as Linux's per-user count does, and wires an attachment made
  later only in the process attaching.
- POSIX message queues:
  - `poll`, `select` and `epoll` see a queue's descriptor as always ready;
  - a queue's file in `/dev/mqueue` is read, not opened as the queue or
    removed;
  - a guest `flock` of a queue descriptor is not held;
  - `RLIMIT_MSGQUEUE` counts the user's queues in the namespace only;
  - a registration goes with `close` or `execve` of a descriptor, not
    `dup2` or `close_range`.
- Descriptors passed with `SCM_RIGHTS`:
  - an epoll descriptor cannot be (`EINVAL`);
  - a timerfd's expiries are counted apart in sender and receiver;
  - an inotify instance takes no watches in the receiver (`EINVAL`);
  - a message queue, namespace, mount API, Landlock ruleset, loop device,
    pseudo-terminal master or synthesized `/proc` directory descriptor
    arrives as the host object behind it;
  - a receiver that is not an fwe process sees two more descriptors (the
    bundle and its lifeline) with any of the descriptors fwe stands in
    for;
  - `MSG_PEEK` gives no descriptors (Linux gives copies), as macOS gives
    none on a peek;
  - a socket passed by a sender that ends before its receiver takes it can
    lose what it held, if macOS collects it in between (the sender holds
    the bundle that keeps it reachable).
- Credentials: a message sent on an end by the process that made or
  connected it carries that process's credentials as they were at the
  connection (Linux takes them as they are when it sends); an unconnected
  datagram carries the sender's only to a bound socket that asked for
  them.
- Sockets:
  - what fwe keeps of a socket
    ([Sockets and terminals](#sockets-and-terminals)) is each process's
    copy, so a change one process makes is not seen by another that shares
    the socket (a fork child's, or one it was sent to, which has it as it
    was then);
  - a socket closed with bytes held back sends them without waiting;
  - an abstract name whose socket is bound but not listening counts as
    free;
  - options whose data comes in control messages (`IP_PKTINFO`,
    `IP_RECVTTL`, `SO_TIMESTAMP`) are refused, and so are `TCP_INFO`,
    `TCP_CONGESTION`, `SO_BINDTODEVICE` and `SO_MARK`
    ([the full list](linux-on-macos.md#ipc-and-networking)).
- Keys: no `/sbin/request-key` helper runs, so a constructed key is
  negative and `KEYCTL_INSTANTIATE`, `NEGATE`, `REJECT` and
  `ASSUME_AUTHORITY` have no authorisation key; asymmetric keys are RSA
  only (`ENOPKG` for ECDSA and others); a certificate signed with SHA-3 or
  Streebog has no signature a restriction can check.

### Graphics and sound

- Only the display fwe's own `DISPLAY` names is the host's: another
  display number a guest names is looked for in its root.
- A server without MIT-SHM 1.2 sees a guest's `ShmAttach` name a segment
  it cannot find, and the client draws without shared memory if it can.
- The GPU is Vulkan through fwe's driver, OpenGL through Mesa's Zink on
  it.
- Geometry shaders and cull distances are not offered (Metal has none),
  so Zink's OpenGL stops short of 3.2, Wine's Direct3D 11 makes devices
  at feature level 9_3 at most, and DXVK and VKD3D-Proton do not start
  ([Wine](linux-on-macos.md#wine)).
- The GPU's window systems are X11's (xcb and Xlib surfaces, of 24- and
  32-bit windows) and Wayland's, of B8G8R8A8 images, each frame copied
  to the X server or a shared memory buffer.
- Last-vertex draws (fwe's, on MoltenVK):
  - an indexed draw reads its indices as they were when its render pass
    instance began, not as a shader of the instance wrote them;
  - a render pass instance resumed in another command buffer than the
    one that began it draws its last-vertex draws with the first vertex
    provoking (fwe says so once);
  - an indirect draw that is not indexed draws at most 1,048,576
    primitives;
  - an indexed indirect draw's lists take at most 256 MiB; fwe says when
    it cuts one to fit.
- Transform feedback (fwe's, on MoltenVK):
  - a draw reads its indices and vertices as they were when its render
    pass instance began;
  - a draw in a render pass instance resumed in another command buffer,
    or in a secondary command buffer where transform feedback was begun
    in its primary, is not captured (fwe says so once);
  - an indirect draw that is not indexed captures at most 262,144
    vertices of each instance;
  - transform feedback after a tessellation or geometry shader is
    refused (`VK_ERROR_FEATURE_NOT_PRESENT`), as is a captured 64-bit
    output, which Metal has none of;
  - draws from a counter buffer (`vkCmdDrawIndirectByteCountEXT`) and
    streams other than the first are not offered.
- Of the GPU's memory, only images are shared with other processes, as
  dma-bufs of linear layout: buffers, opaque memory descriptors and
  semaphores are not (no external semaphores; dma-bufs order their work
  as Linux's implicit fences do).
- Video coding, debug callbacks and the driver's layers are not offered.
- A null image descriptor fwe stands in for is a 2D image of zeros
  whatever the shader's image type, and what is written to a stand-in can
  be read back from it.
- Memory the driver maps for a program (`vkMapMemory`) is the driver's,
  placed by the host below the guest's mappings, and is not in
  `/proc/self/maps`, as fwe's own is not.
- A fork child moves into a fresh fwe to use the GPU only if it is not
  traced, shares no address space or descriptor table with another
  process, has no thread with namespaces or a file-system view of its
  own, no POSIX timers and no AIO contexts, and its main thread is alive
  ([Moving into a fresh fwe](#moving-into-a-fresh-fwe)). The VM backend
  has no GPU.
- There is no ALSA device (`/dev/snd`): a program that opens one finds
  none, and only ALSA's PulseAudio plugin plays.
- fwe's sound server, and the Mac's PulseAudio server, take no shared
  memory of the guest's, so every client's sound is copied through the
  socket.
- fwe's sound server has one sink and one input, the Mac's default
  output and input devices, at 48 kHz stereo: a stream of more channels
  is mixed down to two, and the Mac's device converts to its own rate
  and channels. It has no modules, cards, ports or extensions: loading a
  module fails (`NOTSUPPORTED`), and `pactl` lists none. Compressed
  formats (passthrough) are refused. Its sink's volume is its own: the
  Mac's output volume applies after it, and is not shown to the guest.
- A PulseAudio server named by TCP (`PULSE_SERVER=tcp:…`) is reached as
  any host connection, its cookie the guest's own.
