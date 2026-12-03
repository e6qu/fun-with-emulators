# Code made at run time

This document covers code a program makes as it runs, which fwe runs by
translation: why, how, how changes are found, what it costs, what is
tested, and how other translators compare. How fwe prepares the code of
a program's files is in
[linux-on-macos.md](linux-on-macos.md#which-instructions-get-translated-and-how);
the current limitations are in
[architecture.md](architecture.md#known-limitations). The code is
`crates/native/src/jit.rs` and `jit/kept.rs`.

## Summary

A JIT compiler (HotSpot's, V8's, LuaJIT's, Racket's, Guile's) writes
machine code into memory as the program runs and then runs it. So do
self-modifying programs, code built on the stack, and Wine loading
Windows code. fwe cannot prepare such code as it prepares a file's: the
code does not exist when the program is loaded, and the program keeps
writing, patching and copying it. Natively, fwe runs it by
**translation**: when the program jumps to code it made, the block there
is translated into fwe's own code cache and run from there, and the
program's memory stays exactly as the program wrote it. In the VM
backend, code made at run time runs as it is: the guest's `x18` and
system calls are its own there.

```mermaid
flowchart TD
    made["the program writes code, flushes it (ic ivau) and makes it executable;<br/>fwe maps it readable, never executable"] --> jump["the program jumps to it"]
    jump --> fault["instruction fetch fault"]
    fault --> tr["the block is translated into the code cache<br/>(or a kept translation of the same words taken)"]
    tr --> run["the translation runs"]
    run -- "direct branch, first run" --> out["way out into fwe"]
    out --> link["target translated, branch linked to it"] --> run
    run -- "indirect branch or return" --> look["table lookup, no lock"]
    look -- found --> run
    look -- "not found" --> out
    run -- "ic ivau over changed code" --> gate["the flush calls fwe's gate"]
    gate --> drop["translations of that line whose words changed dropped, links to them undone"]
    drop -- "next run" --> fault
```

## Why translation

A JIT keeps more than code in its code pages: headers, constants and
addresses beside the instructions (HotSpot its code blobs' headers and
trampolines' targets, V8 its metadata and compressed pointers). It reads
that memory back, patches calls and constants in place, copies code
from a buffer to its final place, and walks stacks of return addresses
into it. macOS has no memory that can be run but not read, so any
instruction fwe rewrote in place there would be seen, and could be
copied, compared or patched over by the program.

So fwe changes nothing in that memory and never lets the host run it.
Memory the program makes executable after mapping it (`mprotect` adding
`PROT_EXEC`), maps writable and executable at once, or maps from a file
shared and open for writing (a memfd a JIT maps twice) is mapped on the
host readable and never executable. Code that was executable and never
writable, made executable again (glibc's dynamic linker adds `PROT_BTI`
so to every object built for BTI), is unchanged and runs as it did. Only
code that runs is decoded, following the program's control flow, so
nothing has to tell code from data. Rosetta 2 and DynamoRIO run code
generated at run time the same way.

Code fwe prepared that comes to run by translation (made writable and
executable again, as a text relocation does, or a page of an image no
stub space reaches) is read as the program wrote it: a site's branch to
its stub is read as the site's own instruction (`prepare::original`),
and the pages no stub space reaches hold the program's words again. The
records of the sites go with the memory when it is unmapped or mapped
anew. Code a program copies from its own code and runs (gVisor's Sentry
copies its stub code into each stub process) holds fwe's branches to
stubs, whose targets are then nowhere: a branch in translated code whose
target is neither a stub nor code of the program's is looked up among
the words fwe wrote at sites, and where the words around one site are
the copy's (eight at least, as far as they agree each way) it is read as
that site's instruction, where the copy is (`prepare::copied_from`).
Before code fwe prepared is unmapped or mapped over, the copies of its
sites in code run by translation are found and kept as the sites'
instructions (`prepare::keep_copies`): a gVisor stub process unmaps all
of its Sentry's code but the stub code copied from it, and runs that
copy's blocks for the first time afterwards.

## How it runs

- **The fetch faults.** A jump into such memory faults; fwe translates
  the block of code at that address into its code cache and goes on
  there. A block is at most 64 instructions and ends at an unconditional
  or indirect branch, at an `isb`, and at its page's end. It goes on past
  a conditional branch, whose taken way leaves it, except where the
  block holds the target (a loop's way back, a skip ahead): then the
  branch goes to the block's own translation of the target with the
  same registers in place, with no way out and no block of its own.
- **The translation** holds the program's instructions as they are,
  except those whose meaning depends on where they are or that macOS
  does not let a program run unchanged: `adr`, `adrp` and literal loads
  are computed from the program's address; uses of `x18`, system calls,
  thread-pointer accesses and instruction cache flushes are expanded
  inline as their stubs are; branches out of the block go to
  translations.
- **Direct branches** go through fwe the first time and are then linked
  straight to the target's translation (the conditional branch itself
  where it reaches, else its way out at the block's end). A branch to
  code that is not translated (a runtime's helper a JIT calls with `bl`)
  goes straight there where a branch reaches, otherwise through a veneer
  that loads the target into `x16`, as a linker's veneer does (the
  procedure call standard lets a direct branch to other code clobber
  `x16` and `x17`). A `cbz` or `tbz` of `x18` tests the program's `x18`
  inline.
- **Calls and returns.** A call puts the program's own return address in
  `x30`, so the stack holds only the program's addresses. A direct call
  sets `x16` to it, and its `bl` goes to the target's call entry, the
  word before the target's saved entry, which moves it into `x30`; until
  the call is linked, the `bl` goes to words out of line that do the
  same and go into fwe. An indirect call sets `x30` in words out of line
  that its `bl` goes to after its lookup's first look. The block goes on
  after the `bl` with the code after the call. A return looks its
  address up in a table of returns first and, found, goes back to after
  the call's `bl` with `ret`, which the processor predicts from the `bl`
  as it predicts a native return. A call is made once: a block that
  comes to a call another block made already branches into that block's
  words, so a return address has one way back.
- **Indirect branches**, and returns not found among the returns, look
  their target up in a table of translations by program address. One
  16-byte load reads an entry's address and translation together
  (single-copy atomic, as the table's writes are), so a match leads to
  the target's own translation. Through `x16` or `x17`, which the lookup
  takes for itself, the target is read again from its slot to compare,
  the translation kept in `x18` meanwhile. Lost to a kernel entry that
  zeroes `x18`, it reads as a target not translated, and the branch goes
  on as the program made it (from the near table, which holds
  translations only, it reads as a miss).
  - A lookup looks first in a near table, one entry for each 64 bytes of
    the program's code, which keeps the entries of thousands of
    functions in the data cache, as the full table (an entry for each
    instruction) cannot: the branch through a register waits for that
    read. Not there, the address is looked for, out of line, in the
    table's entry its bits pick, then in the other entry of that one's
    pair, so two targets that pick one entry do not push each other out
    at every turn. A miss goes through fwe once and fills the table.
  - An indirect branch into code that is not translated (a library's)
    restores `x16` and `x17` and goes through the program's own
    register, so every register is as the program left it: code can
    count on more than the procedure call standard promises (HotSpot's
    atomic stubs clobber only `x8`, `x9` and `x30`, and HotSpot keeps
    values in `x16` across them).
  - A branch through `x18`, or a call through `x30`, takes fwe's trap.
- **`x16` and `x17` stay saved.** A lookup needs two registers, and the
  program owns them all, so the lookup saves `x16` and `x17` in two slots
  of the thread's own (reached through `tpidrro_el0`, as `x18`'s slot
  is). The translation it reaches keeps them there until one of its
  instructions names them or fwe's code for one needs them in their
  registers (a system call, a read of the thread pointer, another
  expansion), and restores them there; a way out or the next lookup
  saves them again only if they were restored. Code that never names
  them (an interpreter's dispatch, calls through pointers, a recursion
  moving `sp` at each call) runs its calls, returns and lookups with no
  save or restore between them. A save, with no register free, stores
  both through `x18` in one group (as stubs keep registers,
  [linux-on-macos.md](linux-on-macos.md#x18-a-stub-per-use)): four words;
  a restore is four.
  - A block reached by a direct branch that holds the program's own `x16`
    and `x17` is entered past its restore. Where the block starts with
    code that runs either way, it is entered at a copy of that code made
    with them in place, which joins the rest at the restore. The copy is
    made only once such a branch first comes to the block: most blocks
    are entered only with the registers saved (by lookups, by branches
    from code that never names them, and by fwe, which puts them in their
    slots as it goes on into a block).
  - A fault or signal anywhere in between is delivered with the
    program's `x16` and `x17`.
- **`x18` in `x17`.** macOS keeps `x18` for itself, and Linux code uses it
  like any other register (HotSpot's C2 allocates it), so outside
  translations each use of `x18` is a stub that reads and writes the
  program's value in a slot of the thread's (three saves and loads
  around it).
  - Where a translation has `x16` and `x17` saved, `x18` is loaded into
    `x17` once (the slot's address in `x16`), each instruction naming it
    is made to name `x17`, and the value goes back to its slot before a
    branch, a lookup or the restore. A block that uses `x18` before
    anything else loads it at its start, and a way out holding it enters
    such a block past that load: a loop keeping a value in `x18` runs as
    fast as with any other register. A fault or signal there is
    delivered with the program's `x18` taken from `x17`.
  - Where `x16` and `x17` are the program's (HotSpot allocates them
    too), an instruction naming `x18` gets a scratch register kept in a
    TSD slot through `x18`, as a stub's, preferring one the code after it
    writes before reading, so nothing waits for it to be loaded back. A
    fault or signal inside it is delivered as at the instruction, its
    scratch register read back.
- **Code a translation calls is translated too.** A runtime's helpers in
  its library, the C library, the program's own functions: code fwe
  prepared in place that a translation calls or branches to runs from
  translations as well, read as the program wrote it (each instruction
  fwe rewrote taken from the record of what it was), so what it calls and
  where it returns stay in translations: a C helper's return into a
  JIT's code is a lookup, not a fault. A return is followed only to
  where a translated call returns, or to where the code that came into
  the JIT's by a branch fwe could not link returns (below); a return to
  a caller that runs as it is (the code that called into the JIT's) goes
  back there. The same code keeps running as it is wherever code that is
  not translated calls it.
- **Calls into translated code.** Native code's call into a JIT's code
  faults the first time. That call site (`blr`) becomes a `bl` to a stub
  in reach that looks the target up as a translation does and goes to
  its translation, so later calls do not fault.
  - Where the fault came from code a direct call (`bl`) led to, past a
    branch through a register (a tail call into a JIT's compiled code,
    as a runtime's entry stubs make), the `bl` is linked alike: its stub
    puts the call's target in `x16`, as a linker's veneer can, and looks
    that up, so the called code runs by translation and its branches
    into the JIT's code are lookups. Code read through such a site to be
    translated has its own word back. The host zeroing `x18` inside the
    stub's lookup makes that one call as the program wrote it, natively,
    and its branch into the JIT's code faults again (`FWE_TIMING` counts
    these entries apart).
  - A way in that tells nothing of where it came from has its return
    address (`x30`) followed instead: the code that came in goes on by
    translation from there, and its next ways in are lookups.
- **What the program sees stays its own.** Its memory reads back exactly
  as it wrote it. A fault or signal in a translation is delivered at the
  program's instruction, with its registers: an expansion stopped before
  its instruction ran is undone, one stopped after is finished. A system
  call made from a translation is the program's `svc`'s: a tracer stops
  there, a handler's frame holds it, and a restarted call is made again
  from it. A signal delivered as a thread goes on into a translation
  gets a frame with the program's state too.
- **Translations are kept.** The blocks made from a file's code (a
  runtime's library, the C library, the program's own) are kept on disk
  by the file's identity and the address it is loaded at, as prepared
  code is. A later process that comes to the same code takes them rather
  than translating it again; so does this process, for a block it
  dropped and needs again.
  - Code the program generated seldom comes again at the same address
    with the same words, and keeping a block costs about as much as
    making it, so each generated block is only noted (its address and
    its words' key). It is kept, by the program's file and its address,
    once a process makes it again where a past one noted it, and later
    processes take it.
  - A block is taken only where the program's words are as it was made
    from (with the words past them that its translation looked at), and
    so are the calls made in other blocks' words that it goes on into;
    otherwise it is made afresh. Each build of fwe keeps its own.
- **The code cache** is made of 128 MiB chunks (what a branch reaches),
  each mapped twice: writable for fwe, executable for the threads that
  run it.
  - A block's words are made in two parts (`asm::Asm`): its hot words,
    which run each time it runs, and its cold ones, which run only on the
    way into fwe or out of the common case (a conditional branch's way
    out until it is linked, a return's second look and the rest of its
    lookup, a lookup's miss, a branch to code not translated).
  - A chunk is filled a segment at a time (at most 1 MiB, what a
    conditional branch reaches): blocks' hot words from the segment's
    start up and their cold ones from its end down, so the hot words of
    blocks made one after another lie together, each block's cold words
    in reach of its conditional branches.
  - A full chunk is followed by a new one, or, when at least half of the
    cache holds translations dropped since, the cache is emptied with
    every other thread stopped, keeping aside the translations a thread
    might be in or return into; the code is translated again as it runs.
  - A fork child gets its own copy of the cache.

## Code that changes

### Why a program flushes the instruction cache

An arm64 core fetches instructions through an instruction cache of its
own, beside the data cache its loads and stores go through. A store of
new code lands in the data cache; the instruction cache might hold the
old instructions at that address, and the core might run them. So the
architecture has a program that writes code make it visible before it
runs it, with these steps for each cache line it wrote (the line sizes
are in `CTR_EL0`: 64 bytes on Apple's processors):

```
dc   cvau, x0     // data cache: clean the line to the point of unification
dsb  ish          // wait until that is done, for every core
ic   ivau, x0     // instruction cache: invalidate the line
dsb  ish          // wait until that is done, for every core
isb               // this core: fetch what follows afresh
```

- **`dc cvau`** ("data cache clean by virtual address to the point of
  unification") writes the line out of the data cache to the level
  where instruction fetches and data accesses meet, so a fetch can see
  it.
- **`ic ivau`** ("instruction cache invalidate by virtual address to
  the point of unification") discards the line from the instruction
  caches of every core in the inner shareable domain, so the next fetch
  there reads the new code. User code can run it (Linux and macOS
  allow it at EL0). It names an address, but the instruction cache that
  the `CTR_EL0` fwe gives describes is physically indexed and tagged
  (PIPT, as Apple's is), so it works on the memory behind the address: a
  flush through any mapping of that memory flushes them all.
- **`dsb ish`** waits for the maintenance to finish everywhere, and
  **`isb`** has this core drop instructions it has already fetched.
  Another core that runs the new code needs an `isb` (or another
  context synchronization, such as an exception's return) of its own.

`__clear_cache` (GCC's `__aarch64_sync_cache_range`, LLVM's
compiler-rt), and each JIT's own routine (HotSpot's
`ICache::invalidate_range`, V8's `FlushInstructionCache`, LuaJIT's
`lj_mcode_sync`), run this sequence over the range written. A processor
can report in `CTR_EL0` that it needs part of it no more: with `IDC` set
the clean is not needed, with `DIC` set the invalidation is not needed,
and these routines skip it. The value fwe gives a program that reads
`CTR_EL0` is Apple's under Linux, with both clear
([linux-on-macos.md](linux-on-macos.md#ctr_el0-emulated-when-it-traps)),
so a program that writes code always runs `ic ivau` over it.

### What fwe does with it

fwe takes that flush as the program's word that the code changed:

- **`ic ivau` calls fwe.** In code prepared in place it is a site whose
  stub runs the instruction and calls the system-call gate; a
  translation expands it the same way. The gate drops the translations
  made from that cache line (64 bytes) whose words changed, and the code
  is translated again when it next runs. A translation whose words are
  as they were stays: a JIT also flushes lines whose instructions it
  left alone (a word of data beside them changed, code written next to
  them). A translation running when its code is flushed goes on to its
  end: the `isb` that follows a flush ends a block, so code that
  rewrites instructions just ahead of itself runs the new ones.
- **The rest of the memory is the program's.** Nothing else it writes
  costs anything: a JIT's data beside its code, a constant patched, a
  trampoline's target changed.
- **Through any mapping.** A JIT that maps its code twice (a memfd,
  writable and executable) can flush either view, since both are the
  same memory: a flush through either drops the translations made from
  it.
- **Taken back if the same again.** A block a flush dropped is kept
  with the words it was made from; when its address runs again and the
  words are as they were (a method installed again where it was), the
  block is taken back instead of translated anew.
- **Other changes.** Mapping memory anew, unmapping it, changing its
  protections and giving it back (`MADV_DONTNEED`) drop its translations
  too, as does a write fwe makes into code itself (a debugger's
  breakpoint through `ptrace` or `/proc/<pid>/mem`, after which Linux
  syncs the instruction cache).

What this does not see is code a program changes without flushing it,
or that another process writes other than through its tracer: the old
translation keeps running, as stale instructions can on Linux on a
processor that reports `DIC` clear.

## In the code

- **Entry:** `on_fault` passes an instruction fetch fault to
  `jit::enter`, which translates the block (`jit::translate`) and
  resumes the thread at its saved entry, the program's `x16` and `x17`
  put in their slots (`jit::park`), as `jit::exit` does at the block a
  way out leads to.
  - A block is translated with the translator's lock let go
    (`jit::translation`), from one look at the program's words
    (`jit::with_snapshot`), at no address in particular (its
    expansions' starts set, and its branches resolved, where it is
    placed, `jit::place`). With the lock taken again it is placed only
    if the program's words are as it saw them and no other thread placed
    that block meanwhile; otherwise it is made again. A flush landing
    meanwhile finds nothing to drop, and the check sees the change.
  - The program's words are read as a copy from the guest is
    (`jit::words_at`), its fault recovered: code can go while it is read
    (another thread, or another process sharing the address space,
    unmaps it). Words not there to read make no translation, and the
    thread goes there itself, its fetch faulting as the program's.
  - A new block's direct ways out are linked to targets already
    translated, and ways out waiting for it to it (`jit::link_waiting`).
  - The lock is held for microseconds at a time, so a thread that finds
    it held tries again for a few of them (`fwe_kernel::shortlock`)
    before it sleeps on it: sleeping and being woken cost the host's
    scheduler far more than a hold.
- **Entries:** a block starts with its call entry (`jit::CALLED`: `x30`
  set from `x16`, where a direct call's `bl` comes in, `Word::Called`),
  then its saved entry, where lookups and direct branches with `x16` and
  `x17` saved come in (`Block::body`, `jit::ENTRY_AT`).
  `jit::keeps_saved` tells which instructions run with them saved;
  `jit::body_of` restores them before any other.
  - Its unsaved entry (`Block::unsaved`), for a direct branch from words
    that hold the program's `x16` and `x17`, is past that restore when
    the block starts with it. Otherwise the block is made without one,
    and dropped and made again with one when such a branch first comes
    to it (`jit::translation`'s `unsaved`; a way out that only
    `jit::link_waiting` would link is left to its first run).
  - That entry is a copy of the words up to the restore made with the
    registers in place, which branches into the rest; or, at a call or a
    branch through a register that the saved words make with them saved,
    it saves them and branches there; where those words name `x18`,
    which the saved words keep in `x17`, it is a save of `x16` and `x17`
    and a branch into the saved words.
- **Ways out:** a block's way out (a direct branch's, or a lookup's
  miss) saves `x16` and `x17` in their slots unless they are saved
  already (`Word::Out`'s `saved`), puts its own address in `x16` and
  branches to its chunk's exit stub (`jit::exit_stub`, the chunk's first
  words, which branch to the exit gate): two or three words. The exit
  gate (`gate::fwe_exit_gate`) saves the program's registers in the
  thread's block, as the system-call gate does, and calls
  `jit::gate_exit` without a signal; anything else (code not translated,
  a signal to deliver) takes the gate's `brk`, whose handler goes on from
  the block.
- **Linking:** the target is translated and the way out patched to the
  entry for its state of `x16` and `x17` (`jit::entered`), as is the
  conditional branch it is the taken way of, where that reaches, and a
  direct call's `bl`, to the target's call entry (`State::link`, undone
  by `State::unlink`, which puts the first word back and the branch to
  the way out again).
  - The blocks the target goes on to, whatever its conditions, are made
    with it, a few deep (`jit::ahead`), and linked at once.
  - Patched words have their instruction cache lines invalidated
    together, with one barrier for all (`State::sync_patched`), before
    the translator's lock is let go; a new block is invalidated as it is
    written, before it is published.
  - A target that is code not translated is branched to where a branch
    reaches and `x16` and `x17` are the program's, else through a veneer
    block (`jit::veneer`).
  - A way out with the program's `x18` held in `x17` (`Word::Out`'s
    `x18`) is linked past the target's load of it (`Block::x18`,
    `jit::in_x17`, `jit::put_x18`). A `cbz` or `tbz` of `x18` loads it
    into `x16` and tests it there.
- **The table** of translations by guest address is 2^20 entries of
  (address, translation) at 2^45 (32 TiB, reachable with one `orr`),
  each 16 bytes, aligned and written whole (`stp`) for lookups that read
  it whole (`ldp`, single-copy atomic on every Apple processor:
  FEAT_LSE2). Its place is taken as fwe starts (`jit::configure`),
  before the program maps anything that could take it.
  - An address goes in the entry its bits 2 to 21 pick, its earlier
    holder moving to the other of that one's 32-byte pair
    (`jit::publish`), where a lookup that misses the first looks next. A
    target outside run-time code (a library's) gets translation 0; a
    dropped entry is cleared.
  - The near table (`jit::NEAR`, at 2^46) is laid out alike, an
    address's entry picked by its bits 6 to 19, with its bits 0 to 5 as
    the index's top six (`jit::near_entry`, `jit::near_look`, three
    instructions from the target: functions 64 bytes apart have entries
    side by side, and a switch's cases close together have their own).
    It holds the translation of the address there published last. A
    lookup through `x16`, `x17` or `x18` (`jit::slot_look`), whose
    target is in its slot, reads the entry whole, keeps its translation
    in `x18`, and reads the target again into `x17` to compare.
  - The table of returns' tail, a return whose first look misses, and
    call sites' stubs look in the table alone.
- **The table of returns** at 2^45 + 2^44 is laid out as the table of
  translations: a call's return address and the words after its `bl`
  (`jit::RETS`; the call's words out of line are a `jit::Side`),
  published and dropped with the block that holds the call.
  - A return through `x30` holds only its first look in the table; its
    miss goes on in the return tail its chunk keeps after the exit stub
    (`jit::tail`, the asm label `TAIL`): the pair's other entry, the
    table of translations, the return made as it is to code not
    translated, and the way into fwe, which `jit::exit` takes as a
    return. A thread stopped in the tail is as at the return's target.
  - A call made in a block's words is noted (`State::calls_made`,
    entered with `x16` and `x17` saved); a block translated later that
    comes to it ends in a way out linked into those words
    (`Exit::Join`), through fwe again if that block is dropped.
- **The code cache's views:** each chunk is mapped twice with
  `mach_vm_remap`, written through the writable view and run from the
  executable one; `jit::in_cache` tells a cache address without a lock.
- **Following:** an exit to code fwe prepared in place
  (`jit::followable`: in an executable mapping of the guest's, not a
  stub) is translated as well, except a return, which is followed only
  to the return point of a translated call or of an entry by fetch not
  linked to its site (`State::returns`). Such code is read through
  `prepare::original`, which gives back the instruction at a site from
  the sites recorded as stubs were made (`prepare::SITES`), checked
  against the stub's branch back, and a site's `blr` or `br` from those
  linked to call stubs (`prepare::CALL_SITES`); a copy of a site's word
  elsewhere as that site's (`prepare::copied_from`), or as kept when the
  site's code went (`prepare::COPIES`).
- **Call sites:** a fetch fault whose `x30` follows a `blr xN` in code
  prepared in place, `xN` holding the target, or a `bl` to code prepared
  in place, links that site (`jit::call_site`, `jit::link_call_site`):
  with every other thread stopped, a stub doing the table lookup goes in
  the spare page every stub region and loader arena keeps
  (`prepare::call_stub`), and the site becomes a `bl` to it.
  - A `bl`'s stub puts its target in `x16` before the lookup and again
    before going to it untranslated, and its target is translated as it
    is linked.
  - A target the table knows to be code not translated is called as it
    is; one it does not hold (a function a JIT made since) goes into fwe
    through the exit gate, as a translation's lookup miss does: the
    stub's way out in `x16`, which `jit::exit` finds in
    `State::call_stubs`.
  - A thread stopped in such a stub is as at the site, which calls again
    (`jit::call_stub_to_guest`): a handler running translated code might
    save its own `x16` and `x17` in the slots meanwhile.
- **`br x18`:** a jump table's branch, prepared with a stub of its own
  (`jit::x18_branch_stub`): the program's `x16` and `x17` saved as a call
  stub saves them, and into fwe through the exit gate, its way out after
  the save. `jit::exit` takes the program's `x18` from its slot as the
  target and follows it, translated, until the function returns to code
  that runs as it is. A thread stopped in the stub is as at the site
  (`jit::x18_branch_to_guest`); the stub's last word, never run, branches
  back past the site, so `rewrite::site_of` and `prepare::original` tell
  the site as for any stub.
- **Guest state:** each translated word records what it stands for
  (`Word`: the guest instruction, with `x16` and `x17` saved or not or
  on their way into their slots, a point inside an expansion before or
  after its instruction, a lookup, a way out; in an exit stub, the way
  out in `x16`), so `jit::to_guest` turns a fault, signal, system call
  or tracer stop there into the guest's state at its instruction: an
  expansion is undone (`undo`, reading back what it pushed) or finished
  (`finish`, `step`, carrying out its remaining words).
- **Flushes:** the `ic ivau` stub (`rewrite::flush_stub`) runs the
  instruction (except through `x18`, whose value only the gate knows; the
  gate invalidates that line itself) and calls the gate as a system
  call's stub does. The gate tells the two apart by the stub's load of
  its address (`rewrite::flush_reg`) and calls `jit::flushed`, which
  drops the blocks made from that line whose words changed
  (`jit::drop_lines`): it unpublishes their entries and re-patches the
  branches linked to them into ways out.
  - The other mappings of each file page code was translated from are
    noted as that code is first translated (`jit::note_aliases`) and as
    new mappings appear (`jit::mapped`), so a line flushed through one
    drops those of the page translated from.
  - Dropped blocks are kept in `State::dormant` and taken back by
    `jit::revive`.
  - The kernel tells the backend of the other changes
    (`Platform::jit_changed`, `jit_discarded`, and
    `procmem::on_code_written` for its own writes).
- **Emptying:** when the current chunk is full and dropped or retired
  translations are at least half the cache, `jit::flush` stops every
  other thread (`quiesce::stop_others`) and scans their registers, 2 MiB
  above each `sp` and the gate blocks for cache addresses: the blocks
  found are retired (kept, found by no lookup, never linked), and each
  chunk holding no retired block is reused. Otherwise a new chunk is
  added, up to 64 (8 GiB).
- **Kept translations:** `jit::kept` keeps a block (`kept::keep`) as
  `jit::translate` made it, before it is placed: the program's words it
  was made from and those past them it looked at (`jit::with_snapshot`
  tells how many it read), where its own end, the calls made in other
  blocks' words in its words' range (`State::calls_made`), its hot and
  cold words with their branches still to resolve (`Asm::fixups`), what
  each word stands for, packed (`Packed::put`), and its calls.
  - The records are files in fwe's private directory, under
    `v<format>-translations/<UUID of fwe's image>-<its thread
    slots>/<device>-<inode>-<load address>/` (the program's own file by
    its host identity, as the maps record names it by none; code the
    program generated under its file's, with `ffffffffffffffff` for the
    address, `kept::generated`).
  - Each process adds the records it made as one more file as it ends or
    replaces its program (a fork child its own only), written aside and
    moved into place, and maps a part's files read-only the first time
    it translates code there; one that finds eight merges them into one,
    keeping an address's newest eight records.
  - Generated code's notes are one table in its part's directory
    (`seen`, `kept::Seen`: a hash of each block's address and key, found
    by open addressing in one or two reads), which each process that
    made some writes again with its own added. Past half a million
    notes, each write keeps a share of the older ones chosen by their
    bits mixed with a salt of its own, so those left out are spread
    evenly. A record of generated code is written only for a block found
    there (`kept::keep`), and a process looks for one only at the
    addresses its part's records are for, a set it makes as it maps
    them.
  - A file's table lists its records in address order, each with a key
    (how many of the program's words it was made from and their hash,
    `kept::key_of`), so a look for a block halves the table and reads
    only the records whose key its words match: no index is made, and a
    JIT that writes other code at the same addresses run after run costs
    no more reads.
  - `jit::translation` looks for a record of the code before it
    translates (`kept::take`; for a block made again for its entry with
    the program's own `x16` and `x17`, the record with that entry
    first), and places a block taken (`Asm::restore`) as one just made,
    the literal of each system call's and flush's stub set to where the
    gate is in this process (fwe's image lands elsewhere in each,
    `kept::relocate`). Other builds' records are deleted once they are
    an hour old.
- **Fork and exec:** `fork` holds the translator's lock (`jit::hold`),
  and the child maps each chunk's executable view again from its own
  copy of the writable one (`jit::forked`); an in-place `execve` drops
  every translation (`jit::reset`).
- **One lock:** the translator's state is behind one lock, taken to
  translate, to link a way out, to drop a flushed line and to enter by
  a fetch. Lookups and linked branches take none.

## What it costs

| Event | Cost | How often |
|---|---|---|
| a block's first run | a fault and a translation | once per block, and again after a flush that changed it |
| a direct branch's first run | a call through the exit gate | once per branch, then linked |
| a call | the return address set and a `bl` to the target (after a table lookup, and through words out of line, for `blr`) | each time |
| a return | a lookup in the table of returns, about seven instructions, and a `ret` the processor predicts; a return the table does not hold looks its target up as an indirect branch does | each time |
| an indirect branch | an inline look in the near table, about ten instructions, and a save of `x16` and `x17` where the code before it named them; not there, the table's, out of line | each time; a miss in both goes through the exit gate |
| a call or branch from native code into JIT code | a fault, then a table lookup in the site's stub (a target not translated yet: a call through the exit gate) | a fault once per call site, then linked (a branch no call leads to: followed) |
| a `br x18` in code that runs as it is | a call through the exit gate, then the function translated | each time the function is entered there from code not translated |
| `ic ivau` | a call through the gate | each cache line the program flushes |
| anything else the program writes | nothing | |

What fwe counts, for the benchmarks to report
(`crates/native/src/jitcount.rs`):

- **`FWE_TIMING=1`**, as a process exits:
  - blocks translated, ways out taken through fwe and their time,
    entries by fetch (and their places), cache lines flushed, blocks
    dropped and taken back, emptyings of the cache, and the translator's
    lock waited for and held, by holder;
  - the blocks made from files and from generated code and the time each
    took, and the time of each step of making or taking one (reading its
    words, looking for a kept one, translating, checking, packing,
    keeping, finding room, writing, indexing, linking);
  - the program's words a block holds and what ended it; blocks made
    with a second pass for the program's own `x16` and `x17`, those
    entered there and those made again for it; blocks made ahead;
  - blocks taken from those kept (the records read and the files mapped
    to find them), and the generated blocks made again where a past
    process made them (and so kept);
  - the blocks in use that only a direct branch leads to, by where the
    branch is (and, with `FWE_JIT_COUNT`, how often they ran: each run a
    branch from one block into the next that a trace would not take).
- **`FWE_JIT_SEEN=<dir>`:** each process adds the blocks it made
  (address, a hash of the words their translation read, past their own
  too, as a kept record is keyed, and one of the other things a record
  is taken by: the calls made in other blocks' words that the block goes
  on into, and whether it has the entry for the program's own `x16` and
  `x17`) and counts those an earlier one made, at the same address (and
  of those, the ones two or more earlier processes made there the same
  in all three, which it could have taken from kept translations, with
  why each was not: the nearest record found) or elsewhere. The
  benchmarks run each JIT runtime three times so and fail if the third
  makes any block of generated code two earlier runs made so.
- **`FWE_JIT_COUNT=1`:** blocks count their runs, ways back their
  returns, and lookups through a register whether they go where they
  went last (the words then differ). The report adds the blocks that
  ran, those made ahead that ran, the restores of `x16` and `x17` by the
  instruction that caused them, the lookups that went where they went
  last, the returns into generated code by the call they come back from,
  and the pages of generated code that hold no word a translation
  changes.
- **`FWE_JIT_MAP=<dir>`:** the code cache's map as a process ends
  (`jit-<pid>.map`: a line for each block's hot and cold words, with its
  place, the program address it was made from, what each word stands for
  and the words), with which the benchmarks name the samples taken in
  translations and count blocks by where their code comes from.

The benchmarks ([ROADMAP.md](../ROADMAP.md) has their budgets) run a JDK
workload, a Node.js script and a Lua script under LuaJIT against the same
releases built for macOS, and the same machine code made at run time
under fwe and natively (`guests/c/bench.c`'s `jit`: calls and returns, a
switch through `br`, calls through a register, a loop, 4096 functions in
turn, and a function made and run once).

## Tested runtimes

In CI, each against what Linux prints:

- **Contract tests** (`guests/c/jit*.c`, `selfmod.c`, `perverse.c`):
  calls in and out (with `x16` and `x17` kept through signals whose
  handlers run translated code), branches in through a register (one
  fault, then linked), indirect branches, loops, PC-relative forms, `x18`,
  system calls, restarts, signals, faults resumed at a continuation, a
  tracer's stops, code patched, copied, flushed through either of two
  views, made executable after it was written, given back and written
  anew, run by many threads while another patches it, run on the stack
  and in a fork child, translations kept between runs, with the memory
  reading back as written.
- **Programs that treat code as text:** a quine and IOCCC winners.
- **Runtimes:** Node.js 20 (Debian) and 24 (Alpine), OpenJDK 25
  (Alpine; [linux-on-macos.md](linux-on-macos.md#java-and-the-jvm)),
  LuaJIT, Racket, GNU Guile and Python's `eval` (Alpine). Alpine's SBCL
  is linked low and runs in the VM, its code as it is.

## How others do it

Every translator that runs a program's generated code meets the same two
questions: how it learns that code changed, and how its threads share
the code cache.

- **Learning of changes.** Valgrind on arm64 relies on the program's
  `ic ivau` alone, and reports `CTR_EL0` with `IDC` and `DIC` clear, as
  fwe does. QEMU in user mode keeps the pages code came from read-only
  and also takes `ic ivau`, since a JIT that maps its code twice writes
  through a view it does not protect. FEX and Box64 run x86 programs,
  which issue no cache maintenance, so they protect pages and, for pages
  written often, check blocks against their code instead. DynamoRIO on
  AArch64 protects pages too: it runs programs on the host's own
  `CTR_EL0`, and on processors that report `DIC` set, programs
  (HotSpot among them) skip `ic ivau`. Protecting pages costs a fault
  for each write beside code, which a JIT makes all the time; fwe's
  `CTR_EL0` lets it take the program's flushes instead.
- **Sharing the cache.** QEMU, FEX, Box64 and DynamoRIO all build
  translations one at a time, or under a lock per page, and take
  lookups, linking and dropping single blocks off that lock: lookups read
  a table without a lock, a link is one 32-bit write under the target
  block's own lock, and a block's memory is reused only once no thread
  can be in it. fwe's lookups and linked branches take no lock either;
  ways out, linking and drops share its one lock.

How fwe compares with these tools overall is in
[comparisons.md](comparisons.md#translating-or-instrumenting-code).
