# Wine's low memory, FEX, Proton and DXVK: what running the latest Wine and Proton natively takes

A survey made on 2026-12-06 for fwe. It answers six questions: what Wine
needs below 4 GiB on aarch64, Wine's 16 KiB-page support, FEX's needs, FEX
as Wine's x86 emulator, Proton on arm64, and what DXVK and VKD3D-Proton need
from Vulkan compared with MoltenVK. It adds to the repository's
`notes/research/wine-on-apple-silicon.md` (2026-11-20) and
`notes/research/wine-on-asahi.md` (2026-11-21), and corrects them where
things changed after they were written (marked **New since 2026-11-20**).

Each fact has its source beside it. "Read" means a reading of source code
on the date given: Wine master at `12.0-rc1` (tag 2026-12-04, shallow clone
2026-12-06), Wine `wine-11.0` and other tags fetched from
gitlab.winehq.org, FEX `main` at 25dc8d3a (2026-12-06), DXVK `master` at
2af99a7f (2026-12-05), MoltenVK `main` at 5189f8de (2026-10-13), Proton
branch `proton_11.0` (2026-12-06). "Not found" means the search turned up
nothing reliable. Inferences are labelled **inference**.

## 0. Short answers

1. **Upstream Wine runs natively on arm64 macOS as of Wine 11.23
   (2026-11-27), but only with an Apple-restricted entitlement and macOS
   27.** Brendan Shanks's commits (merged 2026-11-26) link the loader with a
   `__PAGEZERO` of 8 GiB plus `-x86_64_layout_emulation`, sign it with
   `com.apple.developer.cross-architecture-support` and a provisioning
   profile in a `.app` bundle, spawn it in 4 KiB-page mode, and switch the
   custom x18 ABI on around PE code. Ad-hoc signed, "Wine will crash on
   launch on an unmodified macOS system" (configure.ac). The entitlement is
   for paid developer teams only (Apple DTS, 2026-10). **New since
   2026-11-20**: the existing note said these patches were not merged.
2. **Wine's own low-memory needs for a 64-bit ARM64 program shrank in the
   11.x series.** In Wine 11.0 the first thread block (TEB, PEB) is placed
   below 2 GiB because every TEB block carried a 32-bit WoW64 TEB; from
   Wine 11.18 (2026-09-18) a 64-bit process puts it anywhere. What is left
   below 4 GiB for a 64-bit ARM64 program in Wine 12.0-rc1 is one page:
   `KUSER_SHARED_DATA` at `0x7ffe0000`, read directly by Wine's own PE DLLs
   (ntdll, kernel32, kernelbase, win32u) and part of the Windows ABI for
   applications. The preloader's low reservations are preferences, not
   requirements, for 64-bit programs. 32-bit (WoW64) programs need their
   whole address space below 2 or 4 GiB; no patch removes that.
3. **Wine simulates 4 KiB pages on 16 KiB hosts since Wine 10.5
   (2025-04-04)**, permissively (a host page gets the union of its 4 KiB
   parts' protections); Wine 11.0 calls it fit for "simple applications"
   and recommends a 4K-page kernel.
4. **FEX's Linux frontend assumes 4 KiB host pages** (hard-coded
   `FEX_PAGE_SIZE = 4096`, `AT_PAGESZ` 4096 to the guest); FEX closed 4 KiB
   emulation as not planned (issue 1921, 2024-06-02) because Asahi chose
   microVMs. 32-bit x86 guests need the low 4 GiB. FEX upstream has no
   macOS code; CrossOver ships a custom macOS FEX.
5. **FEX as Wine's x86 emulator does not use FEX's Linux frontend**: it is
   two Windows DLLs, `libarm64ecfex.dll` (x86-64, ARM64EC, since Wine 10.0)
   and `libwow64fex.dll` (i386, WoW64, since Wine 9.0's interface), found
   through `HKLM\Software\Microsoft\Wow64\amd64` and `...\x86`; plus an
   optional Linux-specific Unix library for TSO and `madvise`. They run on
   Wine's 4 KiB page simulation, with caveats.
6. **Valve ships Proton for arm64**: Proton 11.0-1 (2026-07-07, Wine 11.0
   based) added FEX for ARM64EC builds; the latest is 11.0-3 (2026-11-24,
   FEX 2610). The source builds for arm64 with `configure.sh
   --target-arch=arm64` on an arm64 machine (Proton README).
7. **DXVK needs geometry shaders, cull distances and robustness2's
   `robustBufferAccess2` and `nullDescriptor` as hard requirements**, and
   transform feedback for D3D10/11 stream output; MoltenVK reports none of
   them. VKD3D-Proton needs Vulkan 1.3, a million update-after-bind
   descriptors, robustness2 and push descriptors.

So **is FEX needed?** Not for Windows programs built for ARM64. For
everything Proton exists for (x86-64 and 32-bit x86 Windows games) yes, as
Wine's ARM64EC and WoW64 DLLs inside an arm64 Wine, not as a Linux x86
emulator. Section 7 lists what it would take under fwe.

## 1. Wine below 4 GiB on aarch64 Linux

### 1.1 What each version reserves and places low

| Item | Wine 11.0 (2026-01-13) | Wine 12.0-rc1 / master (2026-12-04) | Source |
|---|---|---|---|
| `KUSER_SHARED_DATA` | fixed `0x7ffe0000`, mapped in `virtual_alloc_first_teb` ("failed to map the shared user data", exits) | fixed `0x7ffe0000`, mapped in `virtual_alloc_first_thread_data`, same message; the wineserver's copy is then mapped over it by `virtual_map_user_shared_data` | read: `dlls/ntdll/unix/virtual.c` of [wine-11.0](https://gitlab.winehq.org/wine/wine/-/blob/wine-11.0/dlls/ntdll/unix/virtual.c) and [master](https://gitlab.winehq.org/wine/wine/-/blob/master/dlls/ntdll/unix/virtual.c) |
| First TEB block (TEB, PEB, 32 blocks) | `NtAllocateVirtualMemory(..., is_win64 ? limit_2g - 1 : 0, ..., MEM_RESERVE \| MEM_TOP_DOWN)`: zero_bits used as a mask, so below 2 GiB, top-down | `map_view(..., limit_low, limit_high)` with `limit_high = user_space_wow_limit` only in WoW64 mode; 0 (no limit) for a 64-bit main image | same files; commits [c7d8f72a](https://gitlab.winehq.org/wine/wine/-/commit/c7d8f72aa896) "Allocate the initial TEB after the main image is loaded" (2026-09-11), [f0bd9046](https://gitlab.winehq.org/wine/wine/-/commit/f0bd9046d7f0) "Allocate initial TEB and process parameters in high memory on 64-bit" (2026-09-14); first release with it: 11.18 (read: `wine-11.17` still has `limit_2g - 1`, `wine-11.18` does not) |
| Why below 2 GiB in 11.0 | **inference**: the TEB was allocated before the main image was known, and every block also held a 32-bit `WOW_TEB`, which 32-bit code reaches with 32-bit pointers; the same series has [e48768d5](https://gitlab.winehq.org/wine/wine/-/commit/e48768d57a1f) "Only allocate the wow64 TEB in wow64 mode" (2026-09-14). The commit messages do not state the reason. | | |
| Later TEBs | `user_space_wow_limit` (set only for WoW64) | same, via `map_view` | as above |
| Thread data, kernel and signal stacks | anywhere | above 4 GiB (`limit_low = limit_4g`) | read, master `virtual_alloc_thread_data` |
| Preloader ranges, 64-bit | `0x10000+0x100000` DOS area; `0x110000+0x67ef0000` low memory; `0x7f000000+0xff0000` "32-bit top-down allocations + shared user data"; `0x7ffffe000000+0x1ff0000` "top-down allocations + virtual heap" | `0x10000+0x100000` DOS area; `0x110000+0x1ffef0000` "low 8G" (from 11.20) | read: `loader/preloader.c` of wine-11.0, 11.17, 11.18, 11.20, master; [f8da67d3](https://gitlab.winehq.org/wine/wine/-/commit/f8da67d3bcaf) "Reserve the entire low 8G on 64-bit. Similar to what macOS does already." (2026-10-12); [c2aaafcf](https://gitlab.winehq.org/wine/wine/-/commit/c2aaafcf10c5) "preloader: Don't reserve the top-down addresses. We don't need a specific range." (2026-10-01) |
| Preloader ranges, 32-bit hosts (i386, arm) | `0+0x10000`, `0x10000+0x100000`, `0x110000+0x67ef0000`, `0x7f000000+...` | same | read |

The ranges named in the question (`0x10000-0x110000`, `0x110000-0x68000000`,
`0x7f000000-0x7fff0000`) are Wine 11.0's 64-bit preloader table, the one
Alpine's Wine 11.0 (fwe's fixture) carries.

### 1.2 What breaks without each (reading of the code)

The preloader `mmap`s each range `MAP_FIXED | MAP_NORESERVE` `PROT_NONE`;
if one fails it prints `preloader: Warning: failed to reserve range` (not for
the low 64 KiB) and drops it from `wine_main_preload_info`; ntdll then
treats that range as not reserved (read: `wld_start` in `loader/preloader.c`,
`virtual_init` in `virtual.c`). So a failed reservation alone is not fatal:

- **DOS area `0x10000-0x110000`**: used only for an i386 main image
  (`set_large_address_space` maps it "to hide bugs in broken apps like
  Excel 2003"; `allocate_dos_memory`). A 64-bit ARM64 or x86-64 program does
  not need it.
- **Low memory `0x110000-0x68000000` (11.0) / low 8 GiB (master)**: where
  bottom-up allocations go first (`low_range` = `0x10000-0x200000000` on
  64-bit; master grows it 4 GiB at a time) and where images whose preferred
  base is below 4 GiB are tried (`image_info->base < limit_4g`). Without it,
  64-bit allocations fall through to `map_anon_area` anywhere (read:
  `map_view`, `alloc_reserved_area`). What breaks: programs whose image has
  no relocations and a base below 4 GiB, and allocations asking for
  `zero_bits` (`NtAllocateVirtualMemory`, `NtMapViewOfSection`) or
  `MEM_32BIT`-style placement, which get `STATUS_NO_MEMORY`. For WoW64
  (32-bit) programs this range is their address space: they cannot run.
- **`0x7f000000-0x7fff0000`**: 32-bit top-down allocations and the page of
  `KUSER_SHARED_DATA`. Without it 64-bit Wine still tries the fixed
  `0x7ffe0000` mapping; on macOS (and under fwe-native) that fails, and Wine
  exits with "failed to map the shared user data". In 11.0 the first TEB's
  below-2-GiB top-down allocation also fails there.

Under fwe-native today every low `MAP_FIXED` fails with `ENOMEM`
(fwe's `guests/c/lowmap.c` test: "fixed at 0x10000000: ENOMEM"), so 11.0
stops at the shared-user-data mapping, as `docs/linux-on-macos.md` records.

### 1.3 Who reads `KUSER_SHARED_DATA` at `0x7ffe0000`

Wine itself, as a constant, outside the Unix side (read, master,
2026-12-06):

| Where | What it reads |
|---|---|
| `dlls/ntdll/thread.c:38`, `time.c` | `TickCount`, `InterruptTime` (NtGetTickCount, interrupt time) |
| `dlls/ntdll/signal_arm64.c:667` | `ProcessorFeatures[]` (`RtlIsProcessorFeaturePresent`) |
| `dlls/kernel32/sync.c:45`, `dlls/kernelbase/sync.c:42` | `TickCount`, `InterruptTime` (GetTickCount, GetTickCount64, QueryInterruptTime) |
| `dlls/kernelbase/memory.c:43` | `LargePageMinimum` |
| `dlls/win32u/message.c:48` | `TickCount` |
| `include/wine/asm.h:278,296`, `dlls/ntdll/signal_arm64ec.c:2032` | x86-64 syscall thunks: `testb $1,0x7ffe0308` (the `SystemCall` field), in code the x86 emulator runs (ARM64EC) |
| `dlls/ntdll/unix/virtual.c:194` | the Unix side's pointer `user_shared_data`, mapped at fixed `0x7ffe0000` |
| `server/fd.c`, `server/mapping.c` | wineserver writes the times into its own mapping of the same file; its address there is irrelevant |

Applications: the address is part of the Windows ABI, not only Wine's
choice. Wine's own syscall thunks for x86-64 encode it as an absolute
32-bit address, as Windows' do, and Wine's PE DLLs hard-code it because
Windows' do. Which third-party programs read it directly (anti-cheat,
DRM, hand-written timing code) was **not found** in a reliable source; the
Microsoft page for the structure
([KUSER_SHARED_DATA](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-kuser_shared_data))
documents the layout but not the user-mode address. Wine's `include/` has
no `SharedUserData` or `MM_SHARED_USER_DATA_VA` macro (read).

### 1.4 Scope of a patch moving it above 4 GiB (64-bit only)

From the reading above, a vendored patch for 64-bit ARM64 programs on
Wine 12.0-rc1 would touch:

1. `dlls/ntdll/unix/virtual.c`: `user_shared_data` (line 194), its
   `map_view` in `virtual_alloc_first_thread_data`, and the
   `MAP_FIXED` in `virtual_map_user_shared_data`.
2. The PE-side constants: `dlls/ntdll/thread.c`, `dlls/kernel32/sync.c`,
   `dlls/kernelbase/sync.c`, `dlls/kernelbase/memory.c`,
   `dlls/win32u/message.c` (each a `static const ... = (void *)0x7ffe0000`),
   which would need the new address from ntdll at run time.
3. For ARM64EC (x86-64 programs): the thunks in `include/wine/asm.h` and
   `dlls/ntdll/signal_arm64ec.c` that test `0x7ffe0308`.
4. Nothing for the TEB from 11.18 on; for 11.0, the `limit_2g - 1` in
   `virtual_alloc_first_teb`.

What it cannot fix: Windows programs that read `0x7ffe0000` themselves,
and any WoW64 (32-bit x86) program, whose TEB32, PEB32, stacks, heaps and
images all live below 2 or 4 GiB by definition.

### 1.5 Wine without low memory on macOS arm64: what exists

**New since 2026-11-20.** Wine 11.23 (2026-11-27) lists "Support for ARM64
macOS" ([ANNOUNCE](https://gitlab.winehq.org/wine/wine/-/raw/wine-11.23/ANNOUNCE.md)).
The commits, all by Brendan Shanks (CodeWeavers), merged 2026-11-26:

| Commit | What |
|---|---|
| [8f5129a0](https://gitlab.winehq.org/wine/wine/-/commit/8f5129a095ad) | loader wrapped in `wine.app`; no preloader on ARM64 macOS |
| [3803d166](https://gitlab.winehq.org/wine/wine/-/commit/3803d166590b) | `PROVISIONING_PROFILE` copied into the bundle as `embedded.provisionprofile`; configure warns "No provisioning profile supplied; Wine will crash on launch on an unmodified macOS system." |
| [e973273c](https://gitlab.winehq.org/wine/wine/-/commit/e973273c0c9f) | signed with `loader/wine_arm64_entitlements.plist`, which holds only `com.apple.developer.cross-architecture-support`; ad-hoc identity warns the same |
| [c76ef55e](https://gitlab.winehq.org/wine/wine/-/commit/c76ef55eb52f) | `-Wl,-segalign,0x4000,-pagezero_size,0x200000000`, `-no_fixup_chains`, `-x86_64_layout_emulation`; the reserved area is `0x1000` to the end of `__PAGEZERO` (size read with `getsegmentdata`) |
| [a5c374e5](https://gitlab.winehq.org/wine/wine/-/commit/a5c374e57224) | re-exec of the loader with `posix_spawnattr_set_4k_page_size_np` (`POSIX_SPAWN_SETEXEC`) |
| [f858e69b](https://gitlab.winehq.org/wine/wine/-/commit/f858e69b2cc1) | custom x18 ABI: "macOS 26.5 adds a 'custom x18 ABI' mode for threads"; on in `call_user_mode_callback`, off in the syscall dispatcher and signal handlers (`uc_link` low bit remembers the state) |
| [4fd5fe15](https://gitlab.winehq.org/wine/wine/-/commit/4fd5fe153cd0) | README: "macOS 10.15 or later (for x86_64), or macOS 27 (for ARM64)" |
| [dedead43](https://gitlab.winehq.org/wine/wine/-/commit/dedead43f26e) | Rosetta workarounds only on x86_64 macOS |

So upstream keeps `0x7ffe0000` and the low 8 GiB, and gets them from
macOS rather than moving them. Apple's side, from the Developer Forums
(dates shown only as month and year):

- [Thread 845976](https://developer.apple.com/forums/thread/845976),
  "Supported way for an arm64 process to map below the 4 GB __PAGEZERO
  floor?" (Sep–Oct 2026): a smaller `__PAGEZERO` alone is killed before
  `main` (ad-hoc, hardened runtime and `-no_pie` make no difference). Apple
  DTS: Xcode 27.0 has a "Cross-architecture Compatibility Framework"
  capability adding `com.apple.developer.cross-architecture-support`; with
  it and `-pagezero_size 0x4000`, `vm_allocate` at `0x7ffe0000` succeeded
  (Xcode 27.0, macOS 26.6.1). A developer then found that with the
  entitlement the space below the image is a reservation that
  `vm_deallocate` frees, after which `0x10000`, `0x7ffe0000` and
  `0xfffe0000` could be mapped. The entitlement "is only available to paid
  teams"; a bare helper binary with it is killed at launch, a nested `.app`
  works; the `-unmanaged` variant "the system treats ... as equivalent" but
  cannot be provisioned (FB25187024).
- [Thread 861018](https://developer.apple.com/forums/thread/861018)
  (about 2026-12-02): Apple DTS lists what comes with the entitlement:
  `os_cross_arch_is_supported` (`<os/arch/arm64.h>`),
  `posix_spawnattr_set_4k_page_size_np` (`<spawn.h>`), small page zero, and
  `thread_set_x86_64_compat` (`<mach/mach_traps.h>`), which is per-thread
  TSO, "not inherited" by new threads, and has no query.
- [Thread 852591](https://developer.apple.com/forums/thread/852591)
  (Oct 2026): a developer of an "ARM64-native Wine + FEX runtime" could not
  get the entitlement on a free Personal Team.
- The local macOS 26.1 SDK has neither `posix_spawnattr_set_4k_page_size_np`
  nor `<os/arch>` (checked 2026-12-06); XNU's public test tool uses a
  private `_POSIX_SPAWN_FORCE_4K_PAGES` flag (`0x1000`) gated by the
  `debug.vm_mixed_pagesize_supported` sysctl
  ([vm_spawn_tool.c](https://cs.iossec.tech/xnu/latest/source/tests/vm_spawn_tool.c));
  that sysctl does not exist on the development Mac (macOS 15.6). Whether
  `posix_spawnattr_set_4k_page_size_np` itself needs the entitlement:
  **not found** (only that it ships "bundled with" it).

Other efforts: **CrossOver Preview with ARM64 Wine and a custom macOS FEX**,
announced 2026-07-31, targeted at CrossOver 28; stable CrossOver 26.2 still
needs Rosetta 2 ([iThinkDiff, 2026-08-02](https://www.ithinkdiff.com/crossover-preview-native-arm64-support-rosetta-2/);
codeweavers.com refused automated fetches). CrossOver 27 drops 32-bit
bottles (32-bit programs keep running in 64-bit bottles through WoW64)
([Gigazine, 2026-06-12](https://gigazine.net/gsc_news/en/20260612-crossover-27-removes-legacy-support-mac-intel)).
A forum reply says "the latest CrossOver beta can use FEX to run 32-bit
Windows programs too" (thread 845976). Whether CodeWeavers publishes its
FEX changes: **not found**; FEX `main` has no `__APPLE__` code (read).
Earlier forks (wine-macos-native, Mach9/gw2-on-mac) are in the existing
note, section 2.

## 2. Wine on 16 KiB pages (Asahi)

- Wine 10.0: "ARM64 support requires the system page size to be 4K ...
  Running on kernels with 16K or 64K pages is not supported at this point"
  ([10.0 ANNOUNCE](https://gitlab.winehq.org/wine/wine/-/raw/wine-10.0/ANNOUNCE.md)).
- Wine 10.5 (2025-04-04): "Support for larger page sizes on ARM64"; eight
  ntdll/server commits (host page size read on the Unix side, allocations,
  frees, file mappings, stack guards, `mlock`/`msync` aligned to it, server
  support), fixing bug 52715 ([10.5 ANNOUNCE](https://gitlab.winehq.org/wine/wine/-/raw/wine-10.5/ANNOUNCE.md)).
- Wine 11.0: "On ARM64, there is support for simulating a 4K page size on
  top of larger host pages (typically 16K or 64K). This works for simple
  applications, but because it is not possible to completely hide the
  differences, more demanding applications may not work correctly. Using a
  4K-page kernel is strongly recommended"
  ([11.0 ANNOUNCE](https://gitlab.winehq.org/wine/wine/-/raw/wine-11.0/ANNOUNCE.md)).
- How (read, master): `page_size` stays 4 KiB; `host_page_size =
  sysconf(_SC_PAGESIZE)` on `__aarch64__` only; `get_host_page_vprot` ORs
  the protections of a host page's 4 KiB parts, and `mprotect_range` applies
  that union. Details, measurements and Asahi's P3S per-process 4 KiB pages
  are in `notes/research/wine-on-asahi.md`.
- Upstream macOS arm64 Wine avoids the simulation by spawning itself in
  4 KiB mode (Section 1.5).

## 3. FEX-Emu

- **Releases**: monthly; latest FEX-2612 (2026-12-04), FEX-2611.1
  (2026-11-11), FEX-2610 (2026-10-07) ([GitHub releases](https://github.com/FEX-Emu/FEX/releases)).
  License MIT. "FEX allows you to run x86 applications on ARM64 Linux
  devices"; needs ARMv8.0 with FP and CRC32 ([README](https://github.com/FEX-Emu/FEX)).
- **Page size**: `FEXCore/include/FEXCore/Utils/TypeDefines.h`: "FEX
  assumes an operating page size of 4096", `FEX_PAGE_SIZE = 4096`; the ELF
  loader hands the guest `AT_PAGESZ` = `FEX_PAGE_SIZE`
  (`Source/Tools/FEXInterpreter/ELFCodeLoader.h:635`). No explicit refusal
  of a 16 KiB host was found in `main` (read 2026-12-06; the existing
  Asahi note says it refuses, which an older version may have done). Issue
  [#1921 "4k page emulation"](https://github.com/FEX-Emu/FEX/issues/1921)
  closed 2024-06-02: "On the Asahi side, we're pursuing microVMs as the
  solution here ... it will never work as a general solution". Asahi's
  broken-software list keeps FEX as "Not likely to be fixed"
  ([Asahi docs](https://asahilinux.org/docs/sw/broken-software/)). Hence
  muvm: a microVM with a 4 KiB-page guest kernel
  ([muvm](https://github.com/AsahiLinux/muvm)).
- **Memory layout** (read, `FEXInterpreter.cpp` `InitMemoryRegions`,
  `InitAllocator`, `FEXCore/Source/Utils/Allocator.cpp`): 64-bit guests:
  when the host has 48 or more VA bits FEX takes
  `[0x8000_0000_0000, 0x1_0000_0000_0000)` for its own allocator so the
  guest stays in the 47-bit x86-64 user range; with fewer bits it does
  nothing special. 32-bit guests: FEX reserves `[0, 4 GiB)` at start so its
  own allocations stay out, then hands guest mappings out of it (and
  reserves `[4 GiB, 8 GiB)` as a safety net for overflowing 32-bit
  address arithmetic). So 32-bit x86 Linux programs under FEX need the low
  4 GiB.
- **JIT and signals**: FEX translates x86 to ARM64 at run time into its
  own code buffers, with an optional on-disk code cache (README). Self-
  modifying code is found by write-protecting guest code pages and taking
  the fault (`SyscallsSMCTracking.cpp`, `SMCChecks` modes including
  `mtrack`); signals are delegated through `SignalDelegator.cpp`; seccomp
  is emulated (`Seccomp/`). **Inference** for fwe: FEX's emitted ARM64 code
  is code made at run time, so fwe would translate it again into its own
  cache, driven by FEX's cache flushes.
- **Thunks**: forwarding of library calls (OpenGL, Vulkan and others) to
  host arm64 libraries (README: "forwarding API calls to host system
  libraries like OpenGL or Vulkan"). Linux frontend only.
- **Hardware TSO**: FEX's Windows Unix library asks Linux for
  `PR_SET_MEM_MODEL` / `PR_SET_MEM_MODEL_TSO` (`0x4d4d444c`) and an
  unaligned-atomics prctl `PR_ARM64_SET_UNALIGN_ATOMIC` (`0x46455849`),
  both downstream kernel interfaces, and returns `STATUS_NOT_SUPPORTED`
  when absent (read, `Source/Windows/UnixLib/FEXUnixLib.cpp`). On macOS
  the equivalent is `thread_set_x86_64_compat` behind the entitlement
  (Section 1.5).

## 4. FEX inside Wine: ARM64EC and WoW64

- **Interfaces in Wine**: the 32-bit x86 emulation interface since Wine
  9.0; the 64-bit one since Wine 10.0: "No emulation library is provided
  with Wine ... an external library that exports the emulation interface
  can be used, by specifying its name in the
  `HKLM\Software\Microsoft\Wow64\amd64` registry key. The FEX emulator
  implements this interface when built as ARM64EC"
  ([10.0 ANNOUNCE](https://gitlab.winehq.org/wine/wine/-/raw/wine-10.0/ANNOUNCE.md)).
  Read in master: `load_arm64ec_module` in `dlls/ntdll/loader.c` reads the
  default value of `...\Wow64\amd64` (fallback `xtajit64.dll`, Wine's stub,
  which logs "x64 emulation not implemented"); `get_cpu_dll_name` in
  `dlls/wow64/syscall.c` reads `...\Wow64\x86` (fallback `xtajit.dll` on
  ARM64 hosts, which Wine does not ship). x86-64 programs need Wine built
  with ARM64EC (`--enable-archs=arm64ec,aarch64`); fwe's Alpine Wine 11.0
  has ARM64EC parts (`guests/alpine/README.md`).
- **FEX's side** (read, FEX `main`): `Source/Windows/ARM64EC`
  (`libarm64ecfex.def`) and `Source/Windows/WOW64` (`libwow64fex.def`),
  built with a MinGW toolchain as PE DLLs; `Source/Windows/UnixLib` is an
  optional ELF for TSO, `madvise`, VMA names and shared-memory statistics,
  loaded through `__wine_unix_call_dispatcher` (whether every caller copes
  with its absence: **not verified**). Code changes are tracked by Windows
  page protections at 4 KiB granularity (`InvalidationTracker.cpp`,
  `FEX_PAGE_MASK`) through `NtProtectVirtualMemory`.
- **Does it need FEX's Linux frontend?** No: no FEXInterpreter, no x86
  root filesystem, no binfmt_misc; it runs inside an arm64 Wine process.
- **Does it need 4 KiB pages?** Wine 11.0 runs on 16 KiB hosts through
  its simulation. **Inference** from the two readings: FEX write-protects
  a 4 KiB page of x86 code, Wine records it, but the host page stays
  writable if any other 4 KiB part of it is writable (the union), so a
  write there is not trapped and FEX can run stale translations. Asahi ran
  FEX's DLLs outside muvm with hacks and moved to P3S per-process 4 KiB
  pages in 2026-11 (`notes/research/wine-on-asahi.md`, section 3.3); Proton
  on the Steam Frame runs on a 4 KiB-page kernel (**inference**: no
  source states the Frame kernel's page size).
- **Low memory**: x86-64 programs under ARM64EC need what a 64-bit ARM64
  program needs (Section 1.4), plus the `0x7ffe0308` thunk reads. 32-bit
  programs under WoW64 need the low 2 or 4 GiB.

## 5. Proton on arm64

- **Releases** ([GitHub](https://github.com/ValveSoftware/Proton/releases)):
  11.0-1 (2026-07-07): "Rebased on top of Wine 11.0", "Added FEX-2605 for
  ARM64EC builds", DXVK v2.7.1-467 (Proton 11 branch), vkd3d-proton
  `proton-20260410`, vkd3d 1.19. 11.0-1-beta3 (2026-05-13): "a small update
  affecting ARM64 only". 11.0-2 (2026-08-21): FEX-2607. **11.0-3
  (2026-11-24), the latest**: FEX 2610, vkd3d 2.1, DXVK and vkd3d-proton
  "latest state of their Proton 11 support branches".
- **Structure** (read, branch `proton_11.0`): a build tree of submodules:
  `wine` (Valve's fork, `ValveSoftware/wine` at 957ac7cf), `dxvk`,
  `dxvk-nvapi`, `vkd3d`, `vkd3d-proton`, `FEX` (at 14c92681), gstreamer,
  ffmpeg and others. With `TARGET_ARCH=arm64` it builds `aarch64-unix
  aarch64-windows arm64ec-windows` (`Makefile.in`), FEX twice with MinGW
  (`aarch64-w64-mingw32` → WoW64 DLL, `arm64ec-w64-mingw32` → ARM64EC DLL,
  both into `lib/wine/aarch64-windows`) and FEX's UnixLib into
  `lib/wine/aarch64-unix`; the `proton` script picks `aarch64-windows` as
  the host PE arch, `i386-windows` for WoW64, and `default_pfx_arm64`
  when `platform.machine() == 'aarch64'` (`PROTON_USE_ARM64`, default on).
  `toolmanifest_arm64.vdf` requires tool app 4185400 (what it is: **not
  found**; probably an arm64 Steam Linux Runtime).
- **Building**: "You need an ARM64 build machine and pass
  `--target-arch=arm64` to `configure.sh`. It's not possible to use the
  resulting builds in x86 Steam running via FEX" (README); builds run in
  Valve's Proton SDK container under Docker or Podman.
- **Licenses**: Proton's top level is Valve's BSD-style license
  (`LICENSE.proton`); each component keeps its own: Wine LGPL-2.1+,
  vkd3d-proton LGPL-2.1, DXVK zlib, FEX MIT, MoltenVK Apache-2.0
  (GitHub license API, 2026-12-06).
- **Steam Frame** and Valve's ARM plans: in the existing note, section
  4.5.

## 6. DXVK and VKD3D-Proton against MoltenVK

| Need | DXVK (master 2026-12-05) | VKD3D-Proton | MoltenVK (main 2026-10-13) |
|---|---|---|---|
| API version | instance check `VK_API_VERSION_1_3`; v3.0 (2026-06-25): "Many of the features and extensions added in Vulkan 1.4 are now required" | Vulkan 1.3 | advertises 1.4 |
| `geometryShader` | required | (D3D12 GS: needs it, **not verified** in source) | never set (false) |
| `shaderCullDistance` | required | not checked | never set (false) |
| Transform feedback | `VK_EXT_transform_feedback` optional at device creation ("required for some client APIs": D3D10/11 stream output) | not checked | no `EXT_transform_feedback` in `MVKExtensions.def` |
| robustness2 | `robustBufferAccess2` and `nullDescriptor` required | `VK_EXT_robustness2` required | extension listed, but `robustBufferAccess2 = false`, `nullDescriptor = false` (`robustImageAccess2` on Apple GPUs) |
| `depthClipEnable` | required | — | true |
| `textureCompressionBC`, `fillModeNonSolid`, `dualSrcBlend`, `shaderInt64` | required | — | BC per GPU capability; others true |
| Descriptors | descriptor indexing, update-after-bind, buffer device address required | ≥ 1,000,000 update-after-bind descriptors per type (bar UBOs), push descriptors; mutable descriptors and descriptor buffer recommended | not checked here |

Sources: DXVK `src/dxvk/dxvk_device_info.cpp` (the `true` flags) and
`dxvk_instance.h`, [DXVK v3.0 notes](https://github.com/doitsujin/dxvk/releases/tag/v3.0);
latest DXVK v3.2 (2026-11-26). [VKD3D-Proton README](https://github.com/HansKristian-Work/vkd3d-proton);
latest v3.2 (2026-12-04). MoltenVK `MoltenVK/MoltenVK/GPUObjects/MVKDevice.mm`
and `Layers/MVKExtensions.def`; latest release 1.4.2 (2026-07-24).
**Correction to the existing note (4.3)**: in DXVK `master` transform
feedback is not a device-creation requirement; it is needed for stream
output only.

fwe's own Vulkan driver already supplies `nullDescriptor` and transform
feedback over MoltenVK (`crates/kernel/src/vulkan/null.rs`, `xfb.rs`);
geometry shaders, cull distances and `robustBufferAccess2` are not
mentioned in its sources (git grep, 2026-12-06).

## 7. What this means for fwe (assessment, not sourced fact)

- **FEX is needed only for x86 code.** ARM64 Windows programs need Wine
  alone. Proton's games are x86-64 or 32-bit x86, so Proton needs FEX's two
  Windows DLLs inside an arm64 Wine; FEX's Linux frontend is needed only
  for x86 Linux programs (Steam's own client, Linux games).
- **In fwe's VM (4 KiB pages, low memory backed by the slab)** every
  piece already has what it asks for: Wine 11.x or 12 with ARM64EC, FEX's
  DLLs, 32-bit games through WoW64, FEX's Linux frontend. What is missing
  there is TSO (FEX falls back to its software memory-model emulation)
  and the GPU features of Section 6.
- **Natively, three ways to Wine's low memory**:
  1. A vendored Wine patch moving `KUSER_SHARED_DATA` above 4 GiB (Section
     1.4). Smallest change; covers 64-bit ARM64 and, with the thunks,
     ARM64EC x86-64 programs; breaks programs reading `0x7ffe0000`
     themselves; never covers WoW64 (32-bit games).
  2. Serving the one page: let accesses to `0x7ffe0000`–`0x7ffe0fff` fault
     (it is inside macOS's `__PAGEZERO`) and emulate the load from a high
     copy. Generic and patch-free, read-only, but a fault per read of the
     tick count; it cannot give WoW64 its 4 GiB either. Not researched.
  3. Apple's cross-architecture entitlement for fwe itself: low memory,
     4 KiB pages per process, TSO, and the custom x18 ABI, as upstream Wine
     uses. Needs a paid Apple developer team, a provisioning profile in a
     `.app` bundle, and macOS 26.6+ or 27; ad-hoc signing does not work.
     This is the only way found to give native WoW64 its low 4 GiB on
     macOS.
- **Page size natively**: FEX's DLLs on Wine's 16 KiB simulation risk
  missed code changes (Section 4); fwe's 4 KiB mode applies only to ELFs
  linked for 4 KiB and Wine natively sees 16 KiB (project decision), so
  x86 games under FEX are better placed in the VM or behind option 3.

## 8. Not found

- The reason Wine 11.0 placed the first TEB below 2 GiB, stated by Wine.
- Which third-party Windows programs read `KUSER_SHARED_DATA` directly.
- Whether `posix_spawnattr_set_4k_page_size_np` needs the
  cross-architecture entitlement, and in which macOS release it appeared
  (the existing note cites 26.5 from a third-party tracker).
- Whether CodeWeavers publishes its macOS FEX changes.
- The page size of the Steam Frame's kernel; what Steam tool 4185400 is.
- Whether VKD3D-Proton refuses devices without `geometryShader`.
