//! The Linux kernel layer: Linux system call semantics implemented on top of
//! the host.
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this crate's documentation and comments are to be
//! interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only
//! when, they appear in all capitals, as shown here.
//!
//! The kernel is independent of how guest code is executed. An execution
//! backend traps guest system calls and calls [`Kernel::syscall`], and
//! provides the few operations the kernel needs from it through [`Platform`].
//!
//! Guest addresses are host addresses: every backend maps guest memory at the
//! same virtual addresses in the host process, so guest pointers can be used
//! directly and are often handed straight to host system calls, which validate
//! them. The exceptions are the ranges a VM backend backs with host memory
//! elsewhere, which [`uaccess`] translates.

pub mod acct;
pub mod addon;
pub mod aio;
pub mod alone;
pub mod anonfd;
pub mod atime;
pub mod bpf;
pub mod bpfcheck;
pub mod bpfmap;
pub mod calls;
pub mod caps;
pub mod cbpf;
pub mod cgroupfs;
mod clockset;
pub mod cloneargs;
pub mod coredump;
pub mod cpuid;
pub mod creds;
pub(crate) mod deferred;
pub mod devnodes;
pub mod display;
pub mod dmabuf;
pub mod dnotify;
pub mod epoll;
pub mod exclusive;
pub mod fairmutex;
pub mod fdgroup;
pub mod fdmarks;
pub mod fdstate;
pub mod fdtable;
pub mod fifo;
pub mod filestore;
pub mod firstlock;
pub mod forkheap;
pub mod forklock;
#[cfg(not(target_os = "linux"))]
pub mod forward;
pub mod fs;
mod fsops;
pub mod fsshare;
pub mod futex;
mod handles;
pub mod host;
pub mod hostmap;
pub mod ids;
pub mod inject;
pub mod inotify;
pub mod ipcops;
pub mod jittable;
mod kept;
pub mod keycrypto;
pub mod keylock;
pub mod keys;
mod keytypes;
pub mod klock;
pub mod klog;
pub mod landlock;
mod landlockops;
pub mod layercache;
pub mod lazycode;
pub mod leases;
pub mod lockrank;
pub mod lookups;
pub mod loopdev;
pub mod maps;
pub mod memfd;
pub mod memobj;
pub mod mm;
pub mod mmgroup;
pub mod modes;
pub mod mountapi;
mod mountops;
pub mod mounts;
pub mod mountwatch;
pub mod moving;
pub mod mqueue;
pub mod net;
pub mod netlink;
pub mod netlinks;
pub mod netns;
pub mod nfeval;
pub mod nftables;
pub mod nonblock;
pub mod ns;
pub mod nsfd;
pub mod nsops;
mod openat2;
pub mod overlay;
pub mod owners;
pub mod pdeath;
pub mod pidfd;
pub mod pidns;
pub mod pipelock;
pub mod pipewire;
pub mod posixtimer;
pub mod prepcache;
pub mod prmm;
pub mod procfile;
pub mod procfs;
pub mod procmem;
pub mod procnet;
pub mod procpid;
pub mod procreg;
pub mod procstore;
pub mod procvm;
pub mod ptrace;
pub mod pty;
pub mod pulse;
pub mod reaper;
pub mod reclocks;
pub mod rlimits;
pub mod room;
pub mod routes;
mod sched;
#[cfg(not(target_os = "linux"))]
pub mod scm;
pub mod seccomp;
pub mod seqpacket;
pub mod shared;
#[cfg(target_os = "macos")]
pub mod sharedfutex;
pub mod shortlock;
pub mod signal;
pub mod signalfd;
pub mod signote;
pub mod snapshot;
#[cfg(target_os = "macos")]
pub mod socketowners;
pub mod sockfilter;
pub mod sockopt;
mod sockstate;
pub mod specialfd;
pub mod specialwrite;
pub mod splice;
pub mod storenodes;
mod storeops;
pub mod syncfile;
pub mod synthdir;
mod syscalls;
pub mod syscpu;
pub mod sysctl;
pub mod sysvipc;
mod tcpmcast;
pub mod term;
pub mod textbusy;
pub mod thread;
pub mod threadfs;
pub mod timing;
pub mod tmpfile;
pub mod tmpfs;
pub mod trace;
pub mod uaccess;
pub mod userns;
pub mod vmas;
pub mod vulkan;
pub mod x11;
pub mod xattr;

pub use cloneargs::CloneArgs;
pub use fs::Fs;
pub use klock::KernelLock;
pub use mm::Brk;
pub use trace::Tracer;

use fwe_abi::{Sigaction, Stack, signal as absig};
use std::os::fd::AsRawFd;

/// Where a guest's system call was made: the address of its `svc`, where
/// [`Regs::pc`] points while fwe handles the call. Linux reports the
/// address after it (the exception's return address) to seccomp filters,
/// in a `SIGSYS`'s `si_call_addr` and in the handler's context alike, so
/// that is the one address this gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SvcSite(pub u64);

impl SvcSite {
    /// The address Linux reports for the call: the one after the `svc`.
    pub fn reported(self) -> u64 {
        self.0.wrapping_add(4)
    }
}

/// The guest's register file, as the backend exposes it to the kernel for one
/// trap. `x[30]` is the link register; `pstate` is the condition/execution
/// state (`cpsr`). The general-purpose registers come first, at fixed offsets
/// the backend's entry code relies on.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    /// Floating-point and SIMD state, saved and restored across a signal
    /// handler.
    pub fp: FpRegs,
}

/// The `v0`–`v31` registers and the floating-point status and control
/// registers.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FpRegs {
    pub v: [u128; 32],
    pub fpsr: u32,
    pub fpcr: u32,
}

/// A memory system call, for a backend that manages the guest's memory
/// itself ([`Platform::memory`]). Addresses are guest addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemCall {
    Brk {
        addr: u64,
    },
    /// `file`: the guest's file `fd` holds (some of), and where `offset`
    /// is in it, as the guest names files; `None` for anonymous memory.
    Mmap {
        addr: u64,
        len: u64,
        prot: u64,
        flags: u64,
        fd: i32,
        offset: u64,
        file: Option<FileId>,
    },
    Munmap {
        addr: u64,
        len: u64,
    },
    Mprotect {
        addr: u64,
        len: u64,
        prot: u64,
    },
    Madvise {
        addr: u64,
        len: u64,
        advice: u64,
    },
    Msync {
        addr: u64,
        len: u64,
        flags: u64,
    },
    Mremap {
        old: u64,
        old_len: u64,
        new_len: u64,
        flags: u64,
        new_addr: u64,
    },
}

/// A place in a file as the guest names files: its device and inode, and
/// an offset in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
    pub offset: u64,
}

/// Why [`Platform::prepare_exec`] failed: the errno the guest gets, and the
/// reason, which the trace records (`ld.so` reports only that a segment
/// could not be mapped).
#[derive(Debug)]
pub struct PrepareFailed {
    pub errno: i32,
    pub why: String,
}

/// Services the kernel needs from the execution backend.
pub trait Platform {
    /// Whether a shared mapping made of several pieces reserves its range
    /// as shared memory placed by the file offset (`MAP_SHARED |
    /// MAP_ANONYMOUS`, the offset given): for a backend whose shared
    /// mappings' places depend on their offsets (the native backend's 4 KiB
    /// pages, where a shared mapping's offset falls on the host's page).
    fn shared_reservations(&self) -> bool {
        false
    }

    /// Carry out a memory system call, for a backend whose guest has an
    /// address space of its own that it manages (the hypervisor backend);
    /// `None` leaves it to the kernel, which maps host memory at the
    /// guest's addresses. `brk` is the program break, which `Brk` moves.
    fn memory(&mut self, _call: MemCall, _brk: &mut mm::Brk) -> Option<i64> {
        None
    }

    /// Make guest code in `[addr, addr + len)` safe to execute. `known`,
    /// when given, is the address ranges the file's unwind table says hold
    /// code; other bytes of the range might be data placed among the code.
    ///
    /// The memory is readable and writable when this is called; the kernel
    /// applies the final protections afterwards. A failure carries the
    /// Linux errno for the guest and why, for the trace.
    /// `cache`, when given, is the key ([`prepcache::code_key`]) under
    /// which what the preparation finds is kept and found again.
    fn prepare_exec(
        &mut self,
        addr: u64,
        len: u64,
        known: Option<&[(u64, u64)]>,
        cache: Option<&[u8]>,
    ) -> Result<(), PrepareFailed>;

    /// Whether code the guest makes executable after mapping it (a JIT's)
    /// runs by translation, the guest's memory never executable on the
    /// host (the native backend): then such memory is handed over with
    /// [`Platform::jit_code`] rather than prepared in place.
    fn translates_jit(&self) -> bool {
        false
    }

    /// `[addr, addr + len)` (host addresses) now holds code the guest made
    /// executable after mapping it.
    fn jit_code(&mut self, _addr: u64, _len: u64) {}

    /// `[addr, addr + len)` (host addresses) is about to be replaced by
    /// fresh pages, mapped as it was (`MADV_DONTNEED`): what was
    /// translated from it goes, and it holds code to translate still.
    fn jit_discarded(&mut self, _addr: u64, _len: u64) {}

    /// `[addr, addr + len)` (host addresses) was unmapped, mapped anew or
    /// given other protections: what was translated from it goes. Whether
    /// any of it held code the guest made executable after mapping it.
    fn jit_changed(&mut self, _addr: u64, _len: u64) -> bool {
        false
    }

    /// The parts of host range `[addr, addr + len)` whose code runs by
    /// translation ([`Platform::jit_code`]), as `(start, end)`.
    fn code_in(&self, _addr: u64, _len: u64) -> Vec<(u64, u64)> {
        Vec::new()
    }

    /// Pass `changes` to the processes this one shares its address space
    /// with ([`crate::mmgroup`]), each of which makes its own so before
    /// this returns. An errno if one could not.
    fn share(&mut self, _changes: &[crate::mmgroup::Change]) -> Result<(), i32> {
        Ok(())
    }

    /// A job-control stop: wait until no other thread of the process runs
    /// the program's code, and keep each out of it until
    /// [`Platform::others_into_guest`]: each was woken
    /// ([`thread::wake_others`]) and goes into fwe, where it waits (a
    /// job-control stop is told of only once every thread has stopped).
    fn wait_others_out_of_guest(&mut self) {}

    /// The job-control stop is over: the other threads go back into the
    /// program's code.
    fn others_into_guest(&mut self) {}

    /// Whether another process this one shares its address space with has
    /// memory in host range `[addr, addr + len)` outside `guest` (the
    /// guest's memory there, `(start, end)` pieces): fwe's own, which the
    /// guest cannot have.
    fn others_hold(&self, _addr: u64, _len: u64, _guest: &[(u64, u64)]) -> bool {
        false
    }

    /// The protection bits beyond read, write, execute and `PROT_SEM` that
    /// the CPU the guest is given offers (arm64 Linux's
    /// `arch_validate_prot`): `PROT_BTI` where `AT_HWCAP2` reports BTI.
    fn cpu_prot(&self) -> u64 {
        0
    }

    /// `[addr, addr + len)` (host addresses) is unmapped, or mapped anew:
    /// what the backend knows of code it prepared there goes with it.
    fn code_gone(&mut self, _addr: u64, _len: u64) {}

    /// `[addr, addr + len)` (guest addresses, where its code runs) was
    /// just mapped or given other protections, and the record of mappings
    /// says so: a mapping of a file's pages code was translated from is
    /// noted as theirs (an instruction cache flush through it is a flush of
    /// their code).
    fn jit_mapped(&mut self, _addr: u64, _len: u64) {}

    /// Map the prepared image kept under `key` ([`prepcache::image_key`])
    /// over the mapping of a file's code at `[addr, addr + len)`, with
    /// protections `prot` (the host's), and its stubs where they were: the
    /// mapping is then ready, nothing written. `Ok(false)`, the mapping
    /// left as it was, if there is no such image or its stubs' places are
    /// taken; a Linux errno if the image replaced the mapping but could not
    /// be made ready (the mapping is then to be undone).
    fn map_image(&mut self, _key: &[u8], _addr: u64, _len: u64, _prot: i32) -> Result<bool, i32> {
        Ok(false)
    }

    /// The mapping of a file's code about to be prepared ([`Self::prepare_exec`],
    /// once for each of its code ranges) is to be kept as an image under
    /// `key` once it is ([`Self::keep_image`]): each word is written now, none
    /// owed, and where its stubs go is noted.
    fn image_begin(&mut self, _key: &[u8]) {}

    /// The mapping [`Self::image_begin`] began, `[addr, addr + len)`, is
    /// prepared: its pages and stubs' places are kept under `key`.
    fn keep_image(&mut self, _key: &[u8], _addr: u64, _len: u64) {}

    /// Terminate the whole process with `code` as its exit status
    /// (`exit_group`).
    fn exit(&mut self, code: i32) -> !;

    /// Terminate just the calling thread (`exit`); ends the process when it is
    /// the last thread.
    fn exit_thread(&mut self, code: i32) -> !;

    /// Terminate the guest as if killed by host signal `sig`.
    fn kill_self(&mut self, sig: libc::c_int) -> !;

    /// Stop the process with host signal `sig`, as the default action of
    /// `SIGTSTP` and friends does, until it is continued.
    fn stop_self(&mut self, _sig: libc::c_int) {}

    /// The guest now has `[addr, addr + len)` mapped with Linux protections
    /// `prot`. A backend that runs the guest in an address space of its own
    /// (a VM) maps the same host memory there; the native backend, where the
    /// guest's address space is the host process's, has nothing to do. Fails
    /// with a Linux errno.
    fn map_guest(&mut self, _addr: u64, _len: u64, _prot: u64) -> Result<(), i32> {
        Ok(())
    }

    /// The guest unmapped `[addr, addr + len)`, or is about to replace it.
    /// The kernel calls this *before* it unmaps or replaces the host memory
    /// behind the range, so a VM never maps memory the host is freeing.
    fn unmap_guest(&mut self, _addr: u64, _len: u64) {}

    /// The guest changed the protections of `[addr, addr + len)` to `prot`.
    fn protect_guest(&mut self, _addr: u64, _len: u64, _prot: u64) {}

    /// The host memory behind `[addr, addr + len)` is about to be replaced
    /// by fresh pages (`MADV_DONTNEED`): a VM stops mapping it, keeping the
    /// mapping's record for [`Platform::remapped_guest`].
    fn replacing_guest(&mut self, _addr: u64, _len: u64) {}

    /// The host memory behind `[addr, addr + len)` was replaced by fresh
    /// pages (`MADV_DONTNEED`); a VM maps it again.
    fn remapped_guest(&mut self, _addr: u64, _len: u64) {}

    /// The size of the guest's address space (Linux's `TASK_SIZE`): no
    /// guest memory is at or past it. The host's on the native backend
    /// (47 bits on Apple Silicon); the VM's own (its page tables').
    fn task_size(&self) -> u64 {
        1 << 47
    }

    /// `vm.mmap_min_addr`: the lowest address a guest mapping can be at.
    /// Linux's default; the native backend's own lowest, which the host
    /// sets.
    fn mmap_min_addr(&self) -> u64 {
        mm::MMAP_MIN_ADDR
    }

    /// Where to put a guest mapping of `len` bytes the guest did not place
    /// itself, or `None` to let the host choose. A backend that keeps guest
    /// memory in a range of its own returns an address there.
    fn place_mapping(&mut self, _len: u64) -> Option<u64> {
        None
    }

    /// Give host memory `[addr, addr + len)` of the guest back (`munmap`, a
    /// shrinking `mremap`, a failed `mmap`). A backend that keeps guest
    /// memory in a range of its own turns it back into reserved space there
    /// in one step, so the host never reuses it, and returns true; with
    /// false the kernel unmaps it.
    fn release_host(&mut self, _addr: u64, _len: u64) -> bool {
        false
    }

    /// Set how the host treats Linux signal `sig` (one with a host
    /// equivalent; see [`signal::relayed`]) so that signals sent to this
    /// process by other processes, the terminal or the host itself reach
    /// the guest as the guest asked.
    fn set_host_signal(&mut self, _sig: u64, _how: HostSignal) {}

    /// The calling thread's guest thread pointer (`TPIDR_EL0`), for a
    /// tracer to read (`NT_ARM_TLS`).
    fn thread_pointer(&self) -> u64 {
        0
    }

    /// Set the calling thread's guest thread pointer (a tracer changed it).
    fn set_thread_pointer(&mut self, _tp: u64) {}
}

/// How the host treats one signal on the guest's behalf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostSignal {
    /// The host's default action, which matches Linux's for every relayed
    /// signal (terminate, ignore, stop or continue).
    Default,
    /// Discard it.
    Ignore,
    /// Catch it and record it pending for the guest (with
    /// [`thread::post_self`]): the guest has a handler, or a `signalfd`
    /// reads it. `flags` are the guest's `sa_flags`, for `SA_NOCLDSTOP` and
    /// `SA_NOCLDWAIT`. With `restart`, a host call the signal interrupts
    /// runs on: no guest code runs for it now (its default action ignores
    /// it, which Linux interrupts no call for), so it is caught only to
    /// be kept pending while the guest blocks it.
    Catch { flags: u64, restart: bool },
}

/// Kernel state for one guest process.
pub struct Kernel<P: Platform> {
    pub platform: P,
    pub tracer: Tracer,
    /// Host page size; guest-visible page size is the same.
    pub page_size: u64,
    pub brk: Brk,
    /// The guest's filesystem, when configured.
    pub fs: Option<Fs>,
    /// The guest's virtual user/group identity.
    pub creds: creds::Creds,
    /// Signal dispositions, shared by all threads. The blocked mask, the
    /// alternate stack and pending signals are per thread (see [`thread`]).
    pub(crate) sigactions: [Sigaction; absig::NSIG as usize],
    /// Guest address of the `rt_sigreturn` trampoline, set by the backend.
    pub(crate) sigreturn_tramp: u64,
}

impl<P: Platform> Kernel<P> {
    pub fn new(platform: P, page_size: u64, brk: Brk, fs: Option<Fs>, tracer: Tracer) -> Self {
        trace::traces(tracer);
        // Before any handler needs to read a note of a sender.
        signote::init();
        #[cfg(not(test))]
        rlimits::host_core_off();
        // Before any thread could wait. (Not in the unit tests, which are
        // one process making many kernels while others wait.)
        #[cfg(not(test))]
        futex::process_started();
        // The process records, mapped before a signal handler reads them.
        procstore::init();
        // The guest's umask is fwe's to apply: the host's would take more
        // bits off what the guest asked for.
        #[cfg(not(test))]
        // SAFETY: plain host call.
        unsafe {
            libc::umask(0)
        };
        maps::set_page_size(page_size);
        mm::set_task_size(platform.task_size());
        mm::set_mmap_min_addr(platform.mmap_min_addr());
        Kernel {
            platform,
            tracer,
            page_size,
            brk,
            fs,
            creds: creds::Creds::default(),
            sigactions: [Sigaction::default(); absig::NSIG as usize],
            sigreturn_tramp: 0,
        }
    }

    /// fwe's own host descriptors that a fork child does not keep, as a
    /// fork child's start closes them ([`thread`]'s): those a VM child,
    /// made afresh and handed the parent's descriptors, is not given.
    pub fn fork_private_fds() -> Vec<i32> {
        let mut fds = Vec::new();
        thread::own_fds(&mut fds);
        posixtimer::own_fds(&mut fds);
        fs::own_fifo_fds(&mut fds);
        fdgroup::own_fds(&mut fds);
        #[cfg(not(target_os = "linux"))]
        scm::own_fds(&mut fds);
        fds
    }

    /// Write everything a `fork` child started as a fresh process needs to
    /// continue as this process's copy: the kernel's fields, the calling
    /// thread's signal mask and alternate stack, the descriptor registries
    /// and the guest's address-space bookkeeping. The caller holds the
    /// kernel lock; each registry is read under its own.
    pub fn save_for_fork(&self, e: &mut snapshot::Enc) {
        e.u64(self.page_size);
        e.u64(self.brk.start);
        e.u64(self.brk.current);
        e.u64(self.brk.limit);
        self.tracer.save(e);
        e.bytes(trace::file().unwrap_or_default());
        // The child names the same descriptions ([`nonblock`]).
        nonblock::settle_all();
        fdmarks::save(e);
        sockstate::save(e);
        netlink::save(e, false);
        mountapi::save(e);
        inotify::save(e);
        nsfd::save(e);
        mqueue::save(e);
        filestore::desc::save(e);
        seccomp::save(e);
        e.bool(syscalls::NO_NEW_PRIVS.load(std::sync::atomic::Ordering::Relaxed));
        e.u32(syscalls::PERSONALITY.load(std::sync::atomic::Ordering::Relaxed));
        e.bool(syscalls::THP_DISABLE.load(std::sync::atomic::Ordering::Relaxed));
        e.u8(coredump::dumpable());
        rlimits::save(e);
        match self.fs_opt() {
            Some(fs) => {
                e.bool(true);
                fs.save(e);
            }
            None => e.bool(false),
        }
        fsshare::save_for_fork(e);
        let c = &self.creds;
        for v in [c.uid, c.euid, c.suid, c.fsuid, c.gid, c.egid, c.sgid, c.fsgid] {
            e.u32(v);
        }
        e.u64(c.groups.len() as u64);
        for &g in &c.groups {
            e.u32(g);
        }
        c.caps.encode(e);
        let clear = nsops::CLEAR_SIGHAND.load(std::sync::atomic::Ordering::SeqCst);
        for a in &self.sigactions {
            // A child of CLONE_CLEAR_SIGHAND has the defaults.
            let (handler, flags, mask) = if clear {
                let ignored = a.handler == absig::SIG_IGN;
                (if ignored { absig::SIG_IGN } else { absig::SIG_DFL }, 0, 0)
            } else {
                (a.handler, a.flags, a.mask)
            };
            for v in [handler, flags, a.restorer, mask] {
                e.u64(v);
            }
        }
        e.u64(self.sigreturn_tramp);
        e.u64(thread::mask());
        let ss = thread::altstack();
        e.u64(ss.ss_sp);
        e.i32(ss.ss_flags);
        e.u64(ss.ss_size);
        let translations = uaccess::translations();
        e.u64(translations.len() as u64);
        for (guest, len, host) in translations {
            for v in [guest, len, host] {
                e.u64(v);
            }
        }
        e.map(&mm::guest_ranges());
        maps::save(e);
        fdtable::save(e);
        specialfd::save(e);
        signalfd::save(e);
        synthdir::save(e);
        procfile::save(e);
        pty::save(e, false);
        epoll::save(e);
        pidfd::save(e);
        // A tracer that follows the child ([`ptrace::fork_event`]).
        ptrace::save_fork(e);
        landlock::save(e);
        // Last: a child that shares the table joins it with its
        // descriptors in place.
        fdgroup::save_for_fork(e);
    }

    /// The kernel [`Kernel::save_for_fork`] described, in the fork child,
    /// which has inherited the parent's descriptors and mapped its memory.
    /// The calling thread takes the parent thread's signal state, and the
    /// guest's signal dispositions are applied to the host.
    pub fn restore_for_fork(platform: P, d: &mut snapshot::Dec) -> Kernel<P> {
        let page_size = d.u64();
        let brk = Brk { start: d.u64(), current: d.u64(), limit: d.u64() };
        let tracer = Tracer::load(d);
        trace::traces(tracer);
        let trace_file = d.bytes();
        fdmarks::load(d);
        sockstate::load(d);
        netlink::load(d);
        mountapi::load(d);
        inotify::load(d);
        nsfd::load(d);
        mqueue::load(d);
        filestore::desc::load(d);
        seccomp::load_state(d);
        syscalls::NO_NEW_PRIVS.store(d.bool(), std::sync::atomic::Ordering::Relaxed);
        syscalls::PERSONALITY.store(d.u32(), std::sync::atomic::Ordering::Relaxed);
        syscalls::THP_DISABLE.store(d.bool(), std::sync::atomic::Ordering::Relaxed);
        coredump::set_dumpable(d.u8());
        rlimits::load(d);
        let fs = if d.bool() { Some(Fs::restore(d)) } else { None };
        fsshare::load_for_fork(d);
        let mut k = Kernel::new(platform, page_size, brk, fs, tracer);
        let c = &mut k.creds;
        for v in [
            &mut c.uid,
            &mut c.euid,
            &mut c.suid,
            &mut c.fsuid,
            &mut c.gid,
            &mut c.egid,
            &mut c.sgid,
            &mut c.fsgid,
        ] {
            *v = d.u32();
        }
        let n = d.count(4);
        c.groups = (0..n).map(|_| d.u32()).collect();
        c.caps = caps::Caps::decode(d);
        for a in &mut k.sigactions {
            *a = Sigaction { handler: d.u64(), flags: d.u64(), restorer: d.u64(), mask: d.u64() };
        }
        k.sigreturn_tramp = d.u64();
        thread::set_mask(d.u64());
        thread::set_altstack(Stack {
            ss_sp: d.u64(),
            ss_flags: d.i32(),
            _pad: 0,
            ss_size: d.u64(),
        });
        let n = d.count(24);
        let translations: Vec<(u64, u64, u64)> =
            (0..n).map(|_| (d.u64(), d.u64(), d.u64())).collect();
        uaccess::set_translations(&translations);
        mm::set_guest_ranges(d.map());
        maps::restore(d);
        fdtable::restore(d);
        if !trace_file.is_empty() {
            // The parent's trace file, which this fresh process opens again
            // (above the guest's descriptors, now placed); a failure said,
            // as the run's trace goes on without this process.
            if let Err(e) = trace::to_file(&trace_file) {
                eprintln!(
                    "fwe: process {}: its trace file {}: {e}",
                    crate::host::pid(),
                    String::from_utf8_lossy(&trace_file)
                );
            }
        }
        specialfd::restore(d, snapshot::Restoring::NewProcess);
        signalfd::restore(d);
        synthdir::restore(d);
        procfile::restore(d);
        pty::restore(d);
        epoll::restore(d);
        pidfd::restore(d, false);
        ptrace::load_fork(d);
        landlock::load(d);
        fdgroup::load_for_fork(d);
        acct::forked_child();
        reclocks::forked_child();
        aio::forget_all();
        // A thread's own view the forking thread had is in the state.
        drop(threadfs::take_for_child());
        if let Some(fs) = &k.fs {
            fs.publish();
        }
        k.sync_all_host_signals();
        k
    }

    /// Point the kernel at the guest `rt_sigreturn` trampoline (a few
    /// instructions ending in the `rt_sigreturn` system call) used as the
    /// return address for handlers without their own `sa_restorer`.
    pub fn set_sigreturn_trampoline(&mut self, addr: u64) {
        self.sigreturn_tramp = addr;
    }

    /// Execute Linux system call `nr` with `args` and return the raw result:
    /// a value, or a negated Linux errno. Does not deliver signals; used by
    /// callers that do not expose a register file.
    pub fn syscall(&mut self, nr: u64, args: [u64; 6]) -> i64 {
        let result = self.dispatch(nr, args);
        self.note_creds();
        self.tracer.syscall(nr, &args, result);
        result
    }

    /// Run system call `nr` with `args` and return its raw result, without
    /// tracing it or touching registers: for a backend that records the
    /// result itself with [`Kernel::complete_syscall`].
    pub fn run_call(&mut self, nr: u64, args: [u64; 6]) -> i64 {
        let result = self.dispatch(nr, args);
        self.note_creds();
        result
    }

    /// What the calls made without the kernel's lock need of the caller's
    /// credentials: whether it has `CAP_FSETID`, while a set-ID file is
    /// open to write.
    fn note_creds(&self) {
        if modes::setid_open() {
            modes::note_fsetid(self.creds.has(caps::CAP_FSETID));
        }
    }

    /// Reset the signal and per-thread state across a successful `execve`:
    /// caught signals return to their default action, the alternate stack is
    /// disabled, and the `set_tid_address`/robust-list words are forgotten.
    /// Ignored signals stay ignored, and the blocked mask and pending signals
    /// are kept, as Linux does.
    pub fn exec_reset(&mut self) {
        // The other threads are gone, and with them their waits; the
        // segments it had attached are detached (its memory is the new
        // program's); its POSIX timers are deleted.
        futex::process_started();
        posixtimer::exec();
        sysvipc::process_leaving(true);
        // The thread and process keyrings go; the session keyring stays.
        keys::exec();
        // Limits another process left for this one (runc sets its
        // container's this way before it runs the program).
        self.take_pending_limits();
        for action in &mut self.sigactions {
            let ignored = action.handler == absig::SIG_IGN;
            *action = Sigaction::default();
            if ignored {
                action.handler = absig::SIG_IGN;
            }
        }
        self.sync_all_host_signals();
        thread::set_altstack(Stack { ss_flags: absig::SS_DISABLE, ..Stack::default() });
        thread::set_clear_child_tid(0);
        thread::set_robust_list(0, 0);
        // Named as the program's file is, from now on.
        thread::set_name_of(thread::tid(), None);
        acct::exec();
        aio::forget_all();
        // A set-ID program's owner and group, then the saved IDs the
        // effective ones, and the capabilities, as Linux's execve sets them.
        let saved = (self.creds.euid, self.creds.suid, self.creds.egid, self.creds.sgid);
        let permitted = self.creds.caps.permitted;
        let privs = take_exec_privs();
        let secure = apply_exec_privs(&mut self.creds, privs);
        if saved != (self.creds.euid, self.creds.suid, self.creds.egid, self.creds.sgid) {
            self.ids_changed(0);
        }
        self.after_exec(secure, privs.unreadable, permitted);
    }

    /// For the program an `execve` in place is about to load: what its
    /// auxiliary vector says of its credentials, as [`Kernel::exec_reset`]
    /// will make them.
    pub fn exec_aux_ids(&self) -> AuxIds {
        let mut c = self.creds.clone();
        let secure = apply_exec_privs(&mut c, EXEC_PRIVS.with(|p| p.get()));
        AuxIds::of(&c, secure)
    }

    /// After an exec: whether the process is dumpable, as Linux's
    /// `begin_new_exec` sets it (dumpable again, unless the program runs
    /// with effective ids other than the real ones, gained capabilities
    /// over the `permitted` set it had, or could not be read by its caller
    /// (`unreadable`): then as `fs.suid_dumpable` says); and for an exec
    /// that raised privilege (`secure`), the personality flags it does not
    /// inherit (`PER_CLEAR_ON_SETID`) and the parent-death signal gone.
    /// Others see the result ([`crate::procreg::Security`]).
    fn after_exec(&mut self, secure: bool, unreadable: bool, permitted: u64) {
        let c = &self.creds;
        let changed = c.euid != c.uid || c.egid != c.gid || c.caps.permitted & !permitted != 0;
        if changed || unreadable {
            coredump::lose_dumpable();
        } else {
            coredump::set_dumpable(coredump::SUID_DUMP_USER);
        }
        if secure {
            const PER_CLEAR_ON_SETID: u32 = 0x0040_0000 | 0x0004_0000 | 0x0020_0000 | 0x0010_0000;
            syscalls::PERSONALITY
                .fetch_and(!PER_CLEAR_ON_SETID, std::sync::atomic::Ordering::Relaxed);
            pdeath::set(0);
        }
        procreg::publish_security(self.security());
    }

    /// The guest path `execveat(dirfd, path, .., flags)` executes: `path`
    /// itself if absolute, else relative to `dirfd` (or the working
    /// directory for `AT_FDCWD`); with `AT_EMPTY_PATH` and an empty `path`,
    /// the file `dirfd` is open on (`/dev/fd/N`, as Linux names it, for a
    /// file with no path, such as a memfd). `AT_SYMLINK_NOFOLLOW` refuses a
    /// final symbolic link with `ELOOP`. Fails with a Linux errno.
    pub fn execveat_path(&self, dirfd: i32, path: &[u8], flags: u64) -> Result<Vec<u8>, i32> {
        use fwe_abi::{errno, fcntl};
        if flags & !(fcntl::AT_EMPTY_PATH | fcntl::AT_SYMLINK_NOFOLLOW) != 0 {
            return Err(errno::EINVAL);
        }
        let fs = self.fs_opt().ok_or(errno::ENOENT)?;
        let at_cwd = dirfd == fcntl::AT_FDCWD as i32;
        // The guest path of an open descriptor, if it names a file.
        let fd_path = |fd: i32| -> Result<Vec<u8>, i32> {
            // SAFETY: F_GETFD only queries the descriptor.
            if !fdtable::guest_visible(fd) || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                return Err(errno::EBADF);
            }
            let p = fs.fd_target(fd);
            if p.first() == Some(&b'/') { Ok(p) } else { Err(errno::EACCES) }
        };
        let target = if path.is_empty() {
            if flags & fcntl::AT_EMPTY_PATH == 0 {
                return Err(errno::ENOENT);
            }
            if at_cwd {
                fs.cwd().to_vec()
            } else {
                // Run through the descriptor, under the name Linux gives it.
                fd_path(dirfd)?;
                format!("/dev/fd/{dirfd}").into_bytes()
            }
        } else if path.first() == Some(&b'/') {
            path.to_vec()
        } else {
            let mut base = if at_cwd { fs.cwd().to_vec() } else { fd_path(dirfd)? };
            if !base.ends_with(b"/") {
                base.push(b'/');
            }
            base.extend_from_slice(path);
            base
        };
        if flags & fcntl::AT_SYMLINK_NOFOLLOW != 0 && !path.is_empty() {
            let r = fs.resolve(fcntl::AT_FDCWD as i32, &target, false)?;
            if r.lstat().is_some_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFLNK) {
                return Err(errno::ELOOP);
            }
        }
        Ok(target)
    }

    /// The program file at `path`, which the caller can run
    /// ([`Kernel::may_exec`]): open to be read through the one descriptor
    /// its checks were made on (`None` with no filesystem).
    fn exec_file(&self, path: &[u8]) -> Result<Option<fs::ProgramFile>, i32> {
        use fwe_abi::{errno, fcntl};
        use std::os::fd::FromRawFd;
        let Some(fs) = self.fs_opt() else {
            self.may_exec(path)?;
            return Ok(None);
        };
        // fwe's own files (`/proc/self/exe`, `/dev/fd/N`): through them.
        if fs.synthetic(fcntl::AT_FDCWD as i32, path).is_some() {
            self.may_exec(path)?;
            return fs.program_file(path).map(Some);
        }
        EXEC_PRIVS.with(|p| p.set(ExecPrivs::default()));
        if landlock::active() {
            self.landlock_exec(path)?;
        }
        let r = fs.resolve(fcntl::AT_FDCWD as i32, path, true)?;
        // A file of fwe's store (a tmpfs's).
        if let Some(d) = &r.store {
            let (ino, _) = d.find(&r.name)?;
            let file = filestore::desc::File { fs: d.fs.id, ino };
            let st = d.host_stat(ino)?;
            self.exec_checks(
                &st,
                r.mount_flags,
                || filestore::io::written(file),
                || store_caps(file),
            )?;
            return Ok(Some(fs::ProgramFile::Store(file, r.mount_flags)));
        }
        let name = r.name_c()?;
        // Not waiting for a writer, in case it is a FIFO (refused below).
        // SAFETY: a NUL-terminated name in a live directory; the result is
        // checked and owned.
        let fd = unsafe {
            libc::openat(
                r.dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(host::errno_to_linux(host::last_errno()));
        }
        // SAFETY: a fresh descriptor this owns.
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let st = fs::guest_stat(fd.as_raw_fd()).ok_or(errno::EACCES)?;
        self.exec_checks(
            &st,
            r.mount_flags,
            || host_file_busy(&st),
            || file_caps(r.dir.as_raw_fd(), &name),
        )?;
        // Kept for the loader: out of the guest's descriptors.
        let fd = fdtable::reserve(std::os::fd::IntoRawFd::into_raw_fd(fd))?;
        // SAFETY: the descriptor just moved, this one's.
        Ok(Some(fs::ProgramFile::Host(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })))
    }

    /// The program the last [`Kernel::exec_target`] found at `path`, open
    /// through the descriptor its checks were made on.
    pub fn take_exec_file(&self, path: &[u8]) -> Option<fs::ProgramFile> {
        EXEC_FILE.with(|f| f.borrow_mut().take()).filter(|(p, _)| p == path).map(|(_, d)| d)
    }

    /// Whether the caller can run the program at guest path `path`: only a
    /// regular file whose bits let it (`EACCES`; root needs one execute
    /// bit set), and that no process has open for writing (`ETXTBSY`).
    /// What running it grants ([`ExecPrivs`]) is noted for the exec.
    pub fn may_exec(&self, path: &[u8]) -> Result<(), i32> {
        EXEC_PRIVS.with(|p| p.set(ExecPrivs::default()));
        use fwe_abi::fcntl;
        if landlock::active() {
            self.landlock_exec(path)?;
        }
        let Some(fs) = self.fs_opt() else { return Ok(()) };
        // A file of fwe's store, through its descriptor (`/dev/fd/N`).
        if let Some(procfs::Entry::Fd { fd, .. }) = fs.synthetic(fcntl::AT_FDCWD as i32, path)
            && let Some(file) = filestore::desc::of(fd)
        {
            let st = filestore::io::stat(fd).ok_or(fwe_abi::errno::EBADF)??;
            let flags = fdmarks::origin(fd).map_or(0, |o| o.flags);
            return self.exec_checks(
                &st,
                flags,
                || filestore::io::written(file),
                || store_caps(file),
            );
        }
        let Ok(r) = fs.resolve(fcntl::AT_FDCWD as i32, path, true) else { return Ok(()) };
        if let Some(d) = &r.store {
            let (ino, _) = d.find(&r.name)?;
            let file = filestore::desc::File { fs: d.fs.id, ino };
            let st = d.host_stat(ino)?;
            return self.exec_checks(
                &st,
                r.mount_flags,
                || filestore::io::written(file),
                || store_caps(file),
            );
        }
        if let Ok(name) = r.name_c()
            && let Some(st) = fs::guest_stat_at(r.dir.as_raw_fd(), &name)
        {
            self.exec_checks(
                &st,
                r.mount_flags,
                || host_file_busy(&st),
                || file_caps(r.dir.as_raw_fd(), &name),
            )?;
        }
        Ok(())
    }

    /// [`Kernel::may_exec`]'s checks of a file whose guest status is `st`,
    /// on a mount of `mount_flags`, open for writing as `written` tells,
    /// with the file capabilities `caps` gives, noting what it grants.
    fn exec_checks(
        &self,
        st: &libc::stat,
        mount_flags: u64,
        written: impl FnOnce() -> bool,
        caps: impl FnOnce() -> Option<caps::FileCaps>,
    ) -> Result<(), i32> {
        use fwe_abi::errno;
        // Not a regular file, not to be run by the caller, or on a
        // `noexec` mount, before any writer is looked for.
        if st.st_mode & libc::S_IFMT != libc::S_IFREG
            || !self.permits(st, 1)
            || mount_flags & mounts::ms::NOEXEC != 0
        {
            return Err(errno::EACCES);
        }
        // Not a file open for writing.
        if written() {
            return Err(errno::ETXTBSY);
        }
        // A program its caller cannot read leaves it undumpable (its
        // memory would show the program).
        let unreadable = !self.permits(st, 4);
        // A `nosuid` mount grants nothing, as Linux's `mnt_may_suid`.
        if mount_flags & mounts::ms::NOSUID != 0 {
            EXEC_PRIVS.with(|p| p.set(ExecPrivs { unreadable, ..ExecPrivs::default() }));
            return Ok(());
        }
        // Under `no_new_privs`, or traced by a tracer without
        // `CAP_SYS_PTRACE` over the caller, an exec is unsafe and Linux's
        // `cap_bprm_creds_from_file` downgrades what it grants: the set-ID
        // ids are kept only by a caller with `CAP_SETUID` not under
        // `no_new_privs`, and the capabilities are no more than the
        // caller's permitted ones.
        let nnp = syscalls::NO_NEW_PRIVS.load(std::sync::atomic::Ordering::Relaxed);
        let unsafe_exec = nnp || (ptrace::traced() && !ptrace::tracer_capable());
        let ids = !unsafe_exec || (!nnp && self.creds.has_own(caps::CAP_SETUID));
        let privs = ExecPrivs {
            uid: (ids && st.st_mode & libc::S_ISUID != 0).then_some(st.st_uid),
            gid: (ids && st.st_mode & libc::S_ISGID != 0 && st.st_mode & libc::S_IXGRP != 0)
                .then_some(st.st_gid),
            caps: caps(),
            cap_limit: unsafe_exec.then_some(self.creds.caps.permitted),
            unreadable,
        };
        EXEC_PRIVS.with(|p| p.set(privs));
        Ok(())
    }

    /// The program an `execve` of `path` with `args` loads, and its
    /// arguments, as Linux's `binfmt_script` makes them: a file that starts
    /// `#!` runs its interpreter (the line's first word, up to 255 bytes in)
    /// with the rest of the line as one argument if there is any, then
    /// `path` as given (`/dev/fd/N` for a descriptor), then `args` but the
    /// first; an interpreter can be a script too, five deep. Each needs to be
    /// one the caller can run ([`Kernel::may_exec`], which notes what the
    /// last grants: a script's own set-ID bits grant nothing).
    pub fn exec_target(
        &self,
        path: Vec<u8>,
        args: Vec<Vec<u8>>,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>), i32> {
        // A `set*uid` past `RLIMIT_NPROC` fails here, before the program
        // is looked at, as Linux's `execve` fails it.
        crate::rlimits::exec_allowed(self.creds.uid)?;
        let (mut path, mut args) = (path, args);
        EXEC_FILE.with(|f| f.borrow_mut().take());
        for _ in 0..5 {
            let Some(file) = self.exec_file(&path)? else { return Ok((path, args)) };
            let head = file.read_at(0, 256)?;
            let Some((interp, arg)) = script_interpreter(&head)? else {
                // Kept for the loader ([`Kernel::take_exec_file`]).
                EXEC_FILE.with(|f| *f.borrow_mut() = Some((path.clone(), file)));
                return Ok((path, args));
            };
            let mut new = vec![interp.clone()];
            new.extend(arg);
            new.push(path);
            new.extend(args.into_iter().skip(1));
            (path, args) = (interp, new);
        }
        Err(fwe_abi::errno::ELOOP)
    }

    /// What an `execve` that re-executes fwe carries into the new process
    /// beyond what the host keeps: the mount namespace and root (first, so
    /// that the new process finds its program in them, see
    /// [`Fs::adopt_exec_view`]), the credentials, the descriptor limit and
    /// the umask (see [`Kernel::restore_exec_state`]). Called once the exec
    /// will happen, it also does what closing the message queues'
    /// close-on-exec descriptors does ([`mqueue::exec_closing`]).
    pub fn exec_state(&self) -> Vec<u8> {
        // What it sent with its messages, for receivers yet to read them:
        // the bundles it holds close with the exec.
        #[cfg(not(target_os = "linux"))]
        scm::settle_pending();
        let mut e = snapshot::Enc::new();
        e.u64(EXEC_STATE_MAGIC);
        // First, for the new process to size the program's stack by before
        // it reads the rest ([`exec_state_stack_limit`]).
        e.u64(rlimits::get(fwe_abi::resource::RLIMIT_STACK).0);
        match self.fs_opt() {
            Some(fs) => {
                e.bool(true);
                fs.save_view(&mut e);
            }
            None => e.bool(false),
        }
        let c = &self.creds;
        for v in [c.uid, c.euid, c.suid, c.fsuid, c.gid, c.egid, c.sgid, c.fsgid] {
            e.u32(v);
        }
        e.u64(c.groups.len() as u64);
        for &g in &c.groups {
            e.u32(g);
        }
        c.caps.encode(&mut e);
        // What the program it runs grants, with the credentials it acts on
        // (read early by [`AuxIds::at_start`]).
        take_exec_privs().save(&mut e);
        let (soft, hard) = fdtable::limit();
        e.u64(soft);
        e.u64(hard);
        e.u32(self.fs_opt().map_or(0o022, |fs| fs.umask()));
        rlimits::save(&mut e);
        // The fresh fwe holds no description non-blocking for its own
        // sake ([`nonblock`]).
        nonblock::settle_all();
        // Which mount each open file came through (a record whose
        // descriptor does not survive is never trusted, see `fdmarks`).
        fdmarks::save(&mut e);
        sockstate::save(&mut e);
        // The netlink sockets' host ends, which survive the host exec.
        netlink::save(&mut e, true);
        mountapi::save(&mut e);
        inotify::save(&mut e);
        // The ptys' masters, and fwe's holds of their slaves.
        pty::save(&mut e, true);
        nsfd::save(&mut e);
        mqueue::save(&mut e);
        filestore::desc::save(&mut e);
        // Process descriptors, eventfds, timerfds, signalfds and epoll
        // sets, which the host exec closes (kqueues) or fwe alone knows;
        // the others before the sets that might watch them.
        pidfd::save(&mut e);
        specialfd::save_exec(&mut e);
        signalfd::save_exec(&mut e);
        epoll::save_exec(&mut e);
        // Open files of `/proc` and `/sys` and their directories, which
        // fwe alone knows (the host's descriptors are `/dev/null`).
        procfile::save_exec(&mut e);
        synthdir::save_exec(&mut e);
        // The parent-death signal, whose watch the exec ends.
        pdeath::save(&mut e);
        // The message queues' descriptors the exec closes: their
        // registrations go now, as Linux removes them as it closes them.
        mqueue::exec_closing(&self.creds);
        // Its inotify instances and open files the exec closes, likewise.
        inotify::exec_closing();
        // The thread and process keyrings go; the session keyring stays.
        keys::exec();
        // Kept across execve, as on Linux.
        seccomp::save(&mut e);
        e.bool(syscalls::NO_NEW_PRIVS.load(std::sync::atomic::Ordering::Relaxed));
        // Kept across execve, as on Linux (less what an exec that raises
        // privilege clears, [`Kernel::exec_secured`]).
        e.u32(syscalls::PERSONALITY.load(std::sync::atomic::Ordering::Relaxed));
        e.bool(syscalls::THP_DISABLE.load(std::sync::atomic::Ordering::Relaxed));
        // Traced on, by the same tracer ([`ptrace::restore`]).
        let (tracer, syscalls) = ptrace::exec_state();
        e.u32(tracer as u32);
        e.bool(syscalls);
        // Yama's named tracer, which an exec keeps.
        e.i32(ptrace::ptracer());
        // Its Landlock domain, which a program run keeps.
        landlock::save(&mut e);
        // Its foster children, still its own to follow, and the adopted
        // ones whose SIGCHLD it raised.
        e.bool(reaper::fostering());
        reaper::save_notified(&mut e);
        // The root, working directory and umask it shares with other
        // processes (`CLONE_FS`), shared still.
        fsshare::save(&mut e);
        e.into_bytes()
    }

    /// Take the state [`Kernel::exec_state`] recorded in the process that
    /// exec'd this one. Fails, changing nothing, on a malformed record.
    pub fn restore_exec_state(&mut self, state: &[u8]) -> Result<(), String> {
        let mut d = exec_state_body(state)?;
        // The view, which the filesystem took when it was opened.
        if d.bool() {
            fs::Fs::skip_view(&mut d);
        }
        let mut creds = exec_state_creds(&mut d);
        let privs = ExecPrivs::load(&mut d);
        let (soft, hard) = (d.u64(), d.u64());
        let umask = d.u32();
        rlimits::load(&mut d);
        fdmarks::load(&mut d);
        sockstate::load(&mut d);
        netlink::load(&mut d);
        mountapi::load(&mut d);
        inotify::load(&mut d);
        pty::restore(&mut d);
        nsfd::load(&mut d);
        mqueue::load(&mut d);
        filestore::desc::load(&mut d);
        pidfd::restore(&mut d, true);
        specialfd::restore(&mut d, snapshot::Restoring::NewProcess);
        signalfd::restore(&mut d);
        epoll::restore(&mut d);
        procfile::restore(&mut d);
        synthdir::restore(&mut d);
        pdeath::restore(&mut d);
        seccomp::load_state(&mut d);
        let nnp = d.bool();
        let persona = d.u32();
        let thp = d.bool();
        let (tracer, syscalls) = (d.u32() as i32, d.bool());
        let ptracer = d.i32();
        landlock::load(&mut d);
        let fostering = d.bool();
        let notified = reaper::load_notified(&mut d);
        fsshare::load(&mut d);
        d.finish()?;
        reaper::set_fostering(fostering);
        reaper::set_notified(notified);
        ptrace::restore(tracer, syscalls);
        ptrace::set_ptracer(ptracer);
        syscalls::THP_DISABLE.store(thp, std::sync::atomic::Ordering::Relaxed);
        syscalls::NO_NEW_PRIVS.store(nnp, std::sync::atomic::Ordering::Relaxed);
        syscalls::PERSONALITY.store(persona, std::sync::atomic::Ordering::Relaxed);
        // The saved IDs become the effective ones, and the capabilities
        // what an exec makes of them, as across any execve.
        let permitted = creds.caps.permitted;
        let secure = apply_exec_privs(&mut creds, privs);
        self.creds = creds;
        self.after_exec(secure, privs.unreadable, permitted);
        creds::publish(&self.creds);
        // The limit was the guest's own, so it fits the new process's range
        // (the host limit is inherited); keep the default if it does not.
        let _ = self.set_nofile(soft, hard);
        if let Some(fs) = self.fs_opt_mut() {
            fs.set_umask(umask);
        }
        // Limits another process left for this one (runc sets its
        // container's this way before it runs the program).
        self.take_pending_limits();
        // The limits carried across, for other processes to read.
        syscalls::publish_limits();
        self.ids_changed(0);
        // The listening sockets it holds whose connections are forwarded.
        #[cfg(not(target_os = "linux"))]
        forward::inherited();
        // What it holds now: no thread of the old program's, and only the
        // descriptors the exec kept.
        threadfs::publish_held();
        Ok(())
    }

    /// Adopt the dispositions this process inherited: a signal the host
    /// ignores at startup (`nohup`, a shell's background job) starts out
    /// ignored in the guest too, as it would across a Linux `execve`. Every
    /// other relayed signal is put back to its default action on the host.
    /// `SIGPIPE` is always reset: the Rust runtime ignores it before `main`,
    /// so its inherited disposition is lost.
    pub fn adopt_host_signals(&mut self) {
        // The blocked mask survives execve: take the one fwe started with.
        thread::set_mask(host::blocked_signals());
        for sig in 1..=absig::NSIG {
            if !signal::relayed(sig) || sig == absig::SIGPIPE {
                continue;
            }
            if host::signal_is_ignored(sig) {
                self.sigactions[(sig - 1) as usize].handler = absig::SIG_IGN;
            }
        }
        self.sync_all_host_signals();
    }

    /// Close every descriptor marked close-on-exec, as `execve` does before
    /// entering the new program. fwe's own descriptors carry the flag too,
    /// but sit above the guest's range ([`fdtable`]), so they are kept.
    pub fn close_on_exec(&mut self) {
        for fd in fdtable::open_fds() {
            // SAFETY: plain host call on an open guest descriptor.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags >= 0 && flags & libc::FD_CLOEXEC != 0 {
                self.dispatch(fwe_abi::nr::CLOSE, [fd as u64, 0, 0, 0, 0, 0]);
            }
        }
    }

    /// Run the system call named in `regs` (number in `x8`, arguments in
    /// `x0`–`x5`), store its result and advance past the trap; the caller
    /// delivers what is pending ([`klock::KernelLock::deliver_pending`]).
    /// `rt_sigreturn` restores `regs` from the signal frame instead.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub fn run_syscall(&mut self, regs: &mut Regs) {
        if regs.x[8] == fwe_abi::nr::RT_SIGRETURN {
            if !self.sys_rt_sigreturn(regs) {
                // A frame the guest cannot read back: Linux kills it.
                self.terminate_with(absig::SIGSEGV, Some(regs));
            }
            // Traced after the frame is restored: `x8` is the interrupted
            // code's now.
            self.tracer.syscall(fwe_abi::nr::RT_SIGRETURN, &[0; 6], regs.x[0] as i64);
            return;
        }
        let args = [regs.x[0], regs.x[1], regs.x[2], regs.x[3], regs.x[4], regs.x[5]];
        let nr = regs.x[8];
        if nr == fwe_abi::nr::EXIT_GROUP {
            self.tracer.exit_group(args[0], regs);
        }
        let mut result = match uaccess::args_for_host(nr, args) {
            Ok(host) => self.dispatch(nr, host),
            Err(e) => fwe_abi::err(e),
        };
        uaccess::args_done();
        // The descriptors it made and closed, in a table shared with other
        // processes ([`fdgroup`]).
        if fdgroup::active() {
            result = self.fds_after(nr, &args, result);
        }
        self.note_creds();
        self.complete_syscall(regs, nr, &args, result);
    }

    /// Record the result of a system call for `--strace`, then store it into
    /// `regs` and advance past the trap; the caller delivers what is pending
    /// ([`klock::KernelLock::deliver_pending`]). Used directly by the
    /// backend for the system calls it runs outside the kernel lock (the
    /// blocking ones and `clone`).
    ///
    /// A call the host interrupted (`EINTR`) is handled as Linux does: if no
    /// guest handler is about to run, the signal that interrupted it was one
    /// the guest does not see (blocked for a `signalfd`, or ignored), so the
    /// call runs again; if the handler has `SA_RESTART` and the call is one
    /// Linux restarts, or the call is one Linux restarts after any handler
    /// ([`signal::restarts_always`]), it runs again after the handler
    /// returns; otherwise the guest gets `EINTR` once the handler returns.
    #[cfg_attr(
        target_os = "macos",
        unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
    )]
    pub fn complete_syscall(&mut self, regs: &mut Regs, nr: u64, args: &[u64; 6], result: i64) {
        // The GPU's open in a fork child: the process moves into a fresh
        // fwe, where the call runs again, and is traced ([`moving`]).
        if result == fwe_abi::err(moving::MOVE) {
            moving::asked();
            return;
        }
        self.tracer.syscall(nr, args, result);
        // (`restart_syscall`'s own `EINTR` is its answer, not a host's.)
        if result == fwe_abi::err(fwe_abi::errno::EINTR) && nr != fwe_abi::nr::RESTART_SYSCALL {
            signal::drain_to_signalfd();
            let rerun = match self.next_handler() {
                None => true,
                Some(action) => {
                    action.flags & absig::SA_RESTART != 0 && signal::restartable(nr, args)
                        || signal::restarts_always(nr, args)
                }
            };
            if rerun {
                if crate::trace::noting() {
                    crate::trace::note(&format!(
                        "call {nr} interrupted runs again: signals pending {:#x}, moving {}",
                        thread::deliverable(),
                        moving::requested()
                    ));
                }
                // Leave pc on the trap and x0 holding the first argument, so
                // the call is made again (after any handler returns).
                return;
            }
        }
        regs.x[0] = result as u64;
        regs.pc = regs.pc.wrapping_add(4);
    }

    /// [`Kernel::run_syscall`], then what is pending delivered holding the
    /// kernel: the unit tests', which have no lock.
    #[cfg(test)]
    pub fn enter_syscall(&mut self, regs: &mut Regs) {
        self.run_syscall(regs);
        self.deliver_pending(regs);
    }

    /// [`Kernel::complete_syscall`], then what is pending delivered holding
    /// the kernel: the unit tests', which have no lock.
    #[cfg(test)]
    pub fn finish_syscall(&mut self, regs: &mut Regs, nr: u64, args: &[u64; 6], result: i64) {
        self.complete_syscall(regs, nr, args, result);
        self.deliver_pending(regs);
    }

    /// Per-thread cleanup when a thread exits: clear and wake the
    /// `set_tid_address` futex word so `pthread_join` completes.
    pub fn thread_cleanup(&mut self) {
        thread_exit_cleanup();
    }
}

/// A script's interpreter and its argument, if any.
pub type Interpreter = (Vec<u8>, Option<Vec<u8>>);

/// The interpreter and its argument, if any, a script's first bytes
/// `head` name (`#!interpreter [argument]`), or `None` for a file that is
/// no script. `ENOEXEC` for a `#!` line with no interpreter.
pub fn script_interpreter(head: &[u8]) -> Result<Option<Interpreter>, i32> {
    let Some(rest) = head.strip_prefix(b"#!") else { return Ok(None) };
    let line = &rest[..rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len())];
    let blank = |c: &u8| *c == b' ' || *c == b'\t';
    let start = line.iter().position(|c| !blank(c)).unwrap_or(line.len());
    let end = line.iter().rposition(|c| !blank(c)).map_or(start, |e| e + 1);
    let line = &line[start..end.max(start)];
    if line.is_empty() {
        return Err(fwe_abi::errno::ENOEXEC);
    }
    let split = line.iter().position(blank).unwrap_or(line.len());
    let arg = &line[split..];
    let arg = &arg[arg.iter().position(|c| !blank(c)).unwrap_or(arg.len())..];
    Ok(Some((line[..split].to_vec(), (!arg.is_empty()).then(|| arg.to_vec()))))
}

/// Clear and wake this thread's `set_tid_address` futex word, so a joiner
/// wakes. Touches only thread-local state and guest memory, so the backend
/// calls it on thread exit without holding the kernel lock.
pub fn thread_exit_cleanup() {
    // A thread's number in the pid namespace is free again (the main
    // thread's is the process's, freed when it is reaped).
    if pidns::nested() && thread::tid() != thread::tgid() {
        pidns::release_thread(thread::tid());
    }
    // Its thread keyring goes with it.
    if thread::tid() != thread::tgid() {
        keys::thread_exit(thread::tid());
    }
    // A traced thread's tracer learns of its end.
    ptrace::thread_exiting();
    // Its own filesystem view and namespaces, if it had them.
    threadfs::thread_exit();
    // The robust futexes it still holds, then its `set_tid_address` word,
    // as Linux releases them.
    futex::release_robust(thread::take_robust_list(), thread::tid());
    thread::unregister_current();
    let addr = thread::clear_child_tid();
    if addr != 0 {
        // Linux ignores a fault here too: the word stays as it is.
        if uaccess::write(addr, 0u32).is_ok() {
            wake_futex(addr, 1);
        }
    }
}

/// The calling host thread, whose guest thread ended, is to run another
/// one (the backend keeps host threads for reuse): every per-thread state
/// of the kernel's is as a new host thread's.
pub fn thread_reused() {
    thread::thread_reused();
    fs::thread_reused();
    netns::thread_reused();
    sysvipc::thread_reused();
    threadfs::thread_reused();
    ptrace::thread_reused();
    uaccess::thread_reused();
    mounts::store::thread_reused();
    EXEC_FILE.with(|f| f.borrow_mut().take());
    EXEC_PRIVS.with(|p| p.set(ExecPrivs::default()));
}

/// Release every thread's robust futexes (`set_robust_list`) as the
/// process ends or runs another program, its memory still there: Linux
/// releases each thread's as the thread ends.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn release_robust_lists() {
    futex::release_robust(thread::take_robust_list(), thread::tid());
    for (tid, head) in thread::take_others_robust() {
        futex::release_robust(head, tid);
    }
}

/// What running a program grants ([`Kernel::may_exec`] notes it): the
/// owner and group of a set-ID program, and its file capabilities; and
/// whether its caller cannot read it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ExecPrivs {
    uid: Option<u32>,
    gid: Option<u32>,
    caps: Option<caps::FileCaps>,
    /// For an unsafe exec, the most capabilities it can leave: the
    /// caller's permitted set.
    cap_limit: Option<u64>,
    unreadable: bool,
}

impl ExecPrivs {
    fn save(&self, e: &mut snapshot::Enc) {
        for id in [self.uid, self.gid] {
            e.bool(id.is_some());
            e.u32(id.unwrap_or(0));
        }
        e.bool(self.caps.is_some());
        let c = self.caps.unwrap_or_default();
        e.u64(c.permitted);
        e.u64(c.inheritable);
        e.bool(c.effective);
        e.bool(self.cap_limit.is_some());
        e.u64(self.cap_limit.unwrap_or(0));
        e.bool(self.unreadable);
    }

    fn load(d: &mut snapshot::Dec) -> ExecPrivs {
        let mut id = || {
            let (has, v) = (d.bool(), d.u32());
            has.then_some(v)
        };
        let (uid, gid) = (id(), id());
        let has = d.bool();
        let c = caps::FileCaps { permitted: d.u64(), inheritable: d.u64(), effective: d.bool() };
        let (limited, limit) = (d.bool(), d.u64());
        ExecPrivs {
            uid,
            gid,
            caps: has.then_some(c),
            cap_limit: limited.then_some(limit),
            unreadable: d.bool(),
        }
    }
}

/// A program file read to be run, and its identity
/// ([`prepcache::FileId`]).
pub type ExecFile = (fs::ProgramBytes, Option<prepcache::FileId>);

thread_local! {
    /// The program file [`Kernel::exec_target`] read, by its path, for the
    /// loader to take.
    static EXEC_FILE: std::cell::RefCell<Option<(Vec<u8>, fs::ProgramFile)>> =
        const { std::cell::RefCell::new(None) };
}

thread_local! {
    /// What the program this thread is about to run grants.
    static EXEC_PRIVS: std::cell::Cell<ExecPrivs> = const {
        std::cell::Cell::new(ExecPrivs {
            uid: None,
            gid: None,
            caps: None,
            cap_limit: None,
            unreadable: false,
        })
    };
}

fn take_exec_privs() -> ExecPrivs {
    EXEC_PRIVS.with(|p| p.take())
}

/// The file capabilities of `name` in directory `dir`
/// (`security.capability`), if it has any that apply: a revision-3 value
/// only for the user namespace whose root it names.
fn file_caps(dir: i32, name: &std::ffi::CStr) -> Option<caps::FileCaps> {
    let mut buf = [0u8; 24];
    // By its path, not a descriptor ([`crate::reclocks`]).
    let n = host::at_path(dir, name, |path| {
        let attr = c"security.capability".as_ptr();
        // SAFETY: a NUL-terminated path and attribute name, a buffer of its
        // length.
        #[cfg(target_os = "macos")]
        let n = unsafe { libc::getxattr(path.as_ptr(), attr, buf.as_mut_ptr().cast(), 24, 0, 0) };
        // SAFETY: as above.
        #[cfg(not(target_os = "macos"))]
        let n = unsafe { libc::getxattr(path.as_ptr(), attr, buf.as_mut_ptr().cast(), 24) };
        n
    })
    .ok()?;
    let (f, rootid) = caps::parse_file_caps(&buf[..usize::try_from(n).ok()?])?;
    match rootid {
        Some(r) if r != 0 && userns::to_ns(r, false) != 0 => None,
        _ => Some(f),
    }
}

/// An exec's change to `c`: a set-ID program's owner and group as the
/// effective (and filesystem) ids, the saved ids then the effective ones,
/// and the capabilities as Linux computes them. Returns whether the exec
/// raised privilege (Linux's `secureexec`, which `AT_SECURE` reports): the
/// new effective uid or gid is not the real one, or a caller not root
/// gained capabilities from the file (its effective bit, or a permitted
/// set beyond the ambient one).
fn apply_exec_privs(c: &mut creds::Creds, p: ExecPrivs) -> bool {
    let (ruid, rgid) = (c.uid, c.gid);
    if let Some(u) = p.uid {
        (c.euid, c.fsuid) = (u, u);
    }
    if let Some(g) = p.gid {
        (c.egid, c.fsgid) = (g, g);
    }
    c.suid = c.euid;
    c.sgid = c.egid;
    let setid = p.uid.is_some() || p.gid.is_some();
    // Root is uid 0 of the process's user namespace (the ids are kept as the
    // initial namespace's).
    let ns = |id| userns::to_ns(id, false);
    c.caps.on_exec_file(ns(c.uid), ns(c.euid), p.caps, setid);
    if let Some(limit) = p.cap_limit {
        c.caps.permitted &= limit;
        c.caps.effective &= limit;
    }
    let real_root = ns(c.uid) == 0;
    let file_effective = p.caps.is_some_and(|f| f.effective);
    c.euid != ruid
        || c.egid != rgid
        || (!real_root && (file_effective || c.caps.permitted & !c.caps.ambient != 0))
}

/// What a program's auxiliary vector says of its credentials: the real
/// and effective ids as its user namespace shows them, and `AT_SECURE`
/// (the exec raised privilege, so the C library ignores `LD_PRELOAD`,
/// `LD_LIBRARY_PATH` and their like).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuxIds {
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    pub secure: bool,
}

impl AuxIds {
    fn of(c: &creds::Creds, secure: bool) -> AuxIds {
        AuxIds {
            uid: userns::to_ns(c.uid, false),
            euid: userns::to_ns(c.euid, false),
            gid: userns::to_ns(c.gid, true),
            egid: userns::to_ns(c.egid, true),
            secure,
        }
    }

    /// For the program a process fwe starts runs: the first one (no
    /// `state`), root's and not raised; or the one an `execve` re-executed
    /// fwe for, from the exec state ([`Kernel::exec_state`]) its old
    /// process recorded, once its namespaces are in place
    /// ([`Fs::adopt_exec_view`]).
    pub fn at_start(state: Option<&[u8]>) -> Result<AuxIds, String> {
        let Some(state) = state else { return Ok(AuxIds::of(&creds::Creds::default(), false)) };
        let mut d = exec_state_body(state)?;
        if d.bool() {
            fs::Fs::skip_view(&mut d);
        }
        let mut c = exec_state_creds(&mut d);
        let privs = ExecPrivs::load(&mut d);
        let secure = apply_exec_privs(&mut c, privs);
        Ok(AuxIds::of(&c, secure))
    }
}

/// The credentials an exec state records, after its view.
fn exec_state_creds(d: &mut snapshot::Dec) -> creds::Creds {
    let mut ids = [0u32; 8];
    for v in &mut ids {
        *v = d.u32();
    }
    let n = d.count(4);
    let groups: Vec<u32> = (0..n).map(|_| d.u32()).collect();
    let caps = caps::Caps::decode(d);
    let [uid, euid, suid, fsuid, gid, egid, sgid, fsgid] = ids;
    creds::Creds { uid, euid, suid, fsuid, gid, egid, sgid, fsgid, groups, caps }
}

/// Host `fork` is refused (see [`forbid_fork`]).
static NO_FORK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The soft `RLIMIT_STACK` an exec state record ([`Kernel::exec_state`])
/// carries: what the new process sizes the program's stack by, before it
/// has a kernel to restore the record into.
pub fn exec_state_stack_limit(state: &[u8]) -> Option<u64> {
    let mut d = snapshot::Dec::new(state);
    (d.u64() == EXEC_STATE_MAGIC).then(|| d.u64())
}

/// An exec state record ([`Kernel::exec_state`]) past its header (the
/// magic and the stack limit, [`exec_state_stack_limit`]): where every
/// reader of the record starts.
pub(crate) fn exec_state_body(state: &[u8]) -> Result<snapshot::Dec<'_>, String> {
    let mut d = snapshot::Dec::new(state);
    if d.u64() != EXEC_STATE_MAGIC {
        return Err("the exec state is not fwe's".into());
    }
    d.u64();
    Ok(d)
}

/// Leads an exec state record ([`Kernel::exec_state`]).
pub(crate) const EXEC_STATE_MAGIC: u64 = 0x6677_652d_6578_6563;

/// Refuse every host `fork` from now on: a process running its guest in a
/// Hypervisor.framework VM MUST NOT fork, as the child would inherit a VM
/// it cannot own.
pub fn forbid_fork() {
    NO_FORK.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Run `fork` (a host `fork`, perhaps wrapped by the backend) with every lock
/// the kernel's own registries use held, so that in a multithreaded guest
/// the child cannot inherit one locked by a thread that does not exist in
/// it. The caller holds the kernel lock itself. The locks are released in
/// both processes. A process with no other thread takes none.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn fork_locked(fork: impl FnOnce() -> libc::pid_t) -> libc::pid_t {
    if NO_FORK.load(std::sync::atomic::Ordering::SeqCst) {
        // SAFETY: setting this thread's errno.
        #[cfg(target_os = "macos")]
        unsafe {
            *libc::__error() = libc::ENOSYS
        };
        // SAFETY: as above.
        #[cfg(not(target_os = "macos"))]
        unsafe {
            *libc::__errno_location() = libc::ENOSYS
        };
        return -1;
    }
    // The child names the same descriptions: none is left non-blocking
    // for this process's sake alone.
    nonblock::settle_all();
    // With no other thread in the process, none holds a lock the child
    // would find held: the locks are not taken, which would touch (and
    // copy, in both processes) the pages of every one of them.
    if host::only_thread() {
        return fork();
    }
    fork_holding(fork)
}

/// [`fork_locked`]'s `fork`, in a process with other threads: every lock
/// taken, then released in both processes. Out of the fork section, as
/// a child of a process with one thread runs none of it.
#[inline(never)]
fn fork_holding(fork: impl FnOnce() -> libc::pid_t) -> libc::pid_t {
    fdtable::hold(|| epoll::hold(|| fork_holding_rest(fork)))
}

/// [`fork_holding`]'s locks after the descriptor numbers and the epoll
/// sets.
#[inline(never)]
fn fork_holding_rest(fork: impl FnOnce() -> libc::pid_t) -> libc::pid_t {
    reaper::hold(|| {
        signalfd::hold(|| {
            specialfd::hold(|| {
                synthdir::hold(|| {
                    procfile::hold(|| {
                        overlay::hold(|| {
                            pty::hold(|| {
                                fs::hold(|| {
                                    futex::hold(|| {
                                        mm::hold(|| {
                                            maps::hold(|| {
                                                thread::hold(|| {
                                                    threadfs::hold(|| {
                                                        seqpacket::hold(|| forklock::hold(fork))
                                                    })
                                                })
                                            })
                                        })
                                    })
                                })
                            })
                        })
                    })
                })
            })
        })
    })
}

/// The kqueues behind the guest's `epoll` and `timerfd` descriptors, which
/// the host does not pass on to a child (their descriptors are closed
/// there), recorded before a host `fork` for [`restore_kqueues`].
pub fn kqueue_state() -> Vec<u8> {
    let mut e = snapshot::Enc::new();
    specialfd::save(&mut e);
    epoll::save(&mut e);
    pidfd::save(&mut e);
    e.into_bytes()
}

/// In the child of a host `fork`: rebuild the kqueues [`kqueue_state`]
/// recorded.
pub fn restore_kqueues(state: &[u8]) {
    let mut d = snapshot::Dec::new(state);
    specialfd::restore(&mut d, snapshot::Restoring::SameMemory);
    epoll::restore(&mut d);
    pidfd::restore(&mut d, false);
}

/// Wake up to `count` waiters on the futex word at `addr`, whether they
/// wait on it as a private futex or a shared one.
pub fn wake_futex(addr: u64, count: u32) {
    futex::wake_any(addr, count);
}

/// Run a system call that MUST NOT hold the kernel lock because it can block:
/// `futex`, the sleeps, `epoll_pwait`, `ppoll`, `rt_sigsuspend`, the socket
/// calls that wait, `flock` and `fcntl`'s `F_SETLKW` and `F_OFD_SETLKW`
/// (waiting for another process's lock), `read`/`write` and their vectored
/// and positioned forms, and the copies between descriptors (`sendfile`,
/// `splice`, `tee`, `vmsplice`, `copy_file_range`): a pipe, socket or
/// terminal blocks until the other side acts, and the other side can be a
/// guest thread that needs the lock. Returns `None` for any other call,
/// which the backend runs under the lock through [`Kernel::run_syscall`].
///
/// # Safety
/// Pointer arguments MUST reference valid guest memory for the call.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub unsafe fn blocking_syscall(nr: u64, a: [u64; 6]) -> Option<i64> {
    // None of the calls run on the shared side waits, nor does a memory
    // call.
    if syscalls::shares(nr) || syscalls::plain_memory(nr, &a) {
        return None;
    }
    let a = match uaccess::args_for_host(nr, a) {
        Ok(a) => a,
        Err(e) => return Some(fwe_abi::err(e)),
    };
    // SAFETY: the caller's, the pointers translated as the host takes
    // them.
    let r = unsafe { blocking_syscall_of(nr, a) };
    uaccess::args_done();
    r
}

/// [`blocking_syscall`], its arguments as the host is given them.
///
/// # Safety
///
/// As [`blocking_syscall`]'s.
unsafe fn blocking_syscall_of(nr: u64, a: [u64; 6]) -> Option<i64> {
    let _call = fdmarks::Call::begin();
    // A root or working directory another process sharing them changed.
    if fsshare::active()
        && let Some(v) = fsshare::take_published()
    {
        fs::republish_shared(&v);
    }
    // What other processes can look at, current before this one waits.
    maps::flush_before(nr);
    let noted = atime::before(nr, &a);
    // SAFETY: the caller's guarantee, passed on.
    let r = unsafe { blocking_call(nr, a) }?;
    atime::after(noted, r);
    after_write(nr, &a, r);
    // A write the host refused to a sealed memfd, and what a socket that
    // stands in for another kind reports, as Linux reports them.
    Some(linux_result(nr, &a, r))
}

/// After call `nr` with `a`, which returned `r`: a write to a set-ID
/// file (by any of the write calls, or copied or spliced into) takes the
/// bits away where Linux's would ([`modes::wrote`]).
pub(crate) fn after_write(nr: u64, a: &[u64; 6], r: i64) {
    use fwe_abi::nr as n;
    if r <= 0 || !modes::setid_open() {
        return;
    }
    match nr {
        n::WRITE | n::WRITEV | n::PWRITE64 | n::PWRITEV | n::PWRITEV2 | n::SENDFILE => {
            modes::wrote(a[0] as i32)
        }
        n::COPY_FILE_RANGE | n::SPLICE => modes::wrote(a[2] as i32),
        _ => {}
    }
}

/// The result of system call `nr` as Linux reports it where the host's
/// differs: a socket that stands in for another kind, a read of an
/// unconnected Unix socket, and the `SIGPIPE` a socket write to a closed
/// peer raises.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub(crate) fn linux_result(nr: u64, a: &[u64; 6], r: i64) -> i64 {
    inotify::after_io(nr, a, r);
    if r > 0 && matches!(nr, fwe_abi::nr::WRITE | fwe_abi::nr::WRITEV) {
        exclusive::wrote(a[0] as i32);
    }
    // What a pipe's reader took (a splice or vmsplice out of one too).
    if r > 0
        && matches!(
            nr,
            fwe_abi::nr::READ
                | fwe_abi::nr::READV
                | fwe_abi::nr::PREADV2
                | fwe_abi::nr::SPLICE
                | fwe_abi::nr::VMSPLICE
        )
    {
        epoll::read_from(a[0] as i32, r as u64);
    }
    let r = fdmarks::linux_result(nr, a, r);
    let r = net::linux_read_error(nr, a[0] as i32, r);
    let r = net::linux_send_error(nr, a[0] as i32, r);
    if r == fwe_abi::err(fwe_abi::errno::EPIPE) {
        sigpipe_for_socket(nr, a);
    }
    r
}

/// Whether `fd` is a regular file.
fn is_regular(fd: i32) -> bool {
    // SAFETY: an all-zero `stat` is a valid out-parameter.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    unsafe { libc::fstat(fd, &mut st) == 0 && st.st_mode & libc::S_IFMT == libc::S_IFREG }
}

/// The host status of the file open as `fd` (a file of fwe's store's as
/// the store keeps it).
fn file_stat(fd: i32) -> Result<libc::stat, i32> {
    if let Some(st) = filestore::io::stat(fd) {
        return st;
    }
    // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-parameter.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(host::errno_to_linux(host::last_errno()));
    }
    Ok(st)
}

/// The file capabilities of `file` of fwe's store that an exec grants.
fn store_caps(file: filestore::desc::File) -> Option<caps::FileCaps> {
    let v = file.fs().ok()?.lock().ok()?.xattr(file.ino, b"security.capability").ok()?;
    caps::parse_file_caps(&v).and_then(|(f, rootid)| match rootid {
        Some(r) if r != 0 && userns::to_ns(r, false) != 0 => None,
        _ => Some(f),
    })
}

/// Whether the file of host status `st` is open for writing.
#[allow(clippy::unnecessary_cast)] // libc::stat field types differ by host
pub(crate) fn host_file_busy(st: &libc::stat) -> bool {
    textbusy::is_being_written(crate::host::dev_of(st), st.st_ino as u64)
}

/// `copy_file_range`'s checks, in Linux's order: the descriptors
/// (`EBADF`), the offsets (`EFAULT`), the flags (`EINVAL`); directories
/// (`EISDIR`), anything but regular files (`EINVAL`), a descriptor not open
/// to read or write as it is used, or appending (`EBADF`); an immutable
/// output (`EPERM`), offsets that wrap (`EOVERFLOW`); then a range of the
/// input's that overlaps the output's in the same file (`EINVAL`). The
/// count to copy, cut at the input's end.
fn copy_range_checks(
    input: i32,
    in_off: u64,
    output: i32,
    out_off: u64,
    count: u64,
    flags: u64,
) -> Result<u64, i32> {
    use fwe_abi::errno;
    let stat = |fd: i32| file_stat(fd).map_err(|_| errno::EBADF);
    let (si, so) = (stat(input)?, stat(output)?);
    let offset = |fd: i32, p: u64| -> Result<u64, i32> {
        if p != 0 {
            return uaccess::read::<i64>(p).map(|v| v as u64);
        }
        // SAFETY: plain host call on the guest's descriptor.
        Ok(unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) }.max(0) as u64)
    };
    let (ipos, opos) = (offset(input, in_off)?, offset(output, out_off)?);
    if flags != 0 {
        return Err(errno::EINVAL);
    }
    let kind = |st: &libc::stat| st.st_mode & libc::S_IFMT;
    if kind(&si) == libc::S_IFDIR || kind(&so) == libc::S_IFDIR {
        return Err(errno::EISDIR);
    }
    let device = |fd: i32| loopdev::device_of(fd).is_some() || loopdev::is_control(fd);
    if kind(&si) != libc::S_IFREG || kind(&so) != libc::S_IFREG || device(input) || device(output) {
        return Err(errno::EINVAL);
    }
    // SAFETY: F_GETFL only queries the descriptors.
    let (iacc, oacc) =
        unsafe { (libc::fcntl(input, libc::F_GETFL), libc::fcntl(output, libc::F_GETFL)) };
    if iacc & libc::O_ACCMODE == libc::O_WRONLY
        || oacc & libc::O_ACCMODE == libc::O_RDONLY
        || oacc & libc::O_APPEND != 0
    {
        return Err(errno::EBADF);
    }
    #[cfg(target_os = "macos")]
    if so.st_flags & (libc::UF_IMMUTABLE | libc::SF_IMMUTABLE) != 0 {
        return Err(errno::EPERM);
    }
    if ipos.checked_add(count).is_none() || opos.checked_add(count).is_none() {
        return Err(errno::EOVERFLOW);
    }
    let count = count.min((si.st_size.max(0) as u64).saturating_sub(ipos));
    let same = (si.st_dev, si.st_ino) == (so.st_dev, so.st_ino);
    if same && count > 0 && opos + count > ipos && opos < ipos + count {
        return Err(errno::EINVAL);
    }
    Ok(count)
}

/// `sendfile` (`both_files` false) and `copy_file_range` (true): copy up to
/// `count` bytes from `input` to `output`, from the offset at `in_off` (a
/// guest pointer, updated, leaving the file's own offset alone) or the
/// file's, and for `copy_file_range` to the one at `out_off` likewise.
/// The input needs to be a regular file or a block device (a loop device), as
/// Linux has it; `copy_file_range` needs both to be regular files. Returns
/// the bytes copied, or an errno when none were.
fn copy_between(
    input: i32,
    in_off: u64,
    output: i32,
    out_off: u64,
    count: u64,
    both_files: bool,
) -> i64 {
    use fwe_abi::{err, errno};
    let regular = |fd: i32| {
        file_stat(fd).map(|st| st.st_mode & libc::S_IFMT == libc::S_IFREG || procfile::is(fd))
    };
    // A loop device reads and writes as a block device: `sendfile` takes
    // one, `copy_file_range` only regular files.
    // The input open for reading, the output for writing.
    // SAFETY: F_GETFL only queries the descriptors.
    let (iacc, oacc) =
        unsafe { (libc::fcntl(input, libc::F_GETFL), libc::fcntl(output, libc::F_GETFL)) };
    if (iacc >= 0 && iacc & libc::O_ACCMODE == libc::O_WRONLY)
        || (oacc >= 0 && oacc & libc::O_ACCMODE == libc::O_RDONLY)
    {
        return err(errno::EBADF);
    }
    let device = |fd: i32| loopdev::device_of(fd).is_some();
    let (in_dev, out_dev) = (device(input), device(output));
    match (regular(input), regular(output)) {
        (Err(e), _) | (_, Err(e)) => return err(e),
        _ if both_files && (in_dev || out_dev) => return err(errno::EINVAL),
        _ if loopdev::is_control(input) || loopdev::is_control(output) => {
            return err(errno::EINVAL);
        }
        (Ok(false), _) if !in_dev => return err(errno::EINVAL),
        (_, Ok(false)) if both_files => return err(errno::EINVAL),
        _ => {}
    }
    let read_off = |p: u64| -> Result<Option<i64>, i32> {
        if p == 0 { Ok(None) } else { uaccess::read::<i64>(p).map(Some) }
    };
    let (mut ipos, mut opos) = match (read_off(in_off), read_off(out_off)) {
        (Ok(i), Ok(o)) => (i, o),
        (Err(e), _) | (_, Err(e)) => return err(e),
    };
    if ipos.is_some_and(|p| p < 0) || opos.is_some_and(|p| p < 0) {
        return err(errno::EINVAL);
    }
    let mut buf = vec![0u8; 1 << 16];
    let mut done: u64 = 0;
    let mut failure = 0;
    while done < count {
        let want = (count - done).min(buf.len() as u64) as usize;
        let n = if in_dev {
            match loopdev::read_into(input, &mut buf[..want], ipos.map(|p| p as u64)) {
                Some(r) if r < 0 => {
                    failure = -r as i32;
                    break;
                }
                r => r.unwrap_or(0) as isize,
            }
        } else if let Some(r) =
            filestore::io::read_into(input, &mut buf[..want], ipos.map(|p| p as u64))
        {
            if r < 0 {
                failure = -r as i32;
                break;
            }
            r as isize
        } else if let Some(r) = procfile::read_into(input, &mut buf[..want], ipos.map(|p| p as u64))
        {
            match r {
                Ok(n) => n as isize,
                Err(e) => {
                    failure = e;
                    break;
                }
            }
        } else {
            // SAFETY: `buf` holds at least `want` bytes.
            let n = unsafe {
                match ipos {
                    Some(p) => libc::pread(input, buf.as_mut_ptr().cast(), want, p),
                    None => libc::read(input, buf.as_mut_ptr().cast(), want),
                }
            };
            if n < 0 {
                failure = host::errno_to_linux(host::last_errno());
                break;
            }
            n
        };
        if n == 0 {
            break;
        }
        // A socket whose peer filters what arrives: what it lets in is
        // written, the rest dropped as if sent.
        let limit = crate::sockfilter::sending(output, None, &buf[..n as usize])
            .map_or(n as usize, |k| k as usize);
        let mut sent = 0usize;
        while sent < limit {
            if let Some(w) = filestore::io::write_at_pos(
                output,
                &buf[sent..limit],
                opos.map(|p| (p + sent as i64) as u64),
            ) {
                if w > 0 {
                    sent += w as usize;
                    continue;
                }
                failure = if w < 0 { -w as i32 } else { errno::EIO };
                break;
            }
            if out_dev {
                match loopdev::write_at_pos(output, &buf[sent..limit], None) {
                    Some(w) if w > 0 => {
                        sent += w as usize;
                        continue;
                    }
                    w => {
                        failure = match w {
                            Some(w) if w < 0 => -w as i32,
                            _ => errno::EIO,
                        };
                        break;
                    }
                }
            }
            // SAFETY: the first `n` bytes of `buf` are initialized.
            let w = unsafe {
                match opos {
                    Some(p) => libc::pwrite(
                        output,
                        buf[sent..].as_ptr().cast(),
                        limit - sent,
                        p + sent as i64,
                    ),
                    None => libc::write(output, buf[sent..].as_ptr().cast(), limit - sent),
                }
            };
            if w <= 0 {
                failure = if w < 0 { host::errno_to_linux(host::last_errno()) } else { errno::EIO };
                break;
            }
            sent += w as usize;
        }
        if sent == limit {
            sent = n as usize;
        }
        // What was read and not written goes back to the input.
        if sent < n as usize && ipos.is_none() {
            // SAFETY: plain host call on the input.
            unsafe { libc::lseek(input, -((n as usize - sent) as i64), libc::SEEK_CUR) };
        }
        done += sent as u64;
        if let Some(p) = ipos.as_mut() {
            *p += sent as i64;
        }
        if let Some(p) = opos.as_mut() {
            *p += sent as i64;
        }
        if failure != 0 || sent < n as usize {
            break;
        }
    }
    for (ptr, pos) in [(in_off, ipos), (out_off, opos)] {
        if let (true, Some(p)) = (ptr != 0, pos)
            && uaccess::write(ptr, p).is_err()
        {
            return err(errno::EFAULT);
        }
    }
    if done == 0 && failure != 0 { err(failure) } else { done as i64 }
}

/// `preadv`/`pwritev` (and with `v2`, `preadv2`/`pwritev2`, whose offset
/// -1 is the file's own position and whose `RWF_*` `flags` qualify the
/// call): vectored I/O on `fd` at `offset`. On arm64 Linux the 64-bit
/// offset is the first of its two halves; the second adds nothing.
fn vectored_at(
    fd: i32,
    iov: u64,
    count: u64,
    offset: i64,
    flags: u64,
    write: bool,
    v2: bool,
) -> i64 {
    use fwe_abi::{err, errno, rwf};
    // In Linux's order: the offset, the descriptor, whether it has a
    // position, whether it is open for this, the buffers, the flags.
    if offset < -1 || (offset == -1 && !v2) {
        return err(errno::EINVAL);
    }
    // SAFETY: plain host call on the guest's descriptor.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above, into a local.
    if unsafe { libc::fstat(fd, &mut st) } < 0 {
        return host::last_error();
    }
    let kind = st.st_mode & libc::S_IFMT;
    if offset != -1 && (kind == libc::S_IFIFO || kind == libc::S_IFSOCK) {
        return err(errno::ESPIPE);
    }
    // SAFETY: F_GETFL only queries the descriptor.
    let status = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if status < 0 {
        return host::last_error();
    }
    if !open_for(status, write) {
        return err(errno::EBADF);
    }
    let iov = match uaccess::host_iovecs(iov, count, !write) {
        Ok(v) => v,
        Err(e) => return err(e),
    };
    if flags & !(rwf::HIPRI | rwf::DSYNC | rwf::SYNC | rwf::NOWAIT | rwf::APPEND | rwf::NOAPPEND)
        != 0
        || (flags & rwf::APPEND != 0 && !write)
    {
        return err(errno::EOPNOTSUPP);
    }
    if iov.is_empty() {
        return 0;
    }
    if write {
        let special = specialwrite::Source::Host(&iov);
        if let Some(r) = specialwrite::write(fd, special, specialwrite::total(&iov)) {
            return r;
        }
    }
    if flags & rwf::NOWAIT != 0 && kind != libc::S_IFREG {
        // Only what is ready now: a regular file's data always is.
        let events = if write { libc::POLLOUT } else { libc::POLLIN };
        let mut p = libc::pollfd { fd, events, revents: 0 };
        // SAFETY: one pollfd, no wait.
        if unsafe { libc::poll(&mut p, 1, 0) } == 0 {
            return err(errno::EAGAIN);
        }
    }
    // Linux appends to a file opened to append whatever the offset, as
    // its `pwrite` does, unless the call says `RWF_NOAPPEND` (`RWF_APPEND`
    // wins over it).
    let opened_to_append = status & libc::O_APPEND != 0;
    let appends = write && opened_to_append && kind == libc::S_IFREG && flags & rwf::NOAPPEND == 0;
    let n = iov.len() as i32;
    let r = if flags & rwf::APPEND != 0 || appends {
        append_vectored(fd, &iov, offset)
    } else if write && opened_to_append && offset == -1 {
        // At the file's position, which the host's `O_APPEND` would pass
        // over: written there, and the position moved past it.
        // SAFETY: plain host calls; the iovecs are checked host buffers.
        unsafe {
            let at = libc::lseek(fd, 0, libc::SEEK_CUR);
            let r = if at < 0 { -1 } else { libc::pwritev(fd, iov.as_ptr(), n, at) };
            if r > 0 {
                libc::lseek(fd, at + r as libc::off_t, libc::SEEK_SET);
            }
            r
        }
    } else if offset == -1 {
        // SAFETY: the iovecs are checked host buffers.
        unsafe {
            if write { libc::writev(fd, iov.as_ptr(), n) } else { libc::readv(fd, iov.as_ptr(), n) }
        }
    } else {
        // SAFETY: as above.
        unsafe {
            if write {
                libc::pwritev(fd, iov.as_ptr(), n, offset as libc::off_t)
            } else {
                libc::preadv(fd, iov.as_ptr(), n, offset as libc::off_t)
            }
        }
    };
    if r < 0 {
        return host::last_error();
    }
    if write && flags & (rwf::DSYNC | rwf::SYNC) != 0 {
        // SAFETY: plain host call.
        unsafe { libc::fsync(fd) };
    }
    r as i64
}

/// The `n` host iovecs at `at`: none when `n` is 0, whatever `at` is (a
/// message of no buffers can name none).
///
/// # Safety
/// With `n` above 0, `at` MUST point to `n` valid iovecs.
pub(crate) unsafe fn host_iovecs<'a>(at: *const libc::iovec, n: usize) -> &'a [libc::iovec] {
    if n == 0 || at.is_null() {
        return &[];
    }
    // SAFETY: the caller's guarantee.
    unsafe { std::slice::from_raw_parts(at, n) }
}

/// The bytes host buffers `iov` hold, in order.
pub(crate) fn iovecs_bytes(iov: &[libc::iovec]) -> Vec<u8> {
    let mut out = Vec::new();
    // (An empty one's base can be anything, null among them.)
    for v in iov.iter().filter(|v| v.iov_len > 0) {
        // SAFETY: the iovecs are checked host buffers of their lengths.
        out.extend_from_slice(unsafe {
            std::slice::from_raw_parts(v.iov_base.cast::<u8>(), v.iov_len)
        });
    }
    out
}

/// The `n` bytes from byte `at` of the buffers `iov`.
pub(crate) fn iovecs_part(iov: &[libc::iovec], at: u64, n: u64) -> Vec<libc::iovec> {
    let (mut skip, mut left) = (at as usize, n as usize);
    let mut out = Vec::new();
    for v in iov {
        if left == 0 {
            break;
        }
        if skip >= v.iov_len {
            skip -= v.iov_len;
            continue;
        }
        let len = (v.iov_len - skip).min(left);
        // SAFETY: `skip` is within the buffer.
        let base = unsafe { v.iov_base.cast::<u8>().add(skip) };
        out.push(libc::iovec { iov_base: base.cast(), iov_len: len });
        left -= len;
        skip = 0;
    }
    out
}

/// A vectored read (or `write`) of no buffers: nothing moves, but the
/// descriptor needs to be open for it, as on Linux (the host refuses the
/// call outright).
fn no_buffers(fd: i32, write: bool) -> i64 {
    // SAFETY: plain host call on the guest's descriptor.
    let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if fl < 0 {
        return host::last_error();
    }
    if open_for(fl, write) { 0 } else { fwe_abi::err(fwe_abi::errno::EBADF) }
}

/// Whether a descriptor of host status flags `fl` is open to write
/// (`write`) or to read.
fn open_for(fl: i32, write: bool) -> bool {
    match fl & libc::O_ACCMODE {
        libc::O_RDONLY => !write,
        libc::O_WRONLY => write,
        _ => true,
    }
}

/// `pwritev2` with `RWF_APPEND`: the data goes at the end of the file, as
/// with `O_APPEND` (and atomically so, which only the host's own append
/// gives), whatever `offset` says. With an offset, the file's position is
/// left as it was, as `pwrite` leaves it.
fn append_vectored(fd: i32, iov: &[libc::iovec], offset: i64) -> isize {
    // SAFETY: plain host calls on the guest's descriptor; the iovecs are
    // checked host buffers.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl < 0 {
            return -1;
        }
        let pos = if offset == -1 { -1 } else { libc::lseek(fd, 0, libc::SEEK_CUR) };
        if fl & libc::O_APPEND == 0 {
            libc::fcntl(fd, libc::F_SETFL, fl | libc::O_APPEND);
        }
        let r = libc::writev(fd, iov.as_ptr(), iov.len() as i32);
        let saved = host::last_errno();
        if fl & libc::O_APPEND == 0 {
            libc::fcntl(fd, libc::F_SETFL, fl);
        }
        if pos >= 0 {
            libc::lseek(fd, pos, libc::SEEK_SET);
        }
        host::set_errno(saved);
        r
    }
}

/// A write to a socket whose peer has gone raises `SIGPIPE`, unless the send
/// said `MSG_NOSIGNAL`. fwe's sockets never let the host raise it (they are
/// all `SO_NOSIGPIPE`, so that the flag can be honoured), so it does.
#[inline(never)]
fn sigpipe_for_socket(nr: u64, a: &[u64; 6]) {
    use fwe_abi::nr as n;
    const MSG_NOSIGNAL: u64 = 0x4000;
    let quiet = match nr {
        n::WRITE | n::WRITEV | n::PWRITE64 | n::SENDFILE => false,
        n::SENDTO => a[3] & MSG_NOSIGNAL != 0,
        n::SENDMSG => a[2] & MSG_NOSIGNAL != 0,
        n::SENDMMSG => a[3] & MSG_NOSIGNAL != 0,
        _ => return,
    };
    // SAFETY: zeroed bytes are a valid `stat`; `fstat` fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-parameter.
    let socket = unsafe { libc::fstat(a[0] as i32, &mut st) } == 0
        && st.st_mode & libc::S_IFMT == libc::S_IFSOCK;
    if socket && !quiet {
        signal::raise_self(absig::SIGPIPE);
    }
}

/// [`blocking_call`]'s buffers the host writes for call `nr` with `a`,
/// made writable where they are watched (`mm::host_writes`).
#[inline(never)]
fn host_writes_of(nr: u64, a: &[u64; 6]) {
    use fwe_abi::nr as n;
    match nr {
        n::READ | n::PREAD64 | n::RECVFROM => mm::host_writes(a[1], a[2]),
        n::READV | n::PREADV | n::PREADV2 => {
            for v in uaccess::read_bytes(a[1], (a[2].min(uaccess::UIO_MAXIOV) * 16) as usize)
                .unwrap_or_default()
                .as_chunks::<16>()
                .0
                .iter()
            {
                let base = u64::from_ne_bytes(v[0..8].try_into().unwrap());
                let len = u64::from_ne_bytes(v[8..16].try_into().unwrap());
                mm::host_writes(base, len);
            }
        }
        _ => {}
    }
}

/// [`blocking_syscall`]'s calls.
///
/// # Safety
/// As for [`blocking_syscall`].
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub(crate) unsafe fn blocking_call(nr: u64, a: [u64; 6]) -> Option<i64> {
    use fwe_abi::nr as n;
    let _call = thread::InCall::begin();
    if let Err(e) = fdtable::check_args(nr, &a) {
        return Some(e);
    }
    // The host writes these buffers itself: pages in them it could not
    // write become writable first (see `mm::host_writes`).
    if mm::host_writes_watched() {
        host_writes_of(nr, &a);
    }
    if let Some(r) = loopdev::io(nr, &a) {
        return Some(r);
    }
    if let Some(r) = vulkan::device::io(nr, &a) {
        return Some(r);
    }
    if let Some(r) = filestore::io::io(nr, &a) {
        return Some(r);
    }
    if let Some(r) = procmem::io(nr, &a) {
        return Some(r);
    }
    if let Some(r) = procfile::io(nr, &a) {
        return Some(r);
    }
    if let Some(r) = mqueue::io(nr, &a) {
        return Some(r);
    }
    if let Some(r) = nsfd::io(nr, &a) {
        return Some(r);
    }
    if let Some(r) = landlock::io(nr, &a) {
        return Some(r);
    }
    if let Some(r) = syncfile::io(nr, &a) {
        return Some(r);
    }
    if let Some(r) = inotify::io(nr, &a) {
        return Some(r);
    }
    if nr == n::OPENAT {
        // A FIFO's open waits for the other end: here, without the lock,
        // and the locked open takes what this one opened.
        if let Err(e) = fs::open_fifo_unlocked(a[0] as i32, a[1], a[2]) {
            return Some(fwe_abi::err(e));
        }
        return None;
    }
    if nr == n::OPENAT2 {
        // Likewise, for a path walked as `openat` walks it (its `how`
        // checked by the locked call).
        if let Ok([flags, _, 0]) = uaccess::read::<[u64; 3]>(a[2])
            && let Err(e) = fs::open_fifo_unlocked(a[0] as i32, a[1], flags)
        {
            return Some(fwe_abi::err(e));
        }
        return None;
    }
    Some(match nr {
        // SAFETY: caller guarantees the futex word and timeout are valid.
        n::FUTEX => unsafe { futex::op_full(a[0], a[1], a[2] as u32, a[3], a[4], a[5] as u32) },
        // SAFETY: the guest pointers are checked as they are read.
        n::FUTEX_WAITV => unsafe { futex::waitv(a[0], a[1], a[2], a[3], a[4]) },
        // SAFETY: as for `futex`.
        n::FUTEX_WAKE => unsafe { futex::wake2(a[0], a[1], a[2], a[3]) },
        // SAFETY: as for `futex`.
        n::FUTEX_WAIT => unsafe { futex::wait2(a[0], a[1], a[2], a[3], a[4], a[5]) },
        // SAFETY: the guest pointers are checked as they are read.
        n::FUTEX_REQUEUE => unsafe { futex::requeue2(a[0], a[1], a[2], a[3]) },
        // On macOS `nanosleep` reads and writes its arguments in the C
        // library, unchecked, so it goes through `clock_nanosleep`'s copies.
        // SAFETY: the arguments are checked guest pointers.
        n::NANOSLEEP => unsafe {
            syscalls::clock_nanosleep(fwe_abi::clock::CLOCK_MONOTONIC, 0, a[0], a[1])
        },
        // SAFETY: caller guarantees the request/remain pointers are valid.
        n::CLOCK_NANOSLEEP => unsafe { syscalls::clock_nanosleep(a[0], a[1], a[2], a[3]) },
        // SAFETY: caller guarantees the events and sigmask pointers are valid.
        n::EPOLL_PWAIT => unsafe {
            signal::with_call_mask(a[4], || epoll::pwait(a[0], a[1], a[2], a[3], 0, 0))
        },
        // SAFETY: as for `epoll_pwait`; the timeout is a checked pointer.
        n::EPOLL_PWAIT2 => unsafe {
            signal::with_call_mask(a[4], || epoll::pwait2(a[0], a[1], a[2], a[3]))
        },
        // read/write on an eventfd/timerfd/signalfd can block and MUST NOT hold
        // the kernel lock; `try_*` returns None for any other descriptor, so a
        // normal read/write falls through to the locked host path.
        n::READ => {
            let (fd, buf, len) = (a[0] as i32, a[1], a[2]);
            // A pty's master.
            let host_read = || {
                // SAFETY: the host validates the guest buffer.
                let r = unsafe { libc::read(fd, buf as *mut _, len as usize) };
                host::ret(r as i64)
            };
            if let Some(r) = pty::read(fd, host_read) {
                return Some(r);
            }
            // SAFETY: caller guarantees the buffer spans the length.
            if let Some(r) = unsafe { specialfd::try_read(fd, buf, len) } {
                return Some(r);
            }
            // SAFETY: caller guarantees the buffer spans the length.
            if let Some(r) = unsafe { signalfd::try_read(fd, buf, len) } {
                return Some(r);
            }
            if let Some(r) = mountapi::read(fd, buf, len) {
                return Some(r);
            }
            if let Some(r) = inotify::try_read(fd, buf, len) {
                return Some(r);
            }
            if seqpacket::is(fd) {
                return Some(match uaccess::host_buffer(buf, len, true) {
                    Ok(v) => seqpacket::read(fd, &[v]),
                    Err(e) => fwe_abi::err(e),
                });
            }
            // A ping socket's datagram, without the IP header macOS gives.
            if fdmarks::is_ping(fd) {
                return Some(match uaccess::host_buffer(buf, len, true) {
                    Ok(v) => net::ping_read(fd, &[v]),
                    Err(e) => fwe_abi::err(e),
                });
            }
            // What a socket's filter lets in ([`crate::sockfilter`]).
            #[cfg(not(target_os = "linux"))]
            let len = match net::read_cap(fd) {
                Ok(c) => c.map_or(len, |c| len.min(c as u64)),
                Err(e) => return Some(e),
            };
            // SAFETY: the host validates the guest buffer.
            host::ret(unsafe { libc::read(fd, buf as *mut _, len as usize) } as i64)
        }
        n::WRITE => {
            let (fd, buf, len) = (a[0] as i32, a[1], a[2]);
            // SAFETY: caller guarantees the buffer spans the length.
            if let Some(r) = unsafe { specialfd::try_write(fd, buf, len) } {
                return Some(r);
            }
            if let Some(r) = specialwrite::write(fd, specialwrite::Source::Guest(buf), len) {
                return Some(r);
            }
            // An X connection's requests, and the first packet to the Mac's
            // sound server, followed ([`x11`], [`pulse`]).
            let iov = [libc::iovec { iov_base: buf as *mut _, iov_len: len as usize }];
            let send = |p: &[libc::iovec]| {
                // SAFETY: a part of the guest's buffer, or fwe's copy of it;
                // the host checks it.
                host::ret(unsafe { libc::writev(fd, p.as_ptr(), p.len() as i32) } as i64)
            };
            if let Some(r) = pulse::write(fd, &iov, send).or_else(|| x11::write(fd, &iov, send)) {
                return Some(r);
            }
            if netlink::is(fd) {
                if netlink::too_large(len) {
                    return Some(fwe_abi::err(fwe_abi::errno::EMSGSIZE));
                }
                return Some(match uaccess::read_bytes(buf, len as usize) {
                    Ok(d) => netlink::send(fd, &d),
                    Err(e) => fwe_abi::err(e),
                });
            }
            // A Unix socket whose peer asked for the sender's credentials,
            // which the host does not attach ([`net::writes_creds`]).
            if net::writes_creds(fd) {
                return Some(match uaccess::host_buffer(buf, len, false) {
                    Ok(v) => net::write_with_creds(fd, &[v]),
                    Err(e) => fwe_abi::err(e),
                });
            }
            if seqpacket::is(fd) {
                return Some(match uaccess::host_buffer(buf, len, false) {
                    Ok(v) => seqpacket::write(fd, &[v]),
                    Err(e) => fwe_abi::err(e),
                });
            }
            // A socket holding bytes back for `MSG_MORE`: they go first.
            if net::corked(fd) {
                return Some(netns::as_socket(fd, || {
                    // SAFETY: the guest buffer spans the length.
                    unsafe { net::sendto(fd as u64, buf, len, 0, 0, 0) }
                }));
            }
            // A socket whose peer filters what arrives: none of it (dropped
            // as if sent), or its first part.
            let filtered = if crate::sockfilter::any() {
                match uaccess::read_bytes(buf, len as usize) {
                    Ok(data) => crate::sockfilter::sending(fd, None, &data),
                    Err(e) => return Some(fwe_abi::err(e)),
                }
            } else {
                None
            };
            let (sent, len) = match filtered {
                Some(0) => return Some(len as i64),
                Some(keep) => (len, keep),
                None => (len, len),
            };
            // A pipe holding less than the host's: as much as it has room for.
            let write = |at: u64, n: u64| {
                // SAFETY: the host validates the guest buffer; `at + n` is
                // within its length.
                host::ret(unsafe { libc::write(fd, (buf + at) as *const _, n as usize) } as i64)
            };
            if let Some(r) = fdstate::capped_write(fd, len, write) {
                return Some(r);
            }
            // A pipe write Linux makes whole: whole.
            if let Some(r) = pipelock::whole_write(fd, len, write) {
                return Some(r);
            }
            // SAFETY: the host validates the guest buffer.
            let r = host::ret(unsafe { libc::write(fd, buf as *const _, len as usize) } as i64);
            // A part the filter let in reports the whole as sent.
            if r == len as i64 && len < sent { sent as i64 } else { r }
        }
        n::READV => match uaccess::host_iovecs(a[1], a[2], true) {
            Ok(iov) if seqpacket::is(a[0] as i32) => seqpacket::read(a[0] as i32, &iov),
            Ok(iov) if fdmarks::is_ping(a[0] as i32) => net::ping_read(a[0] as i32, &iov),
            Ok(iov) if iov.is_empty() => no_buffers(a[0] as i32, false),
            Ok(iov) => {
                let fd = a[0] as i32;
                let host_read = || {
                    // SAFETY: the iovecs are translated host buffers; the
                    // host checks them.
                    let r = unsafe { libc::readv(fd, iov.as_ptr(), iov.len() as i32) };
                    host::ret(r as i64)
                };
                if let Some(r) = pty::read(fd, host_read) {
                    return Some(r);
                }
                // What a socket's filter lets in ([`crate::sockfilter`]).
                #[cfg(not(target_os = "linux"))]
                let iov = match net::read_cap(a[0] as i32) {
                    Ok(Some(c)) => iovecs_part(&iov, 0, c as u64),
                    Ok(None) => iov,
                    Err(e) => return Some(e),
                };
                // SAFETY: the iovecs are translated host buffers; the host
                // checks them.
                let r = unsafe { libc::readv(a[0] as i32, iov.as_ptr(), iov.len() as i32) };
                host::ret(r as i64)
            }
            Err(e) => fwe_abi::err(e),
        },
        n::WRITEV => match uaccess::host_iovecs(a[1], a[2], false) {
            Ok(iov) if net::writes_creds(a[0] as i32) => net::write_with_creds(a[0] as i32, &iov),
            Ok(iov) if seqpacket::is(a[0] as i32) => seqpacket::write(a[0] as i32, &iov),
            Ok(iov) if iov.is_empty() => no_buffers(a[0] as i32, true),
            Ok(iov) => {
                // An X connection's requests, and the first packet to the
                // Mac's sound server, followed ([`x11`], [`pulse`]).
                let send = |p: &[libc::iovec]| {
                    // SAFETY: a part of the same buffers, or fwe's copy of
                    // them; the host checks them.
                    host::ret(
                        unsafe { libc::writev(a[0] as i32, p.as_ptr(), p.len() as i32) } as i64
                    )
                };
                let fd = a[0] as i32;
                if let Some(r) = pulse::write(fd, &iov, send).or_else(|| x11::write(fd, &iov, send))
                {
                    return Some(r);
                }
                let total = specialwrite::total(&iov);
                // A socket whose peer filters what arrives: what it lets in.
                let (iov, total, dropped) = match crate::sockfilter::any()
                    .then(|| crate::sockfilter::sending(a[0] as i32, None, &iovecs_bytes(&iov)))
                    .flatten()
                {
                    Some(keep) => (iovecs_part(&iov, 0, keep), keep, total - keep),
                    None => (iov, total, 0),
                };
                if total == 0 && dropped > 0 {
                    return Some(dropped as i64);
                }
                let special = specialwrite::Source::Host(&iov);
                let capped = |at: u64, n: u64| {
                    let part = iovecs_part(&iov, at, n);
                    // SAFETY: as for readv: a part of the same buffers.
                    host::ret(
                        unsafe { libc::writev(a[0] as i32, part.as_ptr(), part.len() as i32) }
                            as i64,
                    )
                };
                let r = match specialwrite::write(a[0] as i32, special, total)
                    .or_else(|| fdstate::capped_write(a[0] as i32, total, capped))
                {
                    Some(r) => r,
                    // SAFETY: as for readv.
                    None => host::ret(unsafe {
                        libc::writev(a[0] as i32, iov.as_ptr(), iov.len() as i32)
                    } as i64),
                };
                // What the filter dropped counts as sent.
                if r >= 0 && r as u64 == total { r + dropped as i64 } else { r }
            }
            Err(e) => fwe_abi::err(e),
        },
        // SAFETY: the host validates the guest buffer.
        n::PREAD64 => host::ret(unsafe {
            libc::pread(a[0] as i32, a[1] as *mut _, a[2] as usize, a[3] as libc::off_t)
        } as i64),
        n::PWRITE64 => {
            let special = specialwrite::Source::Guest(a[1]);
            match specialwrite::write(a[0] as i32, special, a[2]) {
                Some(r) => r,
                None => {
                    let fd = a[0] as i32;
                    // SAFETY: F_GETFL only queries the descriptor.
                    let append = unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_APPEND != 0;
                    if append && is_regular(fd) {
                        // Linux appends whatever the offset, leaving the
                        // file's own offset where it was.
                        // SAFETY: plain host calls; the host validates the
                        // guest buffer.
                        unsafe {
                            let at = libc::lseek(fd, 0, libc::SEEK_CUR);
                            let r = libc::write(fd, a[1] as *const _, a[2] as usize);
                            if at >= 0 {
                                libc::lseek(fd, at, libc::SEEK_SET);
                            }
                            host::ret(r as i64)
                        }
                    } else {
                        // SAFETY: the host validates the guest buffer.
                        host::ret(unsafe {
                            libc::pwrite(fd, a[1] as *const _, a[2] as usize, a[3] as libc::off_t)
                        } as i64)
                    }
                }
            }
        }
        n::PREADV => vectored_at(a[0] as i32, a[1], a[2], a[3] as i64, 0, false, false),
        n::PWRITEV => vectored_at(a[0] as i32, a[1], a[2], a[3] as i64, 0, true, false),
        n::PREADV2 => vectored_at(a[0] as i32, a[1], a[2], a[3] as i64, a[5], false, true),
        n::PWRITEV2 => vectored_at(a[0] as i32, a[1], a[2], a[3] as i64, a[5], true, true),
        n::SENDFILE => copy_between(a[1] as i32, a[2], a[0] as i32, 0, a[3], false),
        // Pipes wait for data or room: without the lock.
        n::SPLICE => splice::splice(a[0] as i32, a[1], a[2] as i32, a[3], a[4], a[5]),
        n::TEE => splice::tee(a[0] as i32, a[1] as i32, a[2], a[3]),
        n::VMSPLICE => splice::vmsplice(a[0] as i32, a[1], a[2], a[3]),
        n::COPY_FILE_RANGE => {
            match copy_range_checks(a[0] as i32, a[1], a[2] as i32, a[3], a[4], a[5]) {
                Ok(0) => 0,
                Ok(count) => copy_between(a[0] as i32, a[1], a[2] as i32, a[3], count, true),
                Err(e) => fwe_abi::err(e),
            }
        }
        n::IO_SUBMIT => aio::submit(a[0], a[1], a[2]),
        n::IO_GETEVENTS => aio::getevents(a[0], a[1] as i64, a[2] as i64, a[3], a[4]),
        n::IO_PGETEVENTS => aio::pgetevents(a),
        n::IO_CANCEL => aio::cancel(a[0], a[1], a[2]),
        // SAFETY: caller guarantees the pollfd array and timeout pointers.
        n::PPOLL => unsafe { signal::with_call_mask(a[3], || syscalls::ppoll(a[0], a[1], a[2])) },
        // The sixth argument points to `{ const sigset_t *ss; size_t len }`.
        n::PSELECT6 => {
            let mask = if a[5] == 0 {
                0
            } else {
                match uaccess::read::<[u64; 2]>(a[5]) {
                    Ok([ss, _]) => ss,
                    Err(e) => return Some(fwe_abi::err(e)),
                }
            };
            // SAFETY: caller guarantees the set, timeout and mask pointers.
            unsafe {
                signal::with_call_mask(mask, || syscalls::pselect6(a[0], [a[1], a[2], a[3]], a[4]))
            }
        }
        // SAFETY: caller guarantees the signal set pointer.
        n::RT_SIGSUSPEND => unsafe { signal::sigsuspend(a[0], a[1]) },
        n::FLOCK => syscalls::flock(a[0], a[1]),
        n::FCNTL if a[1] == fwe_abi::fcntl::F_SETLKW || a[1] == fwe_abi::fcntl::F_OFD_SETLKW => {
            syscalls::set_record_lock(a[0] as i32, a[1], a[2])
        }

        // Socket calls that can block run without the kernel lock, so a thread
        // waiting in accept/recv does not stall the threads meant to feed it.
        // Each runs as its socket's network namespace.
        n::CONNECT => netns::as_socket(a[0] as i32, || {
            match landlock::active().then(|| landlockops::check_connect(a[0] as i32, a[1], a[2])) {
                Some(Err(e)) => fwe_abi::err(e),
                // SAFETY: the backend's guarantee for the guest pointers.
                _ => unsafe { net::connect(a[0], a[1], a[2]) },
            }
        }),
        n::ACCEPT | n::ACCEPT4 => {
            let flags = if nr == n::ACCEPT4 { a[3] } else { 0 };
            // SAFETY: caller guarantees the out pointers.
            let r =
                netns::as_socket(a[0] as i32, || unsafe { net::accept4(a[0], a[1], a[2], flags) });
            let made = fdtable::made(nr, &a, r);
            if fdtable::over_limit(&made) {
                // A socket: nothing of fwe's to drop with it.
                // SAFETY: closing the descriptor just accepted.
                unsafe { libc::close(r as i32) };
                fwe_abi::err(fwe_abi::errno::EMFILE)
            } else {
                r
            }
        }
        // Datagrams to an abstract socket outside a Landlock domain that
        // scopes them are refused, as connecting is.
        n::SENDTO | n::SENDMSG | n::SENDMMSG
            if landlock::active()
                && let Err(e) = landlockops::check_send(nr, a[1], a[2], a[4], a[5]) =>
        {
            fwe_abi::err(e)
        }
        n::SENDMMSG
            if landlock::active()
                && let Some(k) = landlockops::sendable_messages(a[1], a[2])
                && k < a[2] =>
        {
            // The messages before the first refused one are sent.
            // SAFETY: caller guarantees the message vector.
            unsafe { net::sendmmsg(a[0], a[1], k, a[3]) }
        }
        // SAFETY: caller guarantees the buffer and sockaddr.
        n::SENDTO => netns::as_socket(a[0] as i32, || unsafe {
            net::sendto(a[0], a[1], a[2], a[3], a[4], a[5])
        }),
        // SAFETY: caller guarantees the buffer and out pointers.
        n::RECVFROM => netns::as_socket(a[0] as i32, || unsafe {
            net::recvfrom(a[0], a[1], a[2], a[3], a[4], a[5])
        }),
        // SAFETY: caller guarantees the msghdr.
        n::SENDMSG => netns::as_socket(a[0] as i32, || unsafe { net::sendmsg(a[0], a[1], a[2]) }),
        // SAFETY: caller guarantees the msghdr.
        n::RECVMSG => netns::as_socket(a[0] as i32, || unsafe { net::recvmsg(a[0], a[1], a[2]) }),
        n::SENDMMSG => netns::as_socket(a[0] as i32, || {
            // SAFETY: caller guarantees the message vector.
            unsafe { net::sendmmsg(a[0], a[1], a[2], a[3]) }
        }),
        n::RECVMMSG => netns::as_socket(a[0] as i32, || {
            // SAFETY: caller guarantees the message vector and timeout.
            unsafe { net::recvmmsg(a[0], a[1], a[2], a[3], a[4]) }
        }),
        _ => return None,
    })
}

#[cfg(test)]
mod exec_tests {
    use super::*;

    fn user() -> creds::Creds {
        let mut c = creds::Creds::default();
        assert_eq!(c.setresuid(1000, 1000, 1000), 0);
        c
    }

    /// An exec raises privilege (`AT_SECURE`) when it changes the effective
    /// ids from the real ones, or gives a caller other than root
    /// capabilities from the file; root running anything does not.
    #[test]
    fn privilege_raising_execs_are_secure() {
        let plain = ExecPrivs::default();
        let setuid = ExecPrivs { uid: Some(0), ..plain };
        let setgid = ExecPrivs { gid: Some(50), ..plain };
        let file = |effective| caps::FileCaps { permitted: 1 << 7, inheritable: 0, effective };
        let capped = ExecPrivs { caps: Some(file(true)), ..plain };
        let permitted_only = ExecPrivs { caps: Some(file(false)), ..plain };
        let secure = |mut c: creds::Creds, p| {
            let s = apply_exec_privs(&mut c, p);
            (s, AuxIds::of(&c, s))
        };
        assert!(!secure(creds::Creds::default(), plain).0);
        assert!(!secure(creds::Creds::default(), setuid).0);
        assert!(!secure(creds::Creds::default(), capped).0);
        assert!(!secure(user(), plain).0);
        let (s, ids) = secure(user(), setuid);
        assert!(s);
        assert_eq!((ids.uid, ids.euid, ids.gid, ids.egid), (1000, 0, 0, 0));
        assert!(secure(user(), setgid).0);
        assert!(secure(user(), capped).0);
        assert!(secure(user(), permitted_only).0);
    }

    /// An unsafe exec (under `no_new_privs`, or watched by a tracer
    /// without `CAP_SYS_PTRACE`) leaves no capability the caller did not
    /// hold; a set-user-ID root program run that way by root still makes
    /// it root with root's capabilities.
    #[test]
    fn an_unsafe_exec_gains_no_capability() {
        let file = caps::FileCaps { permitted: 1 << 7, inheritable: 0, effective: true };
        let limited = ExecPrivs { caps: Some(file), cap_limit: Some(0), ..ExecPrivs::default() };
        let mut c = user();
        apply_exec_privs(&mut c, limited);
        assert_eq!((c.caps.permitted, c.caps.effective), (0, 0));
        let mut root = creds::Creds::default();
        let held = root.caps.permitted;
        let setuid = ExecPrivs { uid: Some(0), cap_limit: Some(held), ..ExecPrivs::default() };
        apply_exec_privs(&mut root, setuid);
        assert_eq!((root.euid, root.caps.permitted), (0, held));
        // Untraced, the tracer's capability is not asked for.
        assert!(ptrace::tracer_capable());
    }

    /// A re-executed fwe's program starts with the auxiliary vector its
    /// exec state makes, the same as the in-place exec's.
    #[test]
    fn a_re_executed_program_is_told_its_credentials() {
        assert_eq!(AuxIds::at_start(None), Ok(AuxIds::default()));
        assert!(AuxIds::at_start(Some(b"garbage!")).is_err());
    }
}

#[cfg(test)]
mod script_tests {
    use super::script_interpreter;

    #[test]
    fn script_lines_are_read_as_linux_reads_them() {
        let v = |s: &str| s.as_bytes().to_vec();
        assert_eq!(script_interpreter(b"\x7fELF..."), Ok(None));
        assert_eq!(script_interpreter(b"#!/bin/sh\necho"), Ok(Some((v("/bin/sh"), None))));
        assert_eq!(
            script_interpreter(b"#! /usr/bin/env  python3 -u \nx"),
            Ok(Some((v("/usr/bin/env"), Some(v("python3 -u")))))
        );
        assert_eq!(script_interpreter(b"#!/bin/sh"), Ok(Some((v("/bin/sh"), None))));
        assert_eq!(
            script_interpreter(b"#!\t/bin/sh\t-e\n"),
            Ok(Some((v("/bin/sh"), Some(v("-e")))))
        );
        assert_eq!(script_interpreter(b"#!  \n"), Err(fwe_abi::errno::ENOEXEC));
    }
}

#[cfg(test)]
mod write_tests {
    use fwe_abi::nr as n;

    /// `pwritev` to a file opened to append appends, whatever the offset,
    /// as Linux's does, and leaves the file's position alone.
    #[test]
    fn a_vectored_write_at_an_offset_appends_to_a_file_opened_to_append() {
        let dir = std::env::temp_dir().join(format!("fwe-pwritev-{}", std::process::id()));
        std::fs::write(&dir, b"abc").unwrap();
        let path = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
        // SAFETY: plain host calls on a file of the test's own.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_APPEND) };
        assert!(fd >= 0);
        let data = *b"XY";
        let iov = libc::iovec { iov_base: data.as_ptr() as *mut _, iov_len: 2 };
        // SAFETY: the iovec and its buffer live across the call.
        let r = unsafe {
            super::blocking_call(n::PWRITEV, [fd as u64, &iov as *const _ as u64, 1, 0, 0, 0])
        };
        assert_eq!(r, Some(2));
        // SAFETY: plain host calls.
        unsafe {
            assert_eq!(libc::lseek(fd, 0, libc::SEEK_CUR), 0);
            libc::close(fd);
        }
        assert_eq!(std::fs::read(&dir).unwrap(), b"abcXY");
        let _ = std::fs::remove_file(&dir);
    }
}

#[cfg(test)]
mod iovec_tests {
    use super::{host_iovecs, iovecs_bytes, iovecs_part};

    /// Empty buffers can have any base, null among them, as Linux takes
    /// them, and a message of no buffers can name none.
    #[test]
    fn empty_buffers_may_be_null() {
        let mut data = *b"abcdef";
        let iov = [
            libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 },
            libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: 3 },
            libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 },
            libc::iovec { iov_base: data[3..].as_mut_ptr().cast(), iov_len: 3 },
        ];
        assert_eq!(iovecs_bytes(&iov), b"abcdef");
        assert_eq!(iovecs_bytes(&iovecs_part(&iov, 2, 3)), b"cde");
        // SAFETY: no iovecs are read for a count of 0.
        assert!(unsafe { host_iovecs(std::ptr::null(), 0) }.is_empty());
    }
}
