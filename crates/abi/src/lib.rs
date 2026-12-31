//! Linux arm64 userspace ABI definitions.
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this crate's documentation and comments are to be
//! interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only
//! when, they appear in all capitals, as shown here.
//!
//! Numbers and layouts here describe what Linux binaries expect. They are
//! independent of the host: translation to macOS happens in the kernel crate.
//!
//! [`nr`], [`errno`], [`syscall_name`] and [`errno_name`] are generated from
//! the Linux UAPI headers by `tools/gen-abi.py`, and [`cpuid`] from Linux's
//! arm64 sources by `tools/gen-cpuid.py`; everything else is
//! hand-written from the same headers.

#![no_std]

pub mod cpuid;
mod generated;

pub use generated::{SYSCALL_COUNT, errno, errno_name, nr, syscall_name};

/// Auxiliary vector entry types (`linux/auxvec.h`, `asm/auxvec.h`).
pub mod auxv {
    pub const AT_NULL: u64 = 0;
    pub const AT_IGNORE: u64 = 1;
    pub const AT_EXECFD: u64 = 2;
    pub const AT_PHDR: u64 = 3;
    pub const AT_PHENT: u64 = 4;
    pub const AT_PHNUM: u64 = 5;
    pub const AT_PAGESZ: u64 = 6;
    pub const AT_BASE: u64 = 7;
    pub const AT_FLAGS: u64 = 8;
    pub const AT_ENTRY: u64 = 9;
    pub const AT_NOTELF: u64 = 10;
    pub const AT_UID: u64 = 11;
    pub const AT_EUID: u64 = 12;
    pub const AT_GID: u64 = 13;
    pub const AT_EGID: u64 = 14;
    pub const AT_PLATFORM: u64 = 15;
    pub const AT_HWCAP: u64 = 16;
    pub const AT_CLKTCK: u64 = 17;
    pub const AT_SECURE: u64 = 23;
    pub const AT_BASE_PLATFORM: u64 = 24;
    pub const AT_RANDOM: u64 = 25;
    pub const AT_HWCAP2: u64 = 26;
    pub const AT_RSEQ_FEATURE_SIZE: u64 = 27;
    pub const AT_RSEQ_ALIGN: u64 = 28;
    pub const AT_HWCAP3: u64 = 29;
    pub const AT_HWCAP4: u64 = 30;
    pub const AT_EXECFN: u64 = 31;
    pub const AT_SYSINFO_EHDR: u64 = 33;
    pub const AT_MINSIGSTKSZ: u64 = 51;
}

/// `AT_HWCAP` bits (`arch/arm64/include/uapi/asm/hwcap.h`).
pub mod hwcap {
    pub const FP: u64 = 1 << 0;
    pub const ASIMD: u64 = 1 << 1;
    pub const EVTSTRM: u64 = 1 << 2;
    pub const AES: u64 = 1 << 3;
    pub const PMULL: u64 = 1 << 4;
    pub const SHA1: u64 = 1 << 5;
    pub const SHA2: u64 = 1 << 6;
    pub const CRC32: u64 = 1 << 7;
    pub const ATOMICS: u64 = 1 << 8;
    pub const FPHP: u64 = 1 << 9;
    pub const ASIMDHP: u64 = 1 << 10;
    pub const CPUID: u64 = 1 << 11;
    pub const ASIMDRDM: u64 = 1 << 12;
    pub const JSCVT: u64 = 1 << 13;
    pub const FCMA: u64 = 1 << 14;
    pub const LRCPC: u64 = 1 << 15;
    pub const DCPOP: u64 = 1 << 16;
    pub const SHA3: u64 = 1 << 17;
    pub const SM3: u64 = 1 << 18;
    pub const SM4: u64 = 1 << 19;
    pub const ASIMDDP: u64 = 1 << 20;
    pub const SHA512: u64 = 1 << 21;
    pub const SVE: u64 = 1 << 22;
    pub const ASIMDFHM: u64 = 1 << 23;
    pub const DIT: u64 = 1 << 24;
    pub const USCAT: u64 = 1 << 25;
    pub const ILRCPC: u64 = 1 << 26;
    pub const FLAGM: u64 = 1 << 27;
    pub const SSBS: u64 = 1 << 28;
    pub const SB: u64 = 1 << 29;
    pub const PACA: u64 = 1 << 30;
    pub const PACG: u64 = 1 << 31;
}

/// `AT_HWCAP2` bits (`arch/arm64/include/uapi/asm/hwcap.h`).
pub mod hwcap2 {
    pub const DCPODP: u64 = 1 << 0;
    pub const SVE2: u64 = 1 << 1;
    pub const SVEAES: u64 = 1 << 2;
    pub const SVEPMULL: u64 = 1 << 3;
    pub const SVEBITPERM: u64 = 1 << 4;
    pub const SVESHA3: u64 = 1 << 5;
    pub const SVESM4: u64 = 1 << 6;
    pub const FLAGM2: u64 = 1 << 7;
    pub const FRINT: u64 = 1 << 8;
    pub const SVEI8MM: u64 = 1 << 9;
    pub const SVEF32MM: u64 = 1 << 10;
    pub const SVEF64MM: u64 = 1 << 11;
    pub const SVEBF16: u64 = 1 << 12;
    pub const I8MM: u64 = 1 << 13;
    pub const BF16: u64 = 1 << 14;
    pub const DGH: u64 = 1 << 15;
    pub const RNG: u64 = 1 << 16;
    pub const BTI: u64 = 1 << 17;
    pub const MTE: u64 = 1 << 18;
    pub const ECV: u64 = 1 << 19;
    pub const AFP: u64 = 1 << 20;
    pub const RPRES: u64 = 1 << 21;
    pub const MTE3: u64 = 1 << 22;
    pub const SME: u64 = 1 << 23;
    pub const SME_I16I64: u64 = 1 << 24;
    pub const SME_F64F64: u64 = 1 << 25;
    pub const SME_I8I32: u64 = 1 << 26;
    pub const SME_F16F32: u64 = 1 << 27;
    pub const SME_B16F32: u64 = 1 << 28;
    pub const SME_F32F32: u64 = 1 << 29;
    pub const SME_FA64: u64 = 1 << 30;
    pub const WFXT: u64 = 1 << 31;
    pub const EBF16: u64 = 1 << 32;
    pub const SVE_EBF16: u64 = 1 << 33;
    pub const CSSC: u64 = 1 << 34;
    pub const RPRFM: u64 = 1 << 35;
    pub const SVE2P1: u64 = 1 << 36;
    pub const SME2: u64 = 1 << 37;
    pub const SME2P1: u64 = 1 << 38;
    pub const SME_I16I32: u64 = 1 << 39;
    pub const SME_BI32I32: u64 = 1 << 40;
    pub const SME_B16B16: u64 = 1 << 41;
    pub const SME_F16F16: u64 = 1 << 42;
    pub const MOPS: u64 = 1 << 43;
    pub const HBC: u64 = 1 << 44;
}

/// `PROCMAP_QUERY` (`linux/fs.h`): its argument and flags.
pub mod procmap {
    pub const VMA_READABLE: u64 = 0x01;
    pub const VMA_WRITABLE: u64 = 0x02;
    pub const VMA_EXECUTABLE: u64 = 0x04;
    pub const VMA_SHARED: u64 = 0x08;
    pub const COVERING_OR_NEXT_VMA: u64 = 0x10;
    pub const FILE_BACKED_VMA: u64 = 0x20;

    /// `struct procmap_query`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Query {
        pub size: u64,
        pub query_flags: u64,
        pub query_addr: u64,
        pub vma_start: u64,
        pub vma_end: u64,
        pub vma_flags: u64,
        pub vma_page_size: u64,
        pub vma_offset: u64,
        pub inode: u64,
        pub dev_major: u32,
        pub dev_minor: u32,
        pub vma_name_size: u32,
        pub build_id_size: u32,
        pub vma_name_addr: u64,
        pub build_id_addr: u64,
    }
}

/// `posix_fadvise` advice (`linux/fadvise.h`).
pub mod fadvise {
    pub const POSIX_FADV_NORMAL: u64 = 0;
    pub const POSIX_FADV_RANDOM: u64 = 1;
    pub const POSIX_FADV_SEQUENTIAL: u64 = 2;
    pub const POSIX_FADV_WILLNEED: u64 = 3;
    pub const POSIX_FADV_DONTNEED: u64 = 4;
    pub const POSIX_FADV_NOREUSE: u64 = 5;
}

/// Memory protection and mapping flags (`asm-generic/mman*.h`).
pub mod mman {
    /// `mlock2` and `mlockall` flags.
    pub const MLOCK_ONFAULT: u64 = 1;
    pub const MCL_CURRENT: u64 = 1;
    pub const MCL_FUTURE: u64 = 2;
    pub const MCL_ONFAULT: u64 = 4;
    pub const PROT_NONE: u64 = 0;
    pub const PROT_READ: u64 = 1;
    pub const PROT_WRITE: u64 = 2;
    pub const PROT_EXEC: u64 = 4;
    pub const PROT_SEM: u64 = 8;
    pub const PROT_BTI: u64 = 0x10;
    pub const PROT_MTE: u64 = 0x20;
    pub const PROT_GROWSDOWN: u64 = 0x0100_0000;
    pub const PROT_GROWSUP: u64 = 0x0200_0000;

    pub const MAP_SHARED: u64 = 0x01;
    pub const MAP_PRIVATE: u64 = 0x02;
    pub const MAP_SHARED_VALIDATE: u64 = 0x03;
    pub const MAP_TYPE: u64 = 0x0f;
    pub const MAP_FIXED: u64 = 0x10;
    pub const MAP_ANONYMOUS: u64 = 0x20;
    pub const MAP_GROWSDOWN: u64 = 0x0100;
    pub const MAP_DENYWRITE: u64 = 0x0800;
    pub const MAP_EXECUTABLE: u64 = 0x1000;
    pub const MAP_LOCKED: u64 = 0x2000;
    pub const MAP_NORESERVE: u64 = 0x4000;
    /// Where a `MAP_HUGETLB` mapping's page size (its log2) starts.
    pub const MAP_HUGE_SHIFT: u64 = 26;
    pub const MAP_POPULATE: u64 = 0x8000;
    pub const MAP_NONBLOCK: u64 = 0x10000;
    pub const MAP_STACK: u64 = 0x20000;
    pub const MAP_HUGETLB: u64 = 0x40000;
    pub const MAP_SYNC: u64 = 0x80000;
    pub const MAP_FIXED_NOREPLACE: u64 = 0x100000;

    pub const MREMAP_MAYMOVE: u64 = 1;
    pub const MREMAP_FIXED: u64 = 2;
    pub const MREMAP_DONTUNMAP: u64 = 4;

    pub const MADV_NORMAL: u64 = 0;
    pub const MADV_RANDOM: u64 = 1;
    pub const MADV_SEQUENTIAL: u64 = 2;
    pub const MADV_WILLNEED: u64 = 3;
    pub const MADV_DONTNEED: u64 = 4;
    pub const MADV_FREE: u64 = 8;
    pub const MADV_REMOVE: u64 = 9;
    pub const MADV_DONTFORK: u64 = 10;
    pub const MADV_DOFORK: u64 = 11;
    pub const MADV_DONTDUMP: u64 = 16;
    pub const MADV_DODUMP: u64 = 17;
    pub const MADV_WIPEONFORK: u64 = 18;
    pub const MADV_KEEPONFORK: u64 = 19;
    pub const MADV_DONTNEED_LOCKED: u64 = 24;
    pub const MADV_GUARD_INSTALL: u64 = 102;
    pub const MADV_GUARD_REMOVE: u64 = 103;
    pub const MADV_HWPOISON: u64 = 100;
    pub const MADV_SOFT_OFFLINE: u64 = 101;
}

/// `prctl` options.
pub mod prctl {
    /// `PR_SET_VMA` ("SVMA") and its one option.
    pub const PR_SET_VMA: u64 = 0x5356_4d41;
    pub const PR_SET_VMA_ANON_NAME: u64 = 0;
    pub const PR_SET_PDEATHSIG: u64 = 1;
    pub const PR_GET_PDEATHSIG: u64 = 2;
    pub const PR_GET_DUMPABLE: u64 = 3;
    pub const PR_SET_DUMPABLE: u64 = 4;
    /// Yama's `PR_SET_PTRACER` ("Yama"), and `PR_SET_PTRACER_ANY` as its
    /// argument.
    pub const PR_SET_PTRACER: u64 = 0x5961_6d61;
    pub const PR_SET_PTRACER_ANY: u64 = u64::MAX;
    pub const PR_SET_NAME: u64 = 15;
    pub const PR_GET_NAME: u64 = 16;
    pub const PR_GET_TIMERSLACK: u64 = 30;
    pub const PR_SET_THP_DISABLE: u64 = 41;
    pub const PR_GET_THP_DISABLE: u64 = 42;
    pub const PR_GET_SPECULATION_CTRL: u64 = 52;
    pub const PR_SET_SPECULATION_CTRL: u64 = 53;
    pub const PR_SPEC_STORE_BYPASS: u64 = 0;
    pub const PR_SPEC_INDIRECT_BRANCH: u64 = 1;
    pub const PR_SPEC_L1D_FLUSH: u64 = 2;
    pub const PR_SPEC_NOT_AFFECTED: i64 = 0;
    pub const PR_SET_TIMERSLACK: u64 = 29;
    pub const PR_GET_KEEPCAPS: u64 = 7;
    pub const PR_SET_KEEPCAPS: u64 = 8;
    pub const PR_GET_SECCOMP: u64 = 21;
    pub const PR_SET_SECCOMP: u64 = 22;
    pub const PR_CAPBSET_READ: u64 = 23;
    pub const PR_CAPBSET_DROP: u64 = 24;
    pub const PR_GET_SECUREBITS: u64 = 27;
    pub const PR_SET_SECUREBITS: u64 = 28;
    pub const PR_SET_CHILD_SUBREAPER: u64 = 36;
    pub const PR_GET_CHILD_SUBREAPER: u64 = 37;
    pub const PR_CAP_AMBIENT: u64 = 47;
    pub const PR_SET_NO_NEW_PRIVS: u64 = 38;
    pub const PR_GET_TID_ADDRESS: u64 = 40;
    pub const PR_GET_NO_NEW_PRIVS: u64 = 39;
    /// Reset pointer-authentication keys (arm64): which, a mask of
    /// `PR_PAC_AP*KEY`, or 0 for all.
    pub const PR_PAC_RESET_KEYS: u64 = 54;
    pub const PR_PAC_APIAKEY: u64 = 1 << 0;
    pub const PR_PAC_APIBKEY: u64 = 1 << 1;
    pub const PR_PAC_APDAKEY: u64 = 1 << 2;
    pub const PR_PAC_APDBKEY: u64 = 1 << 3;
    pub const PR_PAC_APGAKEY: u64 = 1 << 4;
    /// The highest capability number (`CAP_CHECKPOINT_RESTORE`).
    pub const CAP_LAST_CAP: u64 = 40;
    /// `TASK_COMM_LEN`: a thread name and its terminating NUL.
    pub const TASK_COMM_LEN: usize = 16;
}

/// DRM, the GPUs' devices (`uapi/drm/drm.h`, and the flags of
/// `drm/drm_ioctl.h` its table of core calls in `drm_ioctl.c` carries).
pub mod drm {
    /// The major number of DRM's nodes. A device's primary node's minor is
    /// its index, its render node's that plus [`RENDER_MINOR_BASE`].
    pub const MAJOR: u32 = 226;
    pub const RENDER_MINOR_BASE: u32 = 128;

    /// The ioctls' type, `'d'`.
    pub const IOCTL_TYPE: u64 = b'd' as u64;

    /// The core calls' numbers.
    pub const VERSION: u64 = 0x00;
    pub const GET_UNIQUE: u64 = 0x01;
    pub const GET_MAGIC: u64 = 0x02;
    pub const GET_CLIENT: u64 = 0x05;
    pub const GET_STATS: u64 = 0x06;
    pub const SET_VERSION: u64 = 0x07;
    pub const GEM_CLOSE: u64 = 0x09;
    pub const GEM_FLINK: u64 = 0x0a;
    pub const GEM_OPEN: u64 = 0x0b;
    pub const GET_CAP: u64 = 0x0c;
    pub const SET_CLIENT_CAP: u64 = 0x0d;
    pub const SET_UNIQUE: u64 = 0x10;
    pub const AUTH_MAGIC: u64 = 0x11;
    pub const BLOCK: u64 = 0x12;
    pub const UNBLOCK: u64 = 0x13;
    pub const SET_MASTER: u64 = 0x1e;
    pub const DROP_MASTER: u64 = 0x1f;
    pub const ADD_DRAW: u64 = 0x27;
    pub const RM_DRAW: u64 = 0x28;
    pub const FINISH: u64 = 0x2c;
    pub const PRIME_HANDLE_TO_FD: u64 = 0x2d;
    pub const PRIME_FD_TO_HANDLE: u64 = 0x2e;
    pub const WAIT_VBLANK: u64 = 0x3a;
    pub const CRTC_GET_SEQUENCE: u64 = 0x3b;
    pub const CRTC_QUEUE_SEQUENCE: u64 = 0x3c;
    pub const UPDATE_DRAW: u64 = 0x3f;
    /// The drivers' own calls: `DRM_COMMAND_BASE` to `DRM_COMMAND_END`.
    pub const COMMAND_BASE: u64 = 0x40;
    pub const COMMAND_END: u64 = 0xa0;
    /// The modesetting calls, `DRM_IOCTL_MODE_GETRESOURCES` to
    /// `DRM_IOCTL_MODE_DESTROYPROPBLOB`, and those numbered after the sync
    /// objects'.
    pub const MODE_GETRESOURCES: u64 = 0xa0;
    pub const MODE_SETCRTC: u64 = 0xa2;
    pub const MODE_CURSOR: u64 = 0xa3;
    pub const MODE_SETGAMMA: u64 = 0xa5;
    pub const MODE_ATTACHMODE: u64 = 0xa8;
    pub const MODE_DETACHMODE: u64 = 0xa9;
    pub const MODE_SETPROPERTY: u64 = 0xab;
    pub const MODE_PAGE_FLIP: u64 = 0xb0;
    pub const MODE_DIRTYFB: u64 = 0xb1;
    pub const MODE_CREATE_DUMB: u64 = 0xb2;
    pub const MODE_MAP_DUMB: u64 = 0xb3;
    pub const MODE_DESTROY_DUMB: u64 = 0xb4;
    pub const MODE_SETPLANE: u64 = 0xb7;
    pub const MODE_OBJ_SETPROPERTY: u64 = 0xba;
    pub const MODE_CURSOR2: u64 = 0xbb;
    pub const MODE_ATOMIC: u64 = 0xbc;
    pub const MODE_DESTROYPROPBLOB: u64 = 0xbe;
    pub const SYNCOBJ_CREATE: u64 = 0xbf;
    pub const SYNCOBJ_SIGNAL: u64 = 0xc5;
    pub const MODE_CREATE_LEASE: u64 = 0xc6;
    pub const MODE_REVOKE_LEASE: u64 = 0xc9;
    pub const SYNCOBJ_TIMELINE_WAIT: u64 = 0xca;
    pub const SYNCOBJ_TIMELINE_SIGNAL: u64 = 0xcd;
    pub const MODE_GETFB2: u64 = 0xce;
    pub const SYNCOBJ_EVENTFD: u64 = 0xcf;
    pub const MODE_CLOSEFB: u64 = 0xd0;
    pub const SET_CLIENT_NAME: u64 = 0xd1;
    pub const GEM_CHANGE_HANDLE: u64 = 0xd2;

    /// The flags of a core call: who it is for.
    pub const AUTH: u8 = 0x1;
    pub const MASTER: u8 = 0x2;
    pub const ROOT_ONLY: u8 = 0x4;
    pub const RENDER_ALLOW: u8 = 0x20;

    /// Capabilities (`DRM_CAP_*`).
    pub const CAP_PRIME: u64 = 0x5;
    /// `DRM_PRIME_CAP_IMPORT`, `DRM_PRIME_CAP_EXPORT`.
    pub const PRIME_CAP_IMPORT: u64 = 0x1;
    pub const PRIME_CAP_EXPORT: u64 = 0x2;
    /// `DRM_CLOEXEC` and `DRM_RDWR`: the flags of a PRIME export (`O_CLOEXEC`,
    /// `O_RDWR`).
    pub const CLOEXEC: u32 = 0o2000000;
    pub const RDWR: u32 = 0o2;
    pub const CAP_TIMESTAMP_MONOTONIC: u64 = 0x6;
    pub const CAP_SYNCOBJ: u64 = 0x13;
    pub const CAP_SYNCOBJ_TIMELINE: u64 = 0x14;

    /// The longest name `DRM_IOCTL_SET_CLIENT_NAME` takes.
    pub const CLIENT_NAME_MAX_LEN: u64 = 64;
    /// `struct drm_stats`'s size: a count and 15 (value, type) pairs.
    pub const STATS_SIZE: usize = 8 + 15 * 16;
}

/// `preadv2`/`pwritev2` flags (`RWF_*`).
pub mod rwf {
    pub const HIPRI: u64 = 0x01;
    pub const DSYNC: u64 = 0x02;
    pub const SYNC: u64 = 0x04;
    pub const NOWAIT: u64 = 0x08;
    pub const APPEND: u64 = 0x10;
    /// Not at the end, for a descriptor opened to append (Linux 6.9).
    pub const NOAPPEND: u64 = 0x20;
}

/// File status flags (`asm-generic/fcntl.h`, arm64 overrides).
pub mod fcntl {
    pub const O_ACCMODE: u64 = 0o3;
    pub const O_RDONLY: u64 = 0o0;
    pub const O_WRONLY: u64 = 0o1;
    pub const O_RDWR: u64 = 0o2;
    pub const O_CREAT: u64 = 0o100;
    pub const O_EXCL: u64 = 0o200;
    pub const O_NOCTTY: u64 = 0o400;
    pub const O_TRUNC: u64 = 0o1000;
    pub const O_APPEND: u64 = 0o2000;
    pub const O_NONBLOCK: u64 = 0o4000;
    pub const O_DSYNC: u64 = 0o10000;
    pub const O_ASYNC: u64 = 0o20000;
    // arm64 moves these four relative to asm-generic.
    pub const O_DIRECTORY: u64 = 0o40000;
    pub const O_NOFOLLOW: u64 = 0o100000;
    pub const O_DIRECT: u64 = 0o200000;
    pub const O_LARGEFILE: u64 = 0o400000;
    pub const O_NOATIME: u64 = 0o1000000;
    pub const O_CLOEXEC: u64 = 0o2000000;
    pub const O_SYNC: u64 = 0o4010000;
    pub const O_PATH: u64 = 0o10000000;
    pub const O_TMPFILE: u64 = 0o20040000;

    pub const F_DUPFD: u64 = 0;
    pub const F_GETFD: u64 = 1;
    pub const F_SETFD: u64 = 2;
    pub const F_GETFL: u64 = 3;
    pub const F_SETFL: u64 = 4;
    pub const F_GETLK: u64 = 5;
    pub const F_SETLK: u64 = 6;
    pub const F_SETLKW: u64 = 7;
    pub const F_OFD_GETLK: u64 = 36;
    pub const F_OFD_SETLK: u64 = 37;
    pub const F_OFD_SETLKW: u64 = 38;
    pub const F_SETOWN: u64 = 8;
    pub const F_GETOWN: u64 = 9;
    pub const F_SETSIG: u64 = 10;
    pub const F_GETSIG: u64 = 11;
    /// dnotify: `F_NOTIFY` and the events it asks for.
    pub const F_NOTIFY: u64 = 1026;
    pub const DN_ACCESS: u64 = 0x1;
    pub const DN_MODIFY: u64 = 0x2;
    pub const DN_CREATE: u64 = 0x4;
    pub const DN_DELETE: u64 = 0x8;
    pub const DN_RENAME: u64 = 0x10;
    pub const DN_ATTRIB: u64 = 0x20;
    pub const DN_MULTISHOT: u64 = 0x8000_0000;
    pub const F_SETOWN_EX: u64 = 15;
    pub const F_GETOWN_EX: u64 = 16;
    pub const F_SETLEASE: u64 = 1024;
    pub const F_GETLEASE: u64 = 1025;
    pub const F_DUPFD_CLOEXEC: u64 = 1030;
    /// Whether the descriptor's open made the file (Linux 6.12).
    pub const F_CREATED_QUERY: u64 = 1028;
    pub const F_SETPIPE_SZ: u64 = 1031;
    pub const F_GETPIPE_SZ: u64 = 1032;
    pub const F_ADD_SEALS: u64 = 1033;
    /// `struct f_owner_ex` types.
    pub const F_OWNER_TID: i32 = 0;
    pub const F_OWNER_PID: i32 = 1;
    pub const F_OWNER_PGRP: i32 = 2;
    pub const F_GET_SEALS: u64 = 1034;

    /// File seals (`F_ADD_SEALS`).
    pub const F_SEAL_SEAL: u32 = 0x1;
    pub const F_SEAL_SHRINK: u32 = 0x2;
    pub const F_SEAL_GROW: u32 = 0x4;
    pub const F_SEAL_WRITE: u32 = 0x8;
    pub const F_SEAL_FUTURE_WRITE: u32 = 0x10;
    pub const F_SEAL_EXEC: u32 = 0x20;

    /// `struct flock` lock types.
    pub const F_RDLCK: i16 = 0;
    pub const F_WRLCK: i16 = 1;
    pub const F_UNLCK: i16 = 2;

    /// `flock` operations.
    pub const LOCK_SH: u64 = 1;
    pub const LOCK_EX: u64 = 2;
    pub const LOCK_NB: u64 = 4;
    pub const LOCK_UN: u64 = 8;

    pub const FD_CLOEXEC: u64 = 1;
    /// `close_range`'s flags: the table is unshared first; the descriptors
    /// are marked close-on-exec instead of closed.
    pub const CLOSE_RANGE_UNSHARE: u64 = 2;
    pub const CLOSE_RANGE_CLOEXEC: u64 = 4;

    pub const AT_FDCWD: i64 = -100;
    pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    pub const AT_REMOVEDIR: u64 = 0x200;
    /// `faccessat2`: check with the effective ids (the same bit as
    /// `AT_REMOVEDIR`, which is `unlinkat`'s).
    pub const AT_EACCESS: u64 = 0x200;
    pub const AT_SYMLINK_FOLLOW: u64 = 0x400;
    pub const AT_NO_AUTOMOUNT: u64 = 0x800;
    pub const AT_EMPTY_PATH: u64 = 0x1000;

    /// `faccessat` mode bits.
    pub const F_OK: u64 = 0;
    pub const X_OK: u64 = 1;
    pub const W_OK: u64 = 2;
    pub const R_OK: u64 = 4;

    /// `lseek` whence values.
    pub const SEEK_SET: u64 = 0;
    pub const SEEK_CUR: u64 = 1;
    pub const SEEK_END: u64 = 2;
}

/// File type and mode bits (`st_mode`, `S_IF*`).
pub mod stat {
    pub const S_IFMT: u32 = 0o170000;
    pub const S_IFSOCK: u32 = 0o140000;
    pub const S_IFLNK: u32 = 0o120000;
    pub const S_IFREG: u32 = 0o100000;
    pub const S_IFBLK: u32 = 0o060000;
    pub const S_IFDIR: u32 = 0o040000;
    pub const S_IFCHR: u32 = 0o020000;
    pub const S_IFIFO: u32 = 0o010000;

    /// `d_type` values for `getdents64` and the high nibble of `st_mode`.
    pub const DT_UNKNOWN: u8 = 0;
    pub const DT_FIFO: u8 = 1;
    pub const DT_CHR: u8 = 2;
    pub const DT_DIR: u8 = 4;
    pub const DT_BLK: u8 = 6;
    pub const DT_REG: u8 = 8;
    pub const DT_LNK: u8 = 10;
    pub const DT_SOCK: u8 = 12;
}

/// `statx` field-mask bits (`linux/stat.h`).
pub mod statx_mask {
    pub const STATX_TYPE: u32 = 0x0001;
    pub const STATX_MODE: u32 = 0x0002;
    pub const STATX_NLINK: u32 = 0x0004;
    pub const STATX_UID: u32 = 0x0008;
    pub const STATX_GID: u32 = 0x0010;
    pub const STATX_ATIME: u32 = 0x0020;
    pub const STATX_MTIME: u32 = 0x0040;
    pub const STATX_CTIME: u32 = 0x0080;
    pub const STATX_INO: u32 = 0x0100;
    pub const STATX_SIZE: u32 = 0x0200;
    pub const STATX_BLOCKS: u32 = 0x0400;
    pub const STATX_BASIC_STATS: u32 = 0x07ff;
    pub const STATX_BTIME: u32 = 0x0800;
    pub const STATX_MNT_ID: u32 = 0x1000;
    pub const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
}

/// Clock identifiers (`linux/time.h`).
pub mod clock {
    pub const CLOCK_REALTIME: u64 = 0;
    pub const CLOCK_MONOTONIC: u64 = 1;
    pub const CLOCK_PROCESS_CPUTIME_ID: u64 = 2;
    pub const CLOCK_THREAD_CPUTIME_ID: u64 = 3;
    pub const CLOCK_MONOTONIC_RAW: u64 = 4;
    pub const CLOCK_REALTIME_COARSE: u64 = 5;
    pub const CLOCK_MONOTONIC_COARSE: u64 = 6;
    pub const CLOCK_BOOTTIME: u64 = 7;
    pub const CLOCK_REALTIME_ALARM: u64 = 8;
    pub const CLOCK_BOOTTIME_ALARM: u64 = 9;
    pub const CLOCK_TAI: u64 = 11;
}

/// Signal numbers (`asm-generic/signal.h`).
pub mod signal {
    pub const SIGHUP: u64 = 1;
    pub const SIGINT: u64 = 2;
    pub const SIGQUIT: u64 = 3;
    pub const SIGILL: u64 = 4;
    pub const SIGTRAP: u64 = 5;
    pub const SIGABRT: u64 = 6;
    pub const SIGBUS: u64 = 7;
    pub const SIGFPE: u64 = 8;
    pub const SIGKILL: u64 = 9;
    pub const SIGUSR1: u64 = 10;
    pub const SIGSEGV: u64 = 11;
    pub const SIGUSR2: u64 = 12;
    pub const SIGPIPE: u64 = 13;
    pub const SIGALRM: u64 = 14;
    pub const SIGTERM: u64 = 15;
    pub const SIGSTKFLT: u64 = 16;
    pub const SIGCHLD: u64 = 17;
    pub const SIGCONT: u64 = 18;
    pub const SIGSTOP: u64 = 19;
    pub const SIGTSTP: u64 = 20;
    pub const SIGTTIN: u64 = 21;
    pub const SIGTTOU: u64 = 22;
    pub const SIGURG: u64 = 23;
    pub const SIGXCPU: u64 = 24;
    pub const SIGXFSZ: u64 = 25;
    pub const SIGVTALRM: u64 = 26;
    pub const SIGPROF: u64 = 27;
    pub const SIGWINCH: u64 = 28;
    pub const SIGIO: u64 = 29;
    pub const SIGPWR: u64 = 30;
    pub const SIGSYS: u64 = 31;
    pub const SIGRTMIN: u64 = 32;
    pub const NSIG: u64 = 64;

    pub const SIG_BLOCK: u64 = 0;
    pub const SIG_UNBLOCK: u64 = 1;
    pub const SIG_SETMASK: u64 = 2;

    /// Size of the kernel `sigset_t` on arm64.
    pub const SIGSET_SIZE: u64 = 8;

    /// Minimum signal stack size reported via `AT_MINSIGSTKSZ` (no SVE/SME).
    pub const MINSIGSTKSZ: u64 = 5120;

    /// Handler sentinels.
    pub const SIG_DFL: u64 = 0;
    pub const SIG_IGN: u64 = 1;

    /// `sa_flags` bits (`asm-generic/signal.h`).
    pub const SA_NOCLDSTOP: u64 = 1;
    pub const SA_NOCLDWAIT: u64 = 2;
    pub const SA_SIGINFO: u64 = 4;
    pub const SA_RESTORER: u64 = 0x0400_0000;
    pub const SA_ONSTACK: u64 = 0x0800_0000;
    pub const SA_RESTART: u64 = 0x1000_0000;
    pub const SA_NODEFER: u64 = 0x4000_0000;
    pub const SA_RESETHAND: u64 = 0x8000_0000;

    /// `ss_flags` bits.
    pub const SS_ONSTACK: i32 = 1;
    pub const SS_DISABLE: i32 = 2;
    /// The alternate stack is disabled while a handler runs on it.
    pub const SS_AUTODISARM: i32 = i32::MIN;

    /// `si_code` values shared across signals.
    pub const SI_USER: i32 = 0;
    pub const SI_KERNEL: i32 = 0x80;
    /// A fault's `si_code`: `SIGSEGV`'s address not mapped, or mapped
    /// without the access; `SIGBUS`'s misaligned address, address past
    /// the object, or poisoned memory; `SIGTRAP`'s breakpoint; `SIGILL`'s
    /// unknown instruction.
    pub const SEGV_MAPERR: i32 = 1;
    pub const SEGV_ACCERR: i32 = 2;
    pub const BUS_ADRALN: i32 = 1;
    pub const BUS_ADRERR: i32 = 2;
    pub const BUS_MCEERR_AR: i32 = 4;
    pub const TRAP_BRKPT: i32 = 1;
    pub const ILL_ILLOPC: i32 = 1;
    pub const SI_QUEUE: i32 = -1;
    pub const SI_TIMER: i32 = -2;
    pub const SI_MESGQ: i32 = -3;
    pub const SI_ASYNCIO: i32 = -4;
    pub const SI_TKILL: i32 = -6;

    /// Magic and size of the `fpsimd_context` record in a signal frame's
    /// `__reserved` area.
    pub const FPSIMD_MAGIC: u32 = 0x4650_8001;
    pub const FPSIMD_CONTEXT_SIZE: u32 = 528;
    /// Magic and size of the `esr_context` record: a fault's syndrome
    /// (whether it was a read or a write, what kind of fault).
    pub const ESR_MAGIC: u32 = 0x4553_5201;
    pub const ESR_CONTEXT_SIZE: u32 = 16;

    /// What a signal does when its handler is `SIG_DFL`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Default {
        Terminate,
        Ignore,
        Stop,
        Continue,
    }

    pub fn default_action(sig: u64) -> Default {
        match sig {
            SIGCHLD | SIGURG | SIGWINCH => Default::Ignore,
            SIGCONT => Default::Continue,
            SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU => Default::Stop,
            _ => Default::Terminate,
        }
    }
}

/// Terminal ioctls (`asm-generic/ioctls.h`).
pub mod ioctl {
    /// `PROCMAP_QUERY` on a `/proc/<pid>/maps` descriptor
    /// (`_IOWR('f', 17, struct procmap_query)`).
    pub const PROCMAP_QUERY: u64 = 0xc068_6611;
    pub const TCGETS: u64 = 0x5401;
    /// The old `struct termio` form of `TCGETS`.
    pub const TCGETA: u64 = 0x5405;
    pub const TCSETS: u64 = 0x5402;
    pub const TCSETSW: u64 = 0x5403;
    pub const TCSETSF: u64 = 0x5404;
    /// `tcdrain` (a non-zero argument) or `tcsendbreak` (zero).
    pub const TCSBRK: u64 = 0x5409;
    /// `tcflow`: output or input stopped or restarted.
    pub const TCXONC: u64 = 0x540a;
    /// `tcflush`: queued input or output thrown away.
    pub const TCFLSH: u64 = 0x540b;
    /// POSIX's `tcsendbreak` (its argument in tenths of a second).
    pub const TCSBRKP: u64 = 0x5425;
    pub const TIOCGPGRP: u64 = 0x540f;
    pub const TIOCSPGRP: u64 = 0x5410;
    pub const TIOCGWINSZ: u64 = 0x5413;
    pub const TIOCSWINSZ: u64 = 0x5414;
    pub const TIOCSCTTY: u64 = 0x540e;
    pub const TIOCNOTTY: u64 = 0x5422;
    pub const TIOCGPTN: u64 = 0x8004_5430;
    pub const TIOCSPTLCK: u64 = 0x4004_5431;
    pub const FIONREAD: u64 = 0x541b;
    pub const FIONBIO: u64 = 0x5421;
    pub const FIOCLEX: u64 = 0x5451;
    pub const FIONCLEX: u64 = 0x5450;
    pub const FIOASYNC: u64 = 0x5452;
    /// The requests Landlock's `LANDLOCK_ACCESS_FS_IOCTL_DEV` leaves to
    /// any holder of a device's descriptor (`is_masked_device_ioctl`):
    /// the descriptor's own flags and the file system's requests.
    pub const FIOQSIZE: u64 = 0x5460;
    pub const FIFREEZE: u64 = 0xc004_5877;
    pub const FITHAW: u64 = 0xc004_5878;
    pub const FS_IOC_FIEMAP: u64 = 0xc020_660b;
    pub const FIGETBSZ: u64 = 2;
    pub const FICLONE: u64 = 0x4004_9409;
    pub const FICLONERANGE: u64 = 0x4020_940d;
    pub const FIDEDUPERANGE: u64 = 0xc018_9436;
    pub const FS_IOC_GETFSUUID: u64 = 0x8011_1500;
    pub const FS_IOC_GETFSSYSFSPATH: u64 = 0x8081_1501;
    /// A file's inode flags, and as XFS's extended flags (`struct fsxattr`).
    pub const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
    pub const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
    pub const FS_IOC_FSGETXATTR: u64 = 0x801c_581f;
    pub const FS_IOC_FSSETXATTR: u64 = 0x401c_5820;
    /// Network interface requests on a socket (`struct ifreq`).
    pub const SIOCGIFNAME: u64 = 0x8910;
    pub const SIOCGIFCONF: u64 = 0x8912;
    pub const SIOCGIFFLAGS: u64 = 0x8913;
    pub const SIOCSIFFLAGS: u64 = 0x8914;
    pub const SIOCGIFADDR: u64 = 0x8915;
    pub const SIOCGIFNETMASK: u64 = 0x891b;
    pub const SIOCGIFMTU: u64 = 0x8921;
    pub const SIOCSIFMTU: u64 = 0x8922;
    pub const SIOCGIFINDEX: u64 = 0x8933;
    /// Whether a TCP socket's reading is at its urgent mark.
    pub const SIOCATMARK: u64 = 0x8905;
    /// `IFF_*` interface flags.
    pub const IFF_UP: u16 = 0x1;
    pub const IFF_LOOPBACK: u16 = 0x8;
    pub const IFF_RUNNING: u16 = 0x40;

    /// Block device requests (`linux/fs.h`).
    pub const BLKROSET: u64 = 0x125d;
    pub const BLKROGET: u64 = 0x125e;
    pub const BLKRRPART: u64 = 0x125f;
    pub const BLKGETSIZE: u64 = 0x1260;
    pub const BLKFLSBUF: u64 = 0x1261;
    pub const BLKRASET: u64 = 0x1262;
    pub const BLKRAGET: u64 = 0x1263;
    pub const BLKFRASET: u64 = 0x1264;
    pub const BLKFRAGET: u64 = 0x1265;
    pub const BLKSECTGET: u64 = 0x1267;
    pub const BLKSSZGET: u64 = 0x1268;
    pub const BLKBSZGET: u64 = 0x8008_1270;
    pub const BLKBSZSET: u64 = 0x4008_1271;
    pub const BLKGETSIZE64: u64 = 0x8008_1272;
    pub const BLKDISCARD: u64 = 0x1277;
    pub const BLKIOMIN: u64 = 0x1278;
    pub const BLKIOOPT: u64 = 0x1279;
    pub const BLKALIGNOFF: u64 = 0x127a;
    pub const BLKPBSZGET: u64 = 0x127b;
    pub const BLKDISCARDZEROES: u64 = 0x127c;
    pub const BLKSECDISCARD: u64 = 0x127d;
    pub const BLKROTATIONAL: u64 = 0x127e;
    pub const BLKZEROOUT: u64 = 0x127f;
    pub const BLKGETDISKSEQ: u64 = 0x8008_1280;
}

/// inotify (`linux/inotify.h`).
pub mod inotify {
    pub const IN_ACCESS: u32 = 0x0000_0001;
    pub const IN_MODIFY: u32 = 0x0000_0002;
    pub const IN_ATTRIB: u32 = 0x0000_0004;
    pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
    pub const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
    pub const IN_OPEN: u32 = 0x0000_0020;
    pub const IN_MOVED_FROM: u32 = 0x0000_0040;
    pub const IN_MOVED_TO: u32 = 0x0000_0080;
    pub const IN_CREATE: u32 = 0x0000_0100;
    pub const IN_DELETE: u32 = 0x0000_0200;
    pub const IN_DELETE_SELF: u32 = 0x0000_0400;
    pub const IN_MOVE_SELF: u32 = 0x0000_0800;
    pub const IN_ALL_EVENTS: u32 = 0x0000_0fff;
    pub const IN_UNMOUNT: u32 = 0x0000_2000;
    pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
    pub const IN_IGNORED: u32 = 0x0000_8000;
    pub const IN_ONLYDIR: u32 = 0x0100_0000;
    pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
    pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
    pub const IN_MASK_CREATE: u32 = 0x1000_0000;
    pub const IN_MASK_ADD: u32 = 0x2000_0000;
    pub const IN_ISDIR: u32 = 0x4000_0000;
    pub const IN_ONESHOT: u32 = 0x8000_0000;
    /// `inotify_init1`'s flags: `O_NONBLOCK` and `O_CLOEXEC`.
    pub const IN_NONBLOCK: u64 = 0o4000;
    pub const IN_CLOEXEC: u64 = 0o2000000;
    /// `struct inotify_event` without its name: `wd`, `mask`, `cookie`,
    /// `len`.
    pub const EVENT_SIZE: usize = 16;
    /// The defaults of `fs.inotify.*`.
    pub const MAX_QUEUED_EVENTS: i64 = 16384;
    pub const MAX_USER_INSTANCES: i64 = 128;
    pub const MAX_USER_WATCHES: i64 = 8192;
}

/// Keys and keyrings (`linux/keyctl.h`): `add_key`, `request_key` and
/// `keyctl`.
pub mod keyctl {
    /// The special keyrings a key id can name.
    pub const KEY_SPEC_THREAD_KEYRING: i32 = -1;
    pub const KEY_SPEC_PROCESS_KEYRING: i32 = -2;
    pub const KEY_SPEC_SESSION_KEYRING: i32 = -3;
    pub const KEY_SPEC_USER_KEYRING: i32 = -4;
    pub const KEY_SPEC_USER_SESSION_KEYRING: i32 = -5;
    pub const KEY_SPEC_GROUP_KEYRING: i32 = -6;
    pub const KEY_SPEC_REQKEY_AUTH_KEY: i32 = -7;
    pub const KEY_SPEC_REQUESTOR_KEYRING: i32 = -8;

    /// `KEYCTL_SET_REQKEY_KEYRING`'s keyrings.
    pub const KEY_REQKEY_DEFL_NO_CHANGE: i32 = -1;
    pub const KEY_REQKEY_DEFL_DEFAULT: i32 = 0;
    pub const KEY_REQKEY_DEFL_THREAD_KEYRING: i32 = 1;
    pub const KEY_REQKEY_DEFL_PROCESS_KEYRING: i32 = 2;
    pub const KEY_REQKEY_DEFL_SESSION_KEYRING: i32 = 3;
    pub const KEY_REQKEY_DEFL_USER_KEYRING: i32 = 4;
    pub const KEY_REQKEY_DEFL_USER_SESSION_KEYRING: i32 = 5;
    pub const KEY_REQKEY_DEFL_GROUP_KEYRING: i32 = 6;
    pub const KEY_REQKEY_DEFL_REQUESTOR_KEYRING: i32 = 7;

    /// The operations.
    pub const KEYCTL_GET_KEYRING_ID: u64 = 0;
    pub const KEYCTL_JOIN_SESSION_KEYRING: u64 = 1;
    pub const KEYCTL_UPDATE: u64 = 2;
    pub const KEYCTL_REVOKE: u64 = 3;
    pub const KEYCTL_CHOWN: u64 = 4;
    pub const KEYCTL_SETPERM: u64 = 5;
    pub const KEYCTL_DESCRIBE: u64 = 6;
    pub const KEYCTL_CLEAR: u64 = 7;
    pub const KEYCTL_LINK: u64 = 8;
    pub const KEYCTL_UNLINK: u64 = 9;
    pub const KEYCTL_SEARCH: u64 = 10;
    pub const KEYCTL_READ: u64 = 11;
    pub const KEYCTL_INSTANTIATE: u64 = 12;
    pub const KEYCTL_NEGATE: u64 = 13;
    pub const KEYCTL_SET_REQKEY_KEYRING: u64 = 14;
    pub const KEYCTL_SET_TIMEOUT: u64 = 15;
    pub const KEYCTL_ASSUME_AUTHORITY: u64 = 16;
    pub const KEYCTL_GET_SECURITY: u64 = 17;
    pub const KEYCTL_SESSION_TO_PARENT: u64 = 18;
    pub const KEYCTL_REJECT: u64 = 19;
    pub const KEYCTL_INSTANTIATE_IOV: u64 = 20;
    pub const KEYCTL_INVALIDATE: u64 = 21;
    pub const KEYCTL_GET_PERSISTENT: u64 = 22;
    pub const KEYCTL_DH_COMPUTE: u64 = 23;
    pub const KEYCTL_PKEY_QUERY: u64 = 24;
    pub const KEYCTL_PKEY_ENCRYPT: u64 = 25;
    pub const KEYCTL_PKEY_DECRYPT: u64 = 26;
    pub const KEYCTL_PKEY_SIGN: u64 = 27;
    pub const KEYCTL_PKEY_VERIFY: u64 = 28;
    pub const KEYCTL_RESTRICT_KEYRING: u64 = 29;
    pub const KEYCTL_MOVE: u64 = 30;
    pub const KEYCTL_CAPABILITIES: u64 = 31;
    pub const KEYCTL_WATCH_KEY: u64 = 32;

    /// `KEYCTL_MOVE`'s flag.
    pub const KEYCTL_MOVE_EXCL: u64 = 1;

    /// Permission bits: possessor, user, group and other, a byte each.
    pub const KEY_VIEW: u32 = 0x01;
    pub const KEY_READ: u32 = 0x02;
    pub const KEY_WRITE: u32 = 0x04;
    pub const KEY_SEARCH: u32 = 0x08;
    pub const KEY_LINK: u32 = 0x10;
    pub const KEY_SETATTR: u32 = 0x20;
    pub const KEY_ALL: u32 = 0x3f;
    pub const KEY_POS_SHIFT: u32 = 24;
    pub const KEY_USR_SHIFT: u32 = 16;
    pub const KEY_GRP_SHIFT: u32 = 8;

    /// `KEYCTL_CAPABILITIES`' bits.
    pub const KEYCTL_CAPS0_CAPABILITIES: u8 = 0x01;
    pub const KEYCTL_CAPS0_PERSISTENT_KEYRINGS: u8 = 0x02;
    pub const KEYCTL_CAPS0_DIFFIE_HELLMAN: u8 = 0x04;
    pub const KEYCTL_CAPS0_PUBLIC_KEY: u8 = 0x08;
    pub const KEYCTL_CAPS0_BIG_KEY: u8 = 0x10;
    pub const KEYCTL_CAPS0_INVALIDATE: u8 = 0x20;
    pub const KEYCTL_CAPS0_RESTRICT_KEYRING: u8 = 0x40;
    pub const KEYCTL_CAPS0_MOVE: u8 = 0x80;
    pub const KEYCTL_CAPS1_NS_KEYRING_NAME: u8 = 0x01;
    pub const KEYCTL_CAPS1_NS_KEY_TAG: u8 = 0x02;
}

/// The new mount API (`linux/mount.h`): `fsopen`, `fsconfig`, `fsmount`,
/// `fspick`, `open_tree`, `move_mount`, `mount_setattr`, `statmount` and
/// `listmount`.
pub mod mount_api {
    pub const FSOPEN_CLOEXEC: u64 = 1;
    pub const FSPICK_CLOEXEC: u64 = 1;
    pub const FSPICK_SYMLINK_NOFOLLOW: u64 = 2;
    pub const FSPICK_NO_AUTOMOUNT: u64 = 4;
    pub const FSPICK_EMPTY_PATH: u64 = 8;
    pub const FSCONFIG_SET_FLAG: u64 = 0;
    pub const FSCONFIG_SET_STRING: u64 = 1;
    pub const FSCONFIG_SET_BINARY: u64 = 2;
    pub const FSCONFIG_SET_PATH: u64 = 3;
    pub const FSCONFIG_SET_PATH_EMPTY: u64 = 4;
    pub const FSCONFIG_SET_FD: u64 = 5;
    pub const FSCONFIG_CMD_CREATE: u64 = 6;
    pub const FSCONFIG_CMD_RECONFIGURE: u64 = 7;
    pub const FSCONFIG_CMD_CREATE_EXCL: u64 = 8;
    pub const FSMOUNT_CLOEXEC: u64 = 1;
    pub const MOUNT_ATTR_RDONLY: u64 = 0x1;
    pub const MOUNT_ATTR_NOSUID: u64 = 0x2;
    pub const MOUNT_ATTR_NODEV: u64 = 0x4;
    pub const MOUNT_ATTR_NOEXEC: u64 = 0x8;
    pub const MOUNT_ATTR__ATIME: u64 = 0x70;
    pub const MOUNT_ATTR_RELATIME: u64 = 0x0;
    pub const MOUNT_ATTR_NOATIME: u64 = 0x10;
    pub const MOUNT_ATTR_STRICTATIME: u64 = 0x20;
    pub const MOUNT_ATTR_NODIRATIME: u64 = 0x80;
    pub const MOUNT_ATTR_IDMAP: u64 = 0x10_0000;
    pub const MOUNT_ATTR_NOSYMFOLLOW: u64 = 0x20_0000;
    pub const OPEN_TREE_CLONE: u64 = 1;
    pub const OPEN_TREE_CLOEXEC: u64 = 0o2000000;
    pub const AT_RECURSIVE: u64 = 0x8000;
    pub const MOVE_MOUNT_F_SYMLINKS: u64 = 0x1;
    pub const MOVE_MOUNT_F_AUTOMOUNTS: u64 = 0x2;
    pub const MOVE_MOUNT_F_EMPTY_PATH: u64 = 0x4;
    pub const MOVE_MOUNT_T_SYMLINKS: u64 = 0x10;
    pub const MOVE_MOUNT_T_AUTOMOUNTS: u64 = 0x20;
    pub const MOVE_MOUNT_T_EMPTY_PATH: u64 = 0x40;
    pub const MOVE_MOUNT_SET_GROUP: u64 = 0x100;
    pub const MOVE_MOUNT_BENEATH: u64 = 0x200;
    pub const MOVE_MOUNT__MASK: u64 = 0x377;
    /// `struct mount_attr`: `attr_set`, `attr_clr`, `propagation`,
    /// `userns_fd` (32 bytes).
    pub const MOUNT_ATTR_SIZE_VER0: u64 = 32;
    pub const STATMOUNT_SB_BASIC: u64 = 0x1;
    pub const STATMOUNT_MNT_BASIC: u64 = 0x2;
    pub const STATMOUNT_PROPAGATE_FROM: u64 = 0x4;
    pub const STATMOUNT_MNT_ROOT: u64 = 0x8;
    pub const STATMOUNT_MNT_POINT: u64 = 0x10;
    pub const STATMOUNT_FS_TYPE: u64 = 0x20;
    pub const STATMOUNT_MNT_NS_ID: u64 = 0x40;
    pub const STATMOUNT_MNT_OPTS: u64 = 0x80;
    /// `struct statmount` without its strings.
    pub const STATMOUNT_SIZE: usize = 512;
    /// `struct mnt_id_req`: `size`, `spare`, `mnt_id`, `param`, then
    /// (version 1) `mnt_ns_id`.
    pub const MNT_ID_REQ_SIZE_VER0: u32 = 24;
    pub const MNT_ID_REQ_SIZE_VER1: u32 = 32;
    pub const LSMT_ROOT: u64 = u64::MAX;
}

/// POSIX message queues (`linux/mqueue.h`, `asm-generic/siginfo.h`).
pub mod mqueue {
    /// Priorities run below this.
    pub const MQ_PRIO_MAX: u64 = 32768;
    /// `struct mq_attr`: `mq_flags`, `mq_maxmsg`, `mq_msgsize`,
    /// `mq_curmsgs` and four reserved `long`s.
    pub const ATTR_SIZE: usize = 64;
    /// `sigev_notify`.
    pub const SIGEV_SIGNAL: i32 = 0;
    pub const SIGEV_NONE: i32 = 1;
    pub const SIGEV_THREAD: i32 = 2;
    /// With `SIGEV_SIGNAL`: the signal goes to the thread `sigev_tid`
    /// (POSIX timers).
    pub const SIGEV_THREAD_ID: i32 = 4;
    /// `struct sigevent`: `sigev_value` (8 bytes), `sigev_signo`,
    /// `sigev_notify`, then the union (64 bytes in all).
    pub const SIGEVENT_SIZE: usize = 64;
    /// A `SIGEV_THREAD` notification's cookie, sent to a netlink socket;
    /// its last byte says why.
    pub const NOTIFY_COOKIE_LEN: usize = 32;
    pub const NOTIFY_WOKENUP: u8 = 1;
    pub const NOTIFY_REMOVED: u8 = 2;
    /// The limits a queue's attributes have (`HARD_MSGMAX`,
    /// `HARD_MSGSIZEMAX`, `MIN_MSGMAX`, `MIN_MSGSIZEMAX`) and the IPC
    /// namespace's defaults (`fs.mqueue.*`).
    pub const HARD_MSGMAX: i64 = 65536;
    pub const HARD_MSGSIZEMAX: i64 = 16 * 1024 * 1024;
    pub const MIN_MSGMAX: i64 = 1;
    pub const MIN_MSGSIZEMAX: i64 = 128;
    pub const DFLT_QUEUESMAX: i64 = 256;
    pub const DFLT_MSG: i64 = 10;
    pub const DFLT_MSGMAX: i64 = 10;
    pub const DFLT_MSGSIZE: i64 = 8192;
    pub const DFLT_MSGSIZEMAX: i64 = 8192;
}

/// Scheduling policies and `struct sched_attr` (`linux/sched.h`,
/// `linux/sched/types.h`).
pub mod sched {
    pub const SCHED_OTHER: u32 = 0;
    pub const SCHED_FIFO: u32 = 1;
    pub const SCHED_RR: u32 = 2;
    pub const SCHED_BATCH: u32 = 3;
    pub const SCHED_IDLE: u32 = 5;
    pub const SCHED_DEADLINE: u32 = 6;
    /// Or'd into a policy: a child starts as an ordinary process.
    pub const SCHED_RESET_ON_FORK: u32 = 0x4000_0000;

    /// `sched_attr.sched_flags`.
    pub const SCHED_FLAG_RESET_ON_FORK: u64 = 0x01;
    pub const SCHED_FLAG_KEEP_POLICY: u64 = 0x08;
    pub const SCHED_FLAG_KEEP_PARAMS: u64 = 0x10;
    pub const SCHED_FLAG_UTIL_CLAMP_MIN: u64 = 0x20;
    pub const SCHED_FLAG_UTIL_CLAMP_MAX: u64 = 0x40;
    pub const SCHED_FLAG_ALL: u64 = 0x7f;

    /// The highest real-time priority.
    pub const MAX_RT_PRIO: u32 = 99;

    /// `struct sched_attr`'s sizes (without and with the utilisation
    /// clamps) and fields: `size`, `sched_policy` (u32 at 0 and 4),
    /// `sched_flags` (u64 at 8), `sched_nice`, `sched_priority` (i32 and
    /// u32 at 16 and 20), `sched_runtime`, `sched_deadline`, `sched_period`
    /// (u64 at 24, 32, 40), `sched_util_min`, `sched_util_max` (u32 at 48
    /// and 52).
    pub const ATTR_SIZE_VER0: usize = 48;
    pub const ATTR_SIZE_VER1: usize = 56;
}

/// Loop devices (`linux/loop.h`): the requests on a loop device and on
/// `/dev/loop-control`, the flags, and the layouts of `struct loop_info`
/// (`OLD_*`), `struct loop_info64` (`INFO64_*`) and `struct loop_config`.
pub mod loopdev {
    pub const LOOP_SET_FD: u64 = 0x4c00;
    pub const LOOP_CLR_FD: u64 = 0x4c01;
    pub const LOOP_SET_STATUS: u64 = 0x4c02;
    pub const LOOP_GET_STATUS: u64 = 0x4c03;
    pub const LOOP_SET_STATUS64: u64 = 0x4c04;
    pub const LOOP_GET_STATUS64: u64 = 0x4c05;
    pub const LOOP_CHANGE_FD: u64 = 0x4c06;
    pub const LOOP_SET_CAPACITY: u64 = 0x4c07;
    pub const LOOP_SET_DIRECT_IO: u64 = 0x4c08;
    pub const LOOP_SET_BLOCK_SIZE: u64 = 0x4c09;
    pub const LOOP_CONFIGURE: u64 = 0x4c0a;
    pub const LOOP_CTL_ADD: u64 = 0x4c80;
    pub const LOOP_CTL_REMOVE: u64 = 0x4c81;
    pub const LOOP_CTL_GET_FREE: u64 = 0x4c82;

    pub const LO_FLAGS_READ_ONLY: u32 = 0x1;
    pub const LO_FLAGS_AUTOCLEAR: u32 = 0x4;
    pub const LO_FLAGS_PARTSCAN: u32 = 0x8;
    pub const LO_FLAGS_DIRECT_IO: u32 = 0x10;

    /// The name and key fields' sizes.
    pub const LO_NAME_SIZE: usize = 64;
    pub const LO_KEY_SIZE: usize = 32;

    /// `struct loop_info`: `int lo_number`, `__kernel_old_dev_t lo_device`
    /// (32 bits), `unsigned long lo_inode`, `__kernel_old_dev_t
    /// lo_rdevice`, `int lo_offset`, `int lo_encrypt_type`, `int
    /// lo_encrypt_key_size`, `int lo_flags`, `char lo_name[64]`, the key,
    /// `unsigned long lo_init[2]` and four reserved bytes.
    pub const OLD_SIZE: usize = 160;
    pub const OLD_NUMBER: usize = 0;
    pub const OLD_DEVICE: usize = 4;
    pub const OLD_INODE: usize = 8;
    pub const OLD_RDEVICE: usize = 16;
    pub const OLD_OFFSET: usize = 20;
    pub const OLD_ENCRYPT_TYPE: usize = 24;
    pub const OLD_ENCRYPT_KEY_SIZE: usize = 28;
    pub const OLD_FLAGS: usize = 32;
    pub const OLD_NAME: usize = 36;

    /// `struct loop_info64`: `__u64 lo_device, lo_inode, lo_rdevice,
    /// lo_offset, lo_sizelimit`, `__u32 lo_number, lo_encrypt_type,
    /// lo_encrypt_key_size, lo_flags`, `__u8 lo_file_name[64],
    /// lo_crypt_name[64], lo_encrypt_key[32]`, `__u64 lo_init[2]`.
    pub const INFO64_SIZE: usize = 232;
    pub const INFO64_DEVICE: usize = 0;
    pub const INFO64_INODE: usize = 8;
    pub const INFO64_RDEVICE: usize = 16;
    pub const INFO64_OFFSET: usize = 24;
    pub const INFO64_SIZELIMIT: usize = 32;
    pub const INFO64_NUMBER: usize = 40;
    pub const INFO64_ENCRYPT_TYPE: usize = 44;
    pub const INFO64_ENCRYPT_KEY_SIZE: usize = 48;
    pub const INFO64_FLAGS: usize = 52;
    pub const INFO64_FILE_NAME: usize = 56;
    pub const INFO64_CRYPT_NAME: usize = 120;

    /// `struct loop_config`: `__u32 fd, block_size`, the `loop_info64`,
    /// and eight reserved `__u64`.
    pub const CONFIG_SIZE: usize = 304;
    pub const CONFIG_INFO: usize = 8;
}

/// `struct termios` fields (Linux asm-generic, arm64). The guest layout is
/// `c_iflag, c_oflag, c_cflag, c_lflag` (4 × u32), `c_line` (u8), then
/// `c_cc[NCCS]`; baud is encoded in `c_cflag`. `crates/kernel/src/term.rs`
/// translates to the host `termios` on macOS and passes through on Linux.
pub mod term {
    /// Byte size of the Linux `struct termios` (16 + 1 + 19).
    pub const TERMIOS_SIZE: usize = 36;
    /// Number of control characters.
    pub const NCCS: usize = 19;

    // `tcflow`'s actions (`TCXONC`'s argument).
    pub const TCOOFF: u64 = 0;
    pub const TCOON: u64 = 1;
    pub const TCIOFF: u64 = 2;
    pub const TCION: u64 = 3;
    // `tcflush`'s queues (`TCFLSH`'s argument).
    pub const TCIFLUSH: u64 = 0;
    pub const TCOFLUSH: u64 = 1;
    pub const TCIOFLUSH: u64 = 2;

    // c_iflag
    pub const IGNBRK: u32 = 0x0001;
    pub const BRKINT: u32 = 0x0002;
    pub const IGNPAR: u32 = 0x0004;
    pub const PARMRK: u32 = 0x0008;
    pub const INPCK: u32 = 0x0010;
    pub const ISTRIP: u32 = 0x0020;
    pub const INLCR: u32 = 0x0040;
    pub const IGNCR: u32 = 0x0080;
    pub const ICRNL: u32 = 0x0100;
    pub const IXON: u32 = 0x0400;
    pub const IXANY: u32 = 0x0800;
    pub const IXOFF: u32 = 0x1000;
    pub const IMAXBEL: u32 = 0x2000;
    pub const IUTF8: u32 = 0x4000;

    // c_oflag
    pub const OPOST: u32 = 0x0001;
    pub const ONLCR: u32 = 0x0004;
    pub const OCRNL: u32 = 0x0008;
    pub const ONOCR: u32 = 0x0010;
    pub const ONLRET: u32 = 0x0020;
    pub const OFILL: u32 = 0x0040;
    pub const OFDEL: u32 = 0x0080;

    // c_cflag
    pub const CSIZE: u32 = 0x0030;
    pub const CS5: u32 = 0x0000;
    pub const CS6: u32 = 0x0010;
    pub const CS7: u32 = 0x0020;
    pub const CS8: u32 = 0x0030;
    pub const CSTOPB: u32 = 0x0040;
    pub const CREAD: u32 = 0x0080;
    pub const PARENB: u32 = 0x0100;
    pub const PARODD: u32 = 0x0200;
    pub const HUPCL: u32 = 0x0400;
    pub const CLOCAL: u32 = 0x0800;
    /// `B38400`, the fixed baud reported on macOS.
    pub const B38400: u32 = 0x000f;

    // c_lflag
    pub const ISIG: u32 = 0x0001;
    pub const ICANON: u32 = 0x0002;
    pub const ECHO: u32 = 0x0008;
    pub const ECHOE: u32 = 0x0010;
    pub const ECHOK: u32 = 0x0020;
    pub const ECHONL: u32 = 0x0040;
    pub const NOFLSH: u32 = 0x0080;
    pub const TOSTOP: u32 = 0x0100;
    pub const ECHOCTL: u32 = 0x0200;
    pub const ECHOPRT: u32 = 0x0400;
    pub const ECHOKE: u32 = 0x0800;
    pub const FLUSHO: u32 = 0x1000;
    pub const PENDIN: u32 = 0x4000;
    pub const IEXTEN: u32 = 0x8000;
    pub const EXTPROC: u32 = 0x10000;

    // c_cc indices (Linux).
    pub const VINTR: usize = 0;
    pub const VQUIT: usize = 1;
    pub const VERASE: usize = 2;
    pub const VKILL: usize = 3;
    pub const VEOF: usize = 4;
    pub const VTIME: usize = 5;
    pub const VMIN: usize = 6;
    pub const VSTART: usize = 8;
    pub const VSTOP: usize = 9;
    pub const VSUSP: usize = 10;
    pub const VEOL: usize = 11;
    pub const VREPRINT: usize = 12;
    pub const VDISCARD: usize = 13;
    pub const VWERASE: usize = 14;
    pub const VLNEXT: usize = 15;
    pub const VEOL2: usize = 16;
}

/// Linux security modules' ids (`include/uapi/linux/lsm.h`).
pub mod lsm {
    pub const LSM_ID_CAPABILITY: u64 = 100;
    pub const LSM_ID_YAMA: u64 = 105;
    pub const LSM_ID_LANDLOCK: u64 = 110;
}

/// `getpriority`/`setpriority`'s `which`.
pub mod prio {
    pub const PROCESS: u64 = 0;
    pub const PGRP: u64 = 1;
    pub const USER: u64 = 2;
}

/// Resource limits (`asm-generic/resource.h`).
pub mod resource {
    pub const RLIMIT_CPU: u64 = 0;
    pub const RLIMIT_FSIZE: u64 = 1;
    pub const RLIMIT_DATA: u64 = 2;
    pub const RLIMIT_STACK: u64 = 3;
    pub const RLIMIT_CORE: u64 = 4;
    pub const RLIMIT_RSS: u64 = 5;
    pub const RLIMIT_NPROC: u64 = 6;
    pub const RLIMIT_NOFILE: u64 = 7;
    pub const RLIMIT_MEMLOCK: u64 = 8;
    pub const RLIMIT_AS: u64 = 9;
    pub const RLIMIT_LOCKS: u64 = 10;
    pub const RLIMIT_SIGPENDING: u64 = 11;
    pub const RLIMIT_MSGQUEUE: u64 = 12;
    pub const RLIMIT_NICE: u64 = 13;
    pub const RLIMIT_RTPRIO: u64 = 14;
    pub const RLIMIT_RTTIME: u64 = 15;
    pub const RLIM_NLIMITS: u64 = 16;
    pub const RLIM_INFINITY: u64 = u64::MAX;
}

/// Futex operations (`linux/futex.h`).
pub mod futex {
    pub const FUTEX_WAIT: u64 = 0;
    pub const FUTEX_WAKE: u64 = 1;
    pub const FUTEX_REQUEUE: u64 = 3;
    pub const FUTEX_CMP_REQUEUE: u64 = 4;
    pub const FUTEX_WAKE_OP: u64 = 5;
    /// The priority-inheritance futexes: a lock whose word holds its
    /// owner's thread id.
    pub const FUTEX_LOCK_PI: u64 = 6;
    pub const FUTEX_UNLOCK_PI: u64 = 7;
    pub const FUTEX_TRYLOCK_PI: u64 = 8;
    pub const FUTEX_WAIT_BITSET: u64 = 9;
    pub const FUTEX_WAKE_BITSET: u64 = 10;
    pub const FUTEX_WAIT_REQUEUE_PI: u64 = 11;
    pub const FUTEX_CMP_REQUEUE_PI: u64 = 12;
    pub const FUTEX_LOCK_PI2: u64 = 13;
    pub const FUTEX_PRIVATE_FLAG: u64 = 128;
    pub const FUTEX_CLOCK_REALTIME: u64 = 256;
    pub const FUTEX_CMD_MASK: u64 = !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    /// A futex word's bits for robust lists: waiters are blocked on it,
    /// its owner ended holding it, and the owner's thread id.
    pub const FUTEX_WAITERS: u32 = 0x8000_0000;
    pub const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
    pub const FUTEX_TID_MASK: u32 = 0x3fff_ffff;
    /// The most entries of a robust list released as a thread ends.
    pub const ROBUST_LIST_LIMIT: usize = 2048;
    /// `FUTEX_WAKE_OP`'s encoded operation: the operation (bits 28-30,
    /// with `FUTEX_OP_OPARG_SHIFT` at bit 31 making its argument a shift),
    /// the comparison (bits 24-27), and the operation's and comparison's
    /// 12-bit signed arguments (bits 12-23, 0-11).
    pub const FUTEX_OP_SET: u32 = 0;
    pub const FUTEX_OP_ADD: u32 = 1;
    pub const FUTEX_OP_OR: u32 = 2;
    pub const FUTEX_OP_ANDN: u32 = 3;
    pub const FUTEX_OP_XOR: u32 = 4;
    pub const FUTEX_OP_OPARG_SHIFT: u32 = 8;
    pub const FUTEX_OP_CMP_EQ: u32 = 0;
    pub const FUTEX_OP_CMP_NE: u32 = 1;
    pub const FUTEX_OP_CMP_LT: u32 = 2;
    pub const FUTEX_OP_CMP_LE: u32 = 3;
    pub const FUTEX_OP_CMP_GT: u32 = 4;
    pub const FUTEX_OP_CMP_GE: u32 = 5;
}

/// `wait4`/`waitid` options (`linux/wait.h`).
pub mod wait {
    pub const WNOHANG: u64 = 1;
    pub const WUNTRACED: u64 = 2;
    pub const WCONTINUED: u64 = 8;
    /// Which children `wait4` and `waitid` consider (`__WNOTHREAD`,
    /// `__WALL`, `__WCLONE`).
    pub const WNOTHREAD: u64 = 0x2000_0000;
    pub const WALL: u64 = 0x4000_0000;
    pub const WCLONE: u64 = 0x8000_0000;
    /// `waitid` options.
    pub const WSTOPPED: u64 = 2;
    pub const WEXITED: u64 = 4;
    pub const WNOWAIT: u64 = 0x0100_0000;
    /// `waitid` id types.
    pub const P_ALL: u64 = 0;
    pub const P_PID: u64 = 1;
    pub const P_PGID: u64 = 2;
    pub const P_PIDFD: u64 = 3;
    /// `si_code` values for `SIGCHLD`.
    pub const CLD_EXITED: i32 = 1;
    pub const CLD_KILLED: i32 = 2;
    pub const CLD_DUMPED: i32 = 3;
    pub const CLD_STOPPED: i32 = 5;
    pub const CLD_CONTINUED: i32 = 6;
}

/// Process descriptors (`linux/pidfd.h`, `linux/pidfs.h`).
/// NT synchronization objects (`/dev/ntsync`, `include/uapi/linux/ntsync.h`).
pub mod ntsync {
    /// The most objects one wait names (the alert besides).
    pub const NTSYNC_MAX_WAIT_COUNT: u32 = 64;
    /// A wait's timeout is on `CLOCK_REALTIME` (else `CLOCK_MONOTONIC`).
    pub const NTSYNC_WAIT_REALTIME: u32 = 1;
    /// The requests' type (`'N'`).
    pub const NTSYNC_IOC_TYPE: u32 = 0x4e;
    /// The device's requests: an object made, each returning its
    /// descriptor; a wait for any of them, or for all.
    pub const NTSYNC_IOC_CREATE_SEM: u32 = 0x4008_4e80;
    pub const NTSYNC_IOC_WAIT_ANY: u32 = 0xc028_4e82;
    pub const NTSYNC_IOC_WAIT_ALL: u32 = 0xc028_4e83;
    pub const NTSYNC_IOC_CREATE_MUTEX: u32 = 0x4008_4e84;
    pub const NTSYNC_IOC_CREATE_EVENT: u32 = 0x4008_4e87;
    /// An object's requests.
    pub const NTSYNC_IOC_SEM_RELEASE: u32 = 0xc004_4e81;
    pub const NTSYNC_IOC_MUTEX_UNLOCK: u32 = 0xc008_4e85;
    pub const NTSYNC_IOC_MUTEX_KILL: u32 = 0x4004_4e86;
    pub const NTSYNC_IOC_EVENT_SET: u32 = 0x8004_4e88;
    pub const NTSYNC_IOC_EVENT_RESET: u32 = 0x8004_4e89;
    pub const NTSYNC_IOC_EVENT_PULSE: u32 = 0x8004_4e8a;
    pub const NTSYNC_IOC_SEM_READ: u32 = 0x8008_4e8b;
    pub const NTSYNC_IOC_MUTEX_READ: u32 = 0x8008_4e8c;
    pub const NTSYNC_IOC_EVENT_READ: u32 = 0x8008_4e8d;
    /// `struct ntsync_wait_args`'s size: `timeout`, `objs` (8 bytes each),
    /// `count`, `index`, `flags`, `owner`, `alert`, `pad` (4 each).
    pub const WAIT_ARGS: usize = 40;
}

pub mod pidfd {
    /// `pidfd_open` flags: `O_NONBLOCK` and `O_EXCL`.
    pub const PIDFD_NONBLOCK: u64 = 0o4000;
    pub const PIDFD_THREAD: u64 = 0o200;
    /// `pidfd_send_signal` flags: whom the signal is for.
    pub const PIDFD_SIGNAL_THREAD: u64 = 1;
    pub const PIDFD_SIGNAL_THREAD_GROUP: u64 = 2;
    pub const PIDFD_SIGNAL_PROCESS_GROUP: u64 = 4;
    /// The `ioctl` requests' type (`PIDFS_IOCTL_MAGIC`) and numbers.
    pub const PIDFS_IOCTL_MAGIC: u64 = 0xff;
    pub const PIDFD_GET_CGROUP_NAMESPACE: u64 = 1;
    pub const PIDFD_GET_TIME_FOR_CHILDREN_NAMESPACE: u64 = 10;
    pub const PIDFD_GET_INFO: u64 = 11;
    /// `struct pidfd_info`'s `mask` bits.
    pub const PIDFD_INFO_PID: u64 = 1;
    pub const PIDFD_INFO_CREDS: u64 = 2;
    pub const PIDFD_INFO_CGROUPID: u64 = 4;
    pub const PIDFD_INFO_EXIT: u64 = 8;
    /// `struct pidfd_info`'s first size, and the size of the one fwe fills.
    pub const PIDFD_INFO_SIZE_VER0: u64 = 64;
    pub const PIDFD_INFO_SIZE_VER1: u64 = 72;
}

/// `getrusage` targets and `setitimer` timers.
pub mod resource_usage {
    pub const RUSAGE_SELF: i64 = 0;
    pub const RUSAGE_CHILDREN: i64 = -1;
    pub const RUSAGE_THREAD: i64 = 1;
    /// Size of `struct rusage` on 64-bit Linux.
    pub const RUSAGE_SIZE: usize = 144;
    pub const ITIMER_REAL: u64 = 0;
    pub const ITIMER_VIRTUAL: u64 = 1;
    pub const ITIMER_PROF: u64 = 2;
}

/// `clone` flags (`linux/sched.h`); the low byte is the exit signal.
pub mod clone {
    pub const CSIGNAL: u64 = 0x0000_00ff;
    pub const CLONE_VM: u64 = 0x0000_0100;
    pub const CLONE_FS: u64 = 0x0000_0200;
    pub const CLONE_FILES: u64 = 0x0000_0400;
    pub const CLONE_SIGHAND: u64 = 0x0000_0800;
    pub const CLONE_PIDFD: u64 = 0x0000_1000;
    pub const CLONE_PTRACE: u64 = 0x0000_2000;
    pub const CLONE_VFORK: u64 = 0x0000_4000;
    pub const CLONE_PARENT: u64 = 0x0000_8000;
    pub const CLONE_THREAD: u64 = 0x0001_0000;
    pub const CLONE_NEWNS: u64 = 0x0002_0000;
    pub const CLONE_SYSVSEM: u64 = 0x0004_0000;
    pub const CLONE_SETTLS: u64 = 0x0008_0000;
    pub const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
    pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
    pub const CLONE_DETACHED: u64 = 0x0040_0000;
    pub const CLONE_UNTRACED: u64 = 0x0080_0000;
    pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;
    pub const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
    pub const CLONE_NEWUTS: u64 = 0x0400_0000;
    pub const CLONE_NEWIPC: u64 = 0x0800_0000;
    pub const CLONE_NEWUSER: u64 = 0x1000_0000;
    pub const CLONE_NEWPID: u64 = 0x2000_0000;
    pub const CLONE_NEWNET: u64 = 0x4000_0000;
    pub const CLONE_IO: u64 = 0x8000_0000;
    /// `unshare` and `setns` only.
    pub const CLONE_NEWTIME: u64 = 0x0000_0080;
    /// Every namespace a `clone` or `unshare` can make.
    pub const CLONE_NEW_ANY: u64 = CLONE_NEWNS
        | CLONE_NEWCGROUP
        | CLONE_NEWUTS
        | CLONE_NEWIPC
        | CLONE_NEWUSER
        | CLONE_NEWPID
        | CLONE_NEWNET;
    pub const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
    pub const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;
    /// The size of the first `struct clone_args` (`CLONE_ARGS_SIZE_VER0`).
    pub const CLONE_ARGS_SIZE_VER0: u64 = 64;
    /// The size of `struct clone_args` with every field this ABI knows,
    /// through `cgroup` (`CLONE_ARGS_SIZE_VER2`).
    pub const CLONE_ARGS_SIZE_VER2: u64 = 88;
}

/// `epoll` control ops, flags and event bits (`linux/eventpoll.h`).
pub mod epoll {
    /// `epoll_create1` flag; the value of `O_CLOEXEC`.
    pub const EPOLL_CLOEXEC: u64 = 0o2000000;

    pub const EPOLL_CTL_ADD: u64 = 1;
    pub const EPOLL_CTL_DEL: u64 = 2;
    pub const EPOLL_CTL_MOD: u64 = 3;

    pub const EPOLLIN: u32 = 0x001;
    pub const EPOLLPRI: u32 = 0x002;
    pub const EPOLLOUT: u32 = 0x004;
    pub const EPOLLERR: u32 = 0x008;
    pub const EPOLLHUP: u32 = 0x010;
    pub const EPOLLRDNORM: u32 = 0x040;
    pub const EPOLLRDBAND: u32 = 0x080;
    pub const EPOLLWRNORM: u32 = 0x100;
    pub const EPOLLWRBAND: u32 = 0x200;
    pub const EPOLLMSG: u32 = 0x400;
    pub const EPOLLRDHUP: u32 = 0x2000;
    pub const EPOLLEXCLUSIVE: u32 = 1 << 28;
    pub const EPOLLWAKEUP: u32 = 1 << 29;
    pub const EPOLLONESHOT: u32 = 1 << 30;
    pub const EPOLLET: u32 = 1 << 31;
}

/// Socket constants (Linux `sys/socket.h`, arm64 values). These are the
/// guest-facing numbers; `crates/kernel/src/net.rs` maps them to host values on
/// macOS and passes them through on Linux.
pub mod socket {
    // Address families.
    pub const AF_UNIX: u64 = 1;
    pub const AF_INET: u64 = 2;
    pub const AF_INET6: u64 = 10;

    // Socket types, and the flags Linux packs into the `type` argument.
    pub const SOCK_STREAM: u64 = 1;
    pub const SOCK_DGRAM: u64 = 2;
    pub const SOCK_RAW: u64 = 3;
    pub const SOCK_SEQPACKET: u64 = 5;
    pub const SOCK_TYPE_MASK: u64 = 0xf;
    /// `O_NONBLOCK`.
    pub const SOCK_NONBLOCK: u64 = 0o4000;
    /// `O_CLOEXEC`.
    pub const SOCK_CLOEXEC: u64 = 0o2000000;

    pub const SOL_SOCKET: u64 = 1;

    // `SOL_SOCKET` options.
    pub const SO_REUSEADDR: u64 = 2;
    pub const SO_TYPE: u64 = 3;
    pub const SO_ERROR: u64 = 4;
    pub const SO_DONTROUTE: u64 = 5;
    pub const SO_BROADCAST: u64 = 6;
    pub const SO_SNDBUF: u64 = 7;
    pub const SO_RCVBUF: u64 = 8;
    pub const SO_KEEPALIVE: u64 = 9;
    pub const SO_OOBINLINE: u64 = 10;
    pub const SO_PRIORITY: u64 = 12;
    pub const SO_LINGER: u64 = 13;
    pub const SO_PASSCRED: u64 = 16;
    pub const SO_PEERCRED: u64 = 17;
    pub const SO_PEERGROUPS: u64 = 59;
    pub const SO_REUSEPORT: u64 = 15;
    pub const SO_RCVTIMEO: u64 = 20;
    pub const SO_SNDTIMEO: u64 = 21;
    pub const SO_ACCEPTCONN: u64 = 30;

    // `send`/`recv` flags.
    pub const MSG_OOB: u64 = 0x01;
    pub const MSG_PEEK: u64 = 0x02;
    pub const MSG_DONTROUTE: u64 = 0x04;
    pub const MSG_CTRUNC: u64 = 0x08;
    pub const MSG_TRUNC: u64 = 0x20;
    pub const MSG_DONTWAIT: u64 = 0x40;
    pub const MSG_EOR: u64 = 0x80;
    pub const MSG_WAITALL: u64 = 0x100;
    pub const MSG_ERRQUEUE: u64 = 0x2000;
    pub const MSG_WAITFORONE: u64 = 0x10000;
    pub const MSG_NOSIGNAL: u64 = 0x4000;
    pub const MSG_MORE: u64 = 0x8000;
    /// Received descriptors are close-on-exec.
    pub const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
    /// Connect (with TCP fast open) and send.
    pub const MSG_FASTOPEN: u64 = 0x2000_0000;

    // Control messages (`SOL_SOCKET` level): a `cmsghdr` is a 64-bit
    // length, the level and the type, its data 8-aligned after it.
    pub const SCM_RIGHTS: i32 = 1;
    /// The most descriptors one message carries (`SCM_MAX_FD`).
    pub const SCM_MAX_FD: usize = 253;
    pub const CMSG_HDR: usize = 16;

    // `SOL_UDP` (`IPPROTO_UDP`) options, which `SOL_UDPLITE` shares.
    pub const SOL_UDP: u64 = 17;
    pub const SOL_UDPLITE: u64 = 136;
    pub const UDP_CORK: u64 = 1;
    pub const UDP_ENCAP: u64 = 100;
    pub const UDP_NO_CHECK6_TX: u64 = 101;
    pub const UDP_NO_CHECK6_RX: u64 = 102;
    pub const UDP_SEGMENT: u64 = 103;
    pub const UDP_GRO: u64 = 104;
    /// The most datagrams one `UDP_SEGMENT` send is cut into.
    pub const UDP_MAX_SEGMENTS: usize = 64;
}

/// `eventfd2` flags (`sys/eventfd.h`).
pub mod eventfd {
    pub const EFD_SEMAPHORE: u64 = 1;
    /// `O_NONBLOCK` on arm64.
    pub const EFD_NONBLOCK: u64 = 0o4000;
    /// `O_CLOEXEC`.
    pub const EFD_CLOEXEC: u64 = 0o2000000;
}

/// `timerfd` flags (`sys/timerfd.h`).
pub mod timerfd {
    /// `O_NONBLOCK` on arm64.
    pub const TFD_NONBLOCK: u64 = 0o4000;
    /// `O_CLOEXEC`.
    pub const TFD_CLOEXEC: u64 = 0o2000000;
    /// `timerfd_settime` flag: `new_value` is an absolute time.
    pub const TFD_TIMER_ABSTIME: u64 = 1;
    pub const TFD_TIMER_CANCEL_ON_SET: u64 = 2;
}

/// `struct itimerspec` (`it_interval`, then `it_value`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Itimerspec {
    pub it_interval: Timespec,
    pub it_value: Timespec,
}

/// `struct epoll_event`. Only x86-64 packs it; on arm64 it is naturally
/// aligned, 16 bytes, with the `data` word at offset 8.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

/// `struct timeval`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

/// `struct itimerval` (`setitimer`, `getitimer`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Itimerval {
    pub it_interval: Timeval,
    pub it_value: Timeval,
}

/// `struct timespec`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// `tv_nsec` values `utimensat` takes for "now" and "leave as it is".
pub const UTIME_NOW: i64 = (1 << 30) - 1;
pub const UTIME_OMIT: i64 = (1 << 30) - 2;

/// `struct iovec`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Iovec {
    pub iov_base: u64,
    pub iov_len: u64,
}

/// `struct pollfd`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Pollfd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

/// `struct flock` (arm64: 64-bit offsets, padded to 32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Flock {
    pub l_type: i16,
    pub l_whence: i16,
    pub l_start: i64,
    pub l_len: i64,
    pub l_pid: i32,
}

/// `struct winsize`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Winsize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

/// `struct rlimit64`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rlimit {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

/// Length of each field of `struct new_utsname`.
pub const UTSNAME_LEN: usize = 65;

/// `struct sysinfo` (64-bit: the trailing pad array is empty).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Sysinfo {
    pub uptime: i64,
    /// 1, 5 and 15 minute load averages, scaled by `1 << SI_LOAD_SHIFT`.
    pub loads: [u64; 3],
    pub totalram: u64,
    pub freeram: u64,
    pub sharedram: u64,
    pub bufferram: u64,
    pub totalswap: u64,
    pub freeswap: u64,
    pub procs: u16,
    pub pad: u16,
    pub totalhigh: u64,
    pub freehigh: u64,
    pub mem_unit: u32,
}

/// `sysinfo` load averages are fixed point with this many fraction bits.
pub const SI_LOAD_SHIFT: u32 = 16;

/// `struct new_utsname`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Utsname {
    pub sysname: [u8; UTSNAME_LEN],
    pub nodename: [u8; UTSNAME_LEN],
    pub release: [u8; UTSNAME_LEN],
    pub version: [u8; UTSNAME_LEN],
    pub machine: [u8; UTSNAME_LEN],
    pub domainname: [u8; UTSNAME_LEN],
}

/// Kernel `struct sigaction` on arm64 (no `sa_restorer` use, but present).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sigaction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

/// `stack_t`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stack {
    pub ss_sp: u64,
    pub ss_flags: i32,
    pub _pad: i32,
    pub ss_size: u64,
}

/// Kernel `struct statfs` on arm64 (`asm-generic/statfs.h`, 64-bit words).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Statfs {
    pub f_type: i64,
    pub f_bsize: i64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_fsid: [i32; 2],
    pub f_namelen: i64,
    pub f_frsize: i64,
    pub f_flags: i64,
    pub f_spare: [i64; 4],
}

/// `memfd_create` flags.
pub mod memfd {
    pub const MFD_CLOEXEC: u64 = 0x1;
    pub const MFD_ALLOW_SEALING: u64 = 0x2;
    pub const MFD_HUGETLB: u64 = 0x4;
    pub const MFD_NOEXEC_SEAL: u64 = 0x8;
    pub const MFD_EXEC: u64 = 0x10;
    /// The longest name, without the `memfd:` prefix Linux adds.
    pub const NAME_MAX: usize = 249;
}

/// dma-bufs: `<linux/dma-buf.h>`.
pub mod dmabuf {
    /// `DMA_BUF_IOCTL_SYNC`, its `struct dma_buf_sync { __u64 flags; }`.
    pub const IOCTL_SYNC: u64 = 0x4008_6200;
    pub const SYNC_READ: u64 = 1 << 0;
    pub const SYNC_WRITE: u64 = 1 << 1;
    pub const SYNC_RW: u64 = SYNC_READ | SYNC_WRITE;
    pub const SYNC_START: u64 = 0;
    pub const SYNC_END: u64 = 1 << 2;
    /// `DMA_BUF_SET_NAME`, as `_IOW('b', 1, const char *)` and as the
    /// `_IOW('b', 1, u32)` and `_IOW('b', 1, u64)` it is also made with.
    pub const SET_NAME: u64 = 0x4008_6201;
    pub const SET_NAME_A: u64 = 0x4004_6201;
    /// The longest name (`DMA_BUF_NAME_LEN`), with its NUL.
    pub const NAME_LEN: usize = 32;
    /// `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` and `DMA_BUF_IOCTL_IMPORT_SYNC_FILE`.
    pub const EXPORT_SYNC_FILE: u64 = 0xc008_6202;
    pub const IMPORT_SYNC_FILE: u64 = 0x4008_6203;
}

/// `fallocate` modes.
pub mod falloc {
    pub const FALLOC_FL_KEEP_SIZE: u64 = 0x01;
    pub const FALLOC_FL_PUNCH_HOLE: u64 = 0x02;
    pub const FALLOC_FL_ZERO_RANGE: u64 = 0x10;
}

/// `statfs` values: the `f_type` fwe reports for the host filesystems it
/// serves files from, and the `f_flags` mount flags.
pub mod statfs {
    pub const EXT4_SUPER_MAGIC: i64 = 0xef53;
    pub const ST_RDONLY: i64 = 1;
    pub const ST_NOSUID: i64 = 2;
    pub const ST_NODEV: i64 = 4;
    pub const ST_NOEXEC: i64 = 8;
    pub const ST_NOATIME: i64 = 1024;
    pub const ST_NODIRATIME: i64 = 2048;
    pub const ST_RELATIME: i64 = 4096;
    pub const ST_NOSYMFOLLOW: i64 = 0x2000;
    /// Set in every `f_flags`: they are filled in.
    pub const ST_VALID: i64 = 0x0020;
}

/// `msync` flags.
pub mod msync {
    pub const MS_ASYNC: u64 = 1;
    pub const MS_INVALIDATE: u64 = 2;
    pub const MS_SYNC: u64 = 4;
}

/// Kernel `struct stat` on arm64 (`asm-generic/stat.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub __pad1: u64,
    pub st_size: i64,
    pub st_blksize: i32,
    pub __pad2: i32,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: u64,
    pub st_mtime: i64,
    pub st_mtime_nsec: u64,
    pub st_ctime: i64,
    pub st_ctime_nsec: u64,
    pub __unused4: u32,
    pub __unused5: u32,
}

/// `struct statx_timestamp`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatxTimestamp {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    pub __reserved: i32,
}

/// `struct statx` (`linux/stat.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Statx {
    pub stx_mask: u32,
    pub stx_blksize: u32,
    pub stx_attributes: u64,
    pub stx_nlink: u32,
    pub stx_uid: u32,
    pub stx_gid: u32,
    pub stx_mode: u16,
    pub __spare0: u16,
    pub stx_ino: u64,
    pub stx_size: u64,
    pub stx_blocks: u64,
    pub stx_attributes_mask: u64,
    pub stx_atime: StatxTimestamp,
    pub stx_btime: StatxTimestamp,
    pub stx_ctime: StatxTimestamp,
    pub stx_mtime: StatxTimestamp,
    pub stx_rdev_major: u32,
    pub stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
    pub stx_mnt_id: u64,
    pub stx_dio_mem_align: u32,
    pub stx_dio_offset_align: u32,
    pub __spare3: [u64; 12],
}

/// Fixed-size head of `struct linux_dirent64`; the name follows inline.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Dirent64 {
    pub d_ino: u64,
    pub d_off: i64,
    pub d_reclen: u16,
    pub d_type: u8,
}

/// Bytes of a `linux_dirent64` header before the name.
pub const DIRENT64_HEADER: usize = 19;

/// Which of a system call's argument words name descriptors of the
/// caller's (`include/linux/syscalls.h`): those its `fd`, `dfd` and the
/// like are, and those its other arguments make one of (`mmap`'s file
/// unless anonymous, `waitid`'s pidfd, `kcmp`'s files, `fsconfig`'s
/// `FSCONFIG_SET_FD`, `perf_event_open`'s cgroup). Descriptors a call
/// reads from memory (`ppoll`'s, `SCM_RIGHTS`) are not among them.
pub mod fdargs {
    use crate::nr::*;

    /// `kcmp`'s type comparing two processes' files (`linux/kcmp.h`).
    const KCMP_FILE: u64 = 0;
    /// `perf_event_open`'s flag that makes its `pid` a cgroup's descriptor
    /// (`linux/perf_event.h`).
    const PERF_FLAG_PID_CGROUP: u64 = 1 << 2;

    /// The argument words of call `nr` (arguments `a`) that name
    /// descriptors, at most two.
    pub fn of(nr: u64, a: &[u64; 6]) -> [Option<u64>; 2] {
        let at = |i: usize| Some(a[i]);
        match nr {
            READ
            | WRITE
            | READV
            | WRITEV
            | PREAD64
            | PWRITE64
            | PREADV
            | PWRITEV
            | PREADV2
            | PWRITEV2
            | LSEEK
            | GETDENTS64
            | FSTAT
            | NEWFSTATAT
            | STATX
            | FSTATFS
            | FTRUNCATE
            | FALLOCATE
            | FSYNC
            | FDATASYNC
            | SYNC_FILE_RANGE
            | SYNCFS
            | FADVISE64
            | READAHEAD
            | FLOCK
            | FCHMOD
            | FCHMODAT
            | FCHMODAT2
            | FCHOWN
            | FCHOWNAT
            | FCHDIR
            | FACCESSAT
            | FACCESSAT2
            | OPENAT
            | OPENAT2
            | CLOSE
            | DUP
            | DUP3
            | FCNTL
            | IOCTL
            | MKNODAT
            | MKDIRAT
            | UNLINKAT
            | READLINKAT
            | UTIMENSAT
            | FSETXATTR
            | FGETXATTR
            | FLISTXATTR
            | FREMOVEXATTR
            | SETXATTRAT
            | GETXATTRAT
            | LISTXATTRAT
            | REMOVEXATTRAT
            | FILE_GETATTR
            | FILE_SETATTR
            | INOTIFY_ADD_WATCH
            | INOTIFY_RM_WATCH
            | EPOLL_PWAIT
            | EPOLL_PWAIT2
            | VMSPLICE
            | SIGNALFD4
            | TIMERFD_SETTIME
            | TIMERFD_GETTIME
            | BIND
            | LISTEN
            | ACCEPT
            | ACCEPT4
            | CONNECT
            | GETSOCKNAME
            | GETPEERNAME
            | SENDTO
            | RECVFROM
            | SETSOCKOPT
            | GETSOCKOPT
            | SHUTDOWN
            | SENDMSG
            | RECVMSG
            | SENDMMSG
            | RECVMMSG
            | NAME_TO_HANDLE_AT
            | OPEN_BY_HANDLE_AT
            | SETNS
            | FINIT_MODULE
            | EXECVEAT
            | PIDFD_SEND_SIGNAL
            | PIDFD_GETFD
            | OPEN_TREE
            | OPEN_TREE_ATTR
            | FSMOUNT
            | FSPICK
            | MOUNT_SETATTR
            | QUOTACTL_FD
            | LANDLOCK_ADD_RULE
            | LANDLOCK_RESTRICT_SELF
            | PROCESS_MADVISE
            | PROCESS_MRELEASE
            | CACHESTAT
            | MQ_TIMEDSEND
            | MQ_TIMEDRECEIVE
            | MQ_NOTIFY
            | MQ_GETSETATTR
            | IO_URING_ENTER
            | IO_URING_REGISTER => [at(0), None],
            EPOLL_CTL | LINKAT | RENAMEAT | RENAMEAT2 | SPLICE | COPY_FILE_RANGE | MOVE_MOUNT => {
                [at(0), at(2)]
            }
            SENDFILE | TEE => [at(0), at(1)],
            FANOTIFY_MARK => [at(0), at(3)],
            SYMLINKAT => [at(1), None],
            MMAP if a[3] & crate::mman::MAP_ANONYMOUS == 0 => [at(4), None],
            WAITID if a[0] == crate::wait::P_PIDFD => [at(1), None],
            KCMP if a[2] == KCMP_FILE => [at(3), at(4)],
            FSCONFIG if a[1] == crate::mount_api::FSCONFIG_SET_FD => [at(0), at(4)],
            FSCONFIG => [at(0), None],
            PERF_EVENT_OPEN if a[4] & PERF_FLAG_PID_CGROUP != 0 => [at(1), at(3)],
            PERF_EVENT_OPEN => [at(3), None],
            _ => [None, None],
        }
    }
}

/// Encode a negative errno as a raw syscall return value.
pub const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn descriptor_arguments_are_those_that_name_descriptors() {
        let a = [3, 4, 5, 6, 7, 8];
        assert_eq!(fdargs::of(nr::WAIT4, &a), [None, None]);
        assert_eq!(fdargs::of(nr::KILL, &a), [None, None]);
        assert_eq!(fdargs::of(nr::OPENAT, &a), [Some(3), None]);
        assert_eq!(fdargs::of(nr::EPOLL_CTL, &a), [Some(3), Some(5)]);
        assert_eq!(fdargs::of(nr::MMAP, &[0, 4096, 3, 0x02, 9, 0]), [Some(9), None]);
        assert_eq!(fdargs::of(nr::MMAP, &[0, 4096, 3, 0x22, 9, 0]), [None, None]);
        assert_eq!(fdargs::of(nr::WAITID, &[wait::P_PIDFD, 7, 0, 4, 0, 0]), [Some(7), None]);
        assert_eq!(fdargs::of(nr::WAITID, &[1, 7, 0, 4, 0, 0]), [None, None]);
    }

    #[test]
    fn generated_tables() {
        assert_eq!(nr::WRITE, 64);
        assert_eq!(nr::EXIT_GROUP, 94);
        assert_eq!(nr::MMAP, 222);
        assert_eq!(nr::CLONE3, 435);
        assert_eq!(syscall_name(nr::OPENAT), Some("openat"));
        assert_eq!(syscall_name(244), None);
        assert_eq!(errno::ENOSYS, 38);
        assert_eq!(errno::EWOULDBLOCK, errno::EAGAIN);
        assert_eq!(errno_name(11), Some("EAGAIN"));
    }

    #[test]
    fn struct_layouts() {
        assert_eq!(size_of::<Timespec>(), 16);
        assert_eq!(size_of::<Iovec>(), 16);
        assert_eq!(size_of::<Pollfd>(), 8);
        assert_eq!(size_of::<EpollEvent>(), 16);
        assert_eq!(size_of::<Itimerspec>(), 32);
        assert_eq!(size_of::<Winsize>(), 8);
        assert_eq!(size_of::<Flock>(), 32);
        assert_eq!(size_of::<Statfs>(), 120);
        assert_eq!(size_of::<Sysinfo>(), 112);
        assert_eq!(core::mem::offset_of!(Sysinfo, totalhigh), 88);
        assert_eq!(size_of::<Rlimit>(), 16);
        assert_eq!(size_of::<Utsname>(), 390);
        assert_eq!(size_of::<Sigaction>(), 32);
        assert_eq!(size_of::<Stack>(), 24);
        assert_eq!(size_of::<Stat>(), 128);
        assert_eq!(size_of::<StatxTimestamp>(), 16);
        assert_eq!(size_of::<Statx>(), 256);
        // Linux packs the header; `Dirent64` is naturally aligned, so its
        // first DIRENT64_HEADER bytes are written out by hand.
        assert_eq!(DIRENT64_HEADER, 19);
    }

    #[test]
    fn errors_are_negative() {
        assert_eq!(err(errno::ENOSYS), -38);
    }
}
