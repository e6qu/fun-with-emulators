//! eBPF programs: the cgroup v2 device controller's, and socket filters.
//!
//! cgroup v2 has no device files: a runtime restricts a container's
//! devices by attaching a `BPF_PROG_TYPE_CGROUP_DEVICE` program to its
//! cgroup, which the kernel runs on each device access with the access
//! type and the device's numbers, allowing it when the program returns 1.
//! fwe loads such programs ([`load`]), keeps the ones attached to a cgroup
//! in the cgroup's directory (so they hold for every process in it, after
//! the runtime that attached them has gone), and runs them ([`run`]) on an
//! interpreter that checks every access against the context and the stack
//! at run time and stops a program that runs too long, so that a guest's
//! program can do nothing but answer.
//!
//! A socket filter (`BPF_PROG_TYPE_SOCKET_FILTER`) can also load maps
//! ([`crate::bpfmap`]) and call their helpers (lookup, update, delete),
//! reading and writing a value through the pointer a lookup returns, read
//! the packet (`bpf_skb_load_bytes`), and call the socket, clock and
//! random-number helpers. Attached to a socket (`SO_ATTACH_BPF`), it runs as data is sent to it
//! by this process, found by the socket's connected peer: what it returns
//! is how much of the data arrives (none: dropped).

use fwe_abi::errno;

/// `bpf` commands.
pub const BPF_PROG_LOAD: u64 = 5;
pub const BPF_PROG_ATTACH: u64 = 8;
pub const BPF_PROG_DETACH: u64 = 9;
pub const BPF_PROG_GET_FD_BY_ID: u64 = 13;
pub const BPF_OBJ_GET_INFO_BY_FD: u64 = 15;
pub const BPF_PROG_QUERY: u64 = 16;

/// `BPF_PROG_ATTACH` flags.
const BPF_F_ALLOW_MULTI: u32 = 2;
const BPF_F_REPLACE: u32 = 4;

/// The program types fwe runs: the device controller's and socket filters.
pub const BPF_PROG_TYPE_CGROUP_DEVICE: u32 = 15;
pub const BPF_PROG_TYPE_SOCKET_FILTER: u32 = 1;
/// The highest program type Linux 6.x has (`BPF_PROG_TYPE_NETFILTER`).
const MAX_PROG_TYPE: u32 = 32;
/// Its attach type.
pub const BPF_CGROUP_DEVICE: u32 = 6;

/// Device types and access kinds in the context's `access_type`: the type
/// in the low 16 bits, the access in the high.
pub const BPF_DEVCG_DEV_BLOCK: u32 = 1;
pub const BPF_DEVCG_DEV_CHAR: u32 = 2;
pub const BPF_DEVCG_ACC_MKNOD: u32 = 1;
pub const BPF_DEVCG_ACC_READ: u32 = 2;
pub const BPF_DEVCG_ACC_WRITE: u32 = 4;

/// The most instructions a program can have (Linux's limit for programs an
/// unprivileged loader can load; device programs are far smaller).
pub const MAX_INSNS: usize = 4096;
/// The most instructions one run can execute.
const MAX_STEPS: usize = 1 << 20;
/// The stack, below the frame pointer.
const STACK: usize = 512;
/// The context: `struct bpf_cgroup_dev_ctx { u32 access_type; u32 major;
/// u32 minor; }`.
const CTX: usize = 12;

/// One instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    pub code: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

impl Insn {
    pub fn decode(b: &[u8]) -> Insn {
        Insn {
            code: b[0],
            dst: b[1] & 0xf,
            src: b[1] >> 4,
            off: i16::from_le_bytes([b[2], b[3]]),
            imm: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }
}

const CLASS_LD: u8 = 0;
const CLASS_LDX: u8 = 1;
const CLASS_ST: u8 = 2;
const CLASS_STX: u8 = 3;
const CLASS_ALU: u8 = 4;
const CLASS_JMP: u8 = 5;
const CLASS_JMP32: u8 = 6;
const CLASS_ALU64: u8 = 7;
const MODE_MEM: u8 = 0x60;
/// A socket filter's packet loads (`BPF_LD | BPF_ABS`, `BPF_LD | BPF_IND`):
/// a word, half or byte of the packet, in network byte order, into r0.
const MODE_ABS: u8 = 0x20;
const MODE_IND: u8 = 0x40;
const SIZE_DW: u8 = 0x18;
const LD_IMM64: u8 = 0x18;

/// A program checked to be well formed: its instructions decode, every
/// jump lands inside it, register numbers are real, and it calls no
/// helper (a socket filter: only those of [`filter_helper`]). What it
/// does at run time is checked as it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub insns: Vec<Insn>,
}

/// Check and keep the device program `bytes` (instructions as Linux lays
/// them out), or `EINVAL` as Linux's verifier would refuse it.
pub fn load(bytes: &[u8]) -> Result<Program, i32> {
    check(bytes, false)
}

/// [`load`] for a socket filter, which can load a map's descriptor
/// (`BPF_LD_MAP_FD`) and call the helpers of [`filter_helper`].
pub fn load_filter(bytes: &[u8]) -> Result<Program, i32> {
    check(bytes, true)
}

/// The helpers a socket filter can call: the map helpers
/// (`bpf_map_lookup_elem`, `bpf_map_update_elem`, `bpf_map_delete_elem`),
/// the packet's (`bpf_skb_load_bytes`, `bpf_skb_load_bytes_relative`),
/// the receiving socket's (`bpf_get_socket_cookie`, `bpf_get_socket_uid`),
/// and the clocks, random numbers and the CPU's and NUMA node's numbers.
const HELPER_LOOKUP: i32 = 1;
const HELPER_UPDATE: i32 = 2;
const HELPER_DELETE: i32 = 3;
const HELPER_KTIME_GET_NS: i32 = 5;
const HELPER_GET_PRANDOM_U32: i32 = 7;
const HELPER_GET_SMP_PROCESSOR_ID: i32 = 8;
/// `bpf_skb_load_bytes(skb, offset, to, len)`: a socket filter reads the
/// packet's bytes.
const HELPER_SKB_LOAD_BYTES: i32 = 26;
const HELPER_GET_NUMA_NODE_ID: i32 = 42;
const HELPER_GET_SOCKET_COOKIE: i32 = 46;
const HELPER_GET_SOCKET_UID: i32 = 47;
/// `bpf_skb_load_bytes_relative(skb, offset, to, len, start_header)`:
/// from the link (0) or network (1) header.
const HELPER_SKB_LOAD_BYTES_RELATIVE: i32 = 68;
const HELPER_JIFFIES64: i32 = 118;
const HELPER_KTIME_GET_BOOT_NS: i32 = 125;
const HELPER_KTIME_GET_COARSE_NS: i32 = 160;
const HELPER_KTIME_GET_TAI_NS: i32 = 208;

/// Whether a socket filter can call helper `which`.
fn filter_helper(which: i32) -> bool {
    matches!(
        which,
        HELPER_LOOKUP
            | HELPER_UPDATE
            | HELPER_DELETE
            | HELPER_KTIME_GET_NS
            | HELPER_GET_PRANDOM_U32
            | HELPER_GET_SMP_PROCESSOR_ID
            | HELPER_SKB_LOAD_BYTES
            | HELPER_GET_NUMA_NODE_ID
            | HELPER_GET_SOCKET_COOKIE
            | HELPER_GET_SOCKET_UID
            | HELPER_SKB_LOAD_BYTES_RELATIVE
            | HELPER_JIFFIES64
            | HELPER_KTIME_GET_BOOT_NS
            | HELPER_KTIME_GET_COARSE_NS
            | HELPER_KTIME_GET_TAI_NS
    )
}

/// `struct __sk_buff`, a socket filter's context: its size, and the fields
/// fwe fills ([`skb_ctx`]).
const SKB: usize = 192;
mod skb {
    pub const LEN: usize = 0;
    pub const PKT_TYPE: usize = 4;
    pub const MARK: usize = 8;
    pub const PROTOCOL: usize = 16;
    pub const INGRESS_IFINDEX: usize = 36;
    pub const IFINDEX: usize = 40;
    pub const CB: usize = 48;
    pub const HASH: usize = 68;
    pub const TC_CLASSID: usize = 72;
    pub const DATA: usize = 76;
    pub const DATA_END: usize = 80;
    pub const FAMILY: usize = 88;
    pub const LOCAL_PORT_END: usize = 140;
    pub const DATA_META: usize = 140;
    pub const FLOW_KEYS: usize = 144;
    pub const TSTAMP: usize = 152;
    pub const WIRE_LEN: usize = 160;
    pub const GSO_SEGS: usize = 164;
    pub const SK: usize = 168;
    pub const HWTSTAMP: usize = 184;
}

/// Whether a socket filter can read (or, `write`, write) `size` bytes of
/// its context at `off`, as Linux's `sk_filter_is_valid_access` has it:
/// not the fields of other program types (`tc_classid`, `data`,
/// `data_end`, `data_meta`, `flow_keys`, `family` to `local_port`,
/// `tstamp`, `wire_len`, `hwtstamp`), written only in `cb`, each read
/// whole or as a part from its start (8 bytes for `sk`, a pointer).
pub fn ctx_access_ok(off: i64, size: usize, write: bool) -> bool {
    use skb::*;
    let Ok(off) = usize::try_from(off) else { return false };
    if off + size > SKB || !off.is_multiple_of(size.max(1)) {
        return false;
    }
    let field = off & !3;
    let other = matches!(field, TC_CLASSID | DATA | DATA_END | WIRE_LEN)
        || (FAMILY..LOCAL_PORT_END).contains(&field)
        || (DATA_META..FLOW_KEYS + 8).contains(&field)
        || (TSTAMP..TSTAMP + 8).contains(&field)
        || (HWTSTAMP..HWTSTAMP + 8).contains(&field);
    if other {
        return false;
    }
    if write {
        return (CB..CB + 20).contains(&off) && size == 4;
    }
    if (SK..SK + 8).contains(&off) {
        return off == SK && size == 8;
    }
    // The rest are 32-bit fields, read whole or narrower from their start.
    off == field && size <= 4 && field < SKB
}
/// A 64-bit immediate load of a map's descriptor.
const PSEUDO_MAP_FD: u8 = 1;

fn check(bytes: &[u8], filter: bool) -> Result<Program, i32> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(8) || bytes.len() / 8 > MAX_INSNS {
        return Err(errno::EINVAL);
    }
    let insns: Vec<Insn> = bytes.chunks(8).map(Insn::decode).collect();
    let n = insns.len();
    // The second halves of 64-bit immediate loads, where no jump can land.
    let mut halves = vec![false; n];
    let mut j = 0;
    while j < n {
        if insns[j].code == LD_IMM64 && j + 1 < n {
            halves[j + 1] = true;
            j += 2;
        } else {
            j += 1;
        }
    }
    let mut i = 0;
    while i < n {
        let ins = insns[i];
        if ins.dst > 10 || ins.src > 10 {
            return Err(errno::EINVAL);
        }
        let class = ins.code & 7;
        match class {
            // A socket filter's packet loads, as Linux takes them: no
            // destination, offset or (for `BPF_ABS`) source register.
            CLASS_LD
                if filter
                    && matches!(ins.code & 0xe0, MODE_ABS | MODE_IND)
                    && ins.code & 0x18 != SIZE_DW =>
            {
                if ins.dst != 0 || ins.off != 0 || (ins.code & 0xe0 == MODE_ABS && ins.src != 0) {
                    return Err(errno::EINVAL);
                }
            }
            CLASS_LD => {
                // Only the 64-bit immediate load, which takes two slots.
                let second = insns.get(i + 1);
                let pseudo = filter && ins.src == PSEUDO_MAP_FD;
                if ins.code != LD_IMM64
                    || (ins.src != 0 && !pseudo)
                    || second.is_none_or(|s| s.code != 0 || s.dst != 0 || s.src != 0 || s.off != 0)
                {
                    return Err(errno::EINVAL);
                }
                i += 2;
                continue;
            }
            CLASS_LDX | CLASS_ST | CLASS_STX => {
                if ins.code & 0xe0 != MODE_MEM {
                    return Err(errno::EINVAL);
                }
            }
            CLASS_ALU | CLASS_ALU64 => {
                let op = ins.code & 0xf0;
                if op > 0xd0 {
                    return Err(errno::EINVAL);
                }
            }
            CLASS_JMP | CLASS_JMP32 => {
                let op = ins.code & 0xf0;
                match op {
                    // A helper call, for a filter: one of `filter_helper`'s.
                    0x80 if filter && class == CLASS_JMP && filter_helper(ins.imm) => {}
                    0x80 => return Err(errno::EINVAL),
                    0x90 => {} // exit
                    _ if op > 0xd0 => return Err(errno::EINVAL),
                    _ => {
                        let target = i as i64 + 1 + ins.off as i64;
                        if target < 0 || target as usize >= n || halves[target as usize] {
                            return Err(errno::EINVAL);
                        }
                    }
                }
            }
            _ => unreachable!(),
        }
        i += 1;
    }
    // It needs to end: the last instruction is an exit or an unconditional jump.
    let last = insns[n - 1];
    if last.code != (CLASS_JMP | 0x90) && last.code != CLASS_JMP {
        return Err(errno::EINVAL);
    }
    Ok(Program { insns })
}

/// A register's value: a number, or a pointer into the context or the
/// stack (an offset from its start, or from the frame pointer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Val {
    Scalar(u64),
    Ctx(i64),
    Stack(i64),
    /// A map (its place in the program's maps).
    Map(usize),
    /// A map's value: the map, where the value is in its file, and the
    /// offset from there.
    Value(usize, u64, i64),
    /// The receiving socket's `struct bpf_sock` (`skb->sk`), at an offset.
    Sock(i64),
}

impl Val {
    fn scalar(self) -> Option<u64> {
        if let Val::Scalar(v) = self { Some(v) } else { None }
    }
}

/// Run `prog` on a device access: `access` is `BPF_DEVCG_ACC_*`, `dev_type`
/// `BPF_DEVCG_DEV_*`. Returns the program's verdict (non-zero allows), or
/// `None` when it went wrong (a bad access, too long a run), which denies.
pub fn run(prog: &Program, access: u32, dev_type: u32, major: u32, minor: u32) -> Option<u64> {
    let mut ctx = [0u8; CTX];
    ctx[0..4].copy_from_slice(&((access << 16) | dev_type).to_le_bytes());
    ctx[4..8].copy_from_slice(&major.to_le_bytes());
    ctx[8..12].copy_from_slice(&minor.to_le_bytes());
    exec(prog, &mut ctx, &[], None)
}

/// A socket filter's context for packet `p`: `struct __sk_buff` with the
/// packet's length, mark, protocol (in network byte order, as Linux's
/// `skb->protocol`), device, and `cb` zeroed.
fn skb_ctx(p: &crate::sockfilter::Packet) -> [u8; SKB] {
    let mut c = [0u8; SKB];
    let mut set = |at: usize, v: u32| c[at..at + 4].copy_from_slice(&v.to_le_bytes());
    set(skb::LEN, p.len() as u32);
    set(skb::PKT_TYPE, 0);
    set(skb::MARK, p.mark);
    set(skb::PROTOCOL, u32::from(p.protocol.to_be()));
    let index = p.dev.map_or(0, |d| d.0);
    set(skb::INGRESS_IFINDEX, index);
    set(skb::IFINDEX, index);
    set(skb::HASH, 0);
    set(skb::GSO_SEGS, 1);
    c
}

/// Run `prog` with context `ctx` (a socket filter writes its `cb`), the
/// maps it loads, by the index of the instruction that loads each, and a
/// socket filter's packet `pkt`: its return value, or `None` when it went
/// wrong.
fn exec(
    prog: &Program,
    ctx: &mut [u8],
    maps: &[(usize, crate::bpfmap::Map)],
    pkt: Option<&crate::sockfilter::Packet>,
) -> Option<u64> {
    let mut stack = [0u8; STACK];
    let mut r = [Val::Scalar(0); 11];
    r[1] = Val::Ctx(0);
    r[10] = Val::Stack(0);
    let mut pc = 0usize;
    for _ in 0..MAX_STEPS {
        let ins = *prog.insns.get(pc)?;
        let class = ins.code & 7;
        pc += 1;
        match class {
            // A packet load: a failed one ends the program with 0, as
            // Linux's; the helper it is clobbers r1-r5.
            CLASS_LD if matches!(ins.code & 0xe0, MODE_ABS | MODE_IND) => {
                let p = pkt?;
                let mut off = ins.imm as u32;
                if ins.code & 0xe0 == MODE_IND {
                    off = off.wrapping_add(r[ins.src as usize].scalar()? as u32);
                }
                let Some(v) = crate::cbpf::load_at(p, off, u16::from(ins.code & 0x18)) else {
                    return Some(0);
                };
                r[0] = Val::Scalar(u64::from(v));
                for x in &mut r[1..=5] {
                    *x = Val::Scalar(0);
                }
            }
            CLASS_LD if ins.src == PSEUDO_MAP_FD => {
                let i = maps.iter().position(|&(at, _)| at == pc - 1)?;
                r[ins.dst as usize] = Val::Map(i);
                pc += 1;
            }
            CLASS_LD => {
                let hi = prog.insns.get(pc)?.imm as u32 as u64;
                r[ins.dst as usize] = Val::Scalar((hi << 32) | ins.imm as u32 as u64);
                pc += 1;
            }
            CLASS_LDX => {
                let size = size_of(ins.code);
                let from = r[ins.src as usize];
                // `skb->sk`: the receiving socket, never null here.
                if let (Val::Ctx(base), Some(_)) = (from, pkt)
                    && base + ins.off as i64 == skb::SK as i64
                    && size == 8
                {
                    r[ins.dst as usize] = Val::Sock(0);
                    continue;
                }
                let sock = pkt.map_or(&[][..], |p| &p.sock[..]);
                let v = mem(ctx, sock, &stack, maps, from, ins.off, size)?;
                r[ins.dst as usize] = Val::Scalar(v);
            }
            CLASS_ST | CLASS_STX => {
                let size = size_of(ins.code);
                let value = if class == CLASS_ST {
                    ins.imm as i64 as u64
                } else {
                    r[ins.src as usize].scalar()?
                };
                let bytes = &value.to_le_bytes()[..size];
                match r[ins.dst as usize] {
                    Val::Stack(base) => {
                        let at = (STACK as i64).checked_add(base)?.checked_add(ins.off as i64)?;
                        if at < 0 || at as usize + size > STACK {
                            return None;
                        }
                        let at = at as usize;
                        stack[at..at + size].copy_from_slice(bytes);
                    }
                    Val::Value(m, file, rel) => {
                        let map = &maps.get(m)?.1;
                        let rel = rel.checked_add(ins.off as i64)?;
                        if rel < 0 || rel as u64 + size as u64 > u64::from(map.value_size) {
                            return None;
                        }
                        map_write(map, file + rel as u64, bytes)?;
                    }
                    // A socket filter's `cb`.
                    Val::Ctx(base) if pkt.is_some() => {
                        let at = base.checked_add(ins.off as i64)?;
                        if !ctx_access_ok(at, size, true) {
                            return None;
                        }
                        ctx[at as usize..at as usize + size].copy_from_slice(bytes);
                    }
                    _ => return None,
                }
            }
            CLASS_JMP
                if ins.code & 0xf0 == 0x80
                    && pkt.is_some()
                    && ins.imm != HELPER_LOOKUP
                    && ins.imm != HELPER_UPDATE
                    && ins.imm != HELPER_DELETE =>
            {
                r[0] = skb_helper(ins.imm, &r, &mut stack, pkt?)?;
                for reg in &mut r[1..=5] {
                    *reg = Val::Scalar(0);
                }
            }
            CLASS_JMP if ins.code & 0xf0 == 0x80 => {
                r[0] = helper(ins.imm, &r, &stack, maps)?;
                // The argument registers are the helper's to spoil.
                for reg in &mut r[1..=5] {
                    *reg = Val::Scalar(0);
                }
            }
            CLASS_ALU | CLASS_ALU64 => {
                let wide = class == CLASS_ALU64;
                let op = ins.code & 0xf0;
                let src = if ins.code & 8 != 0 {
                    r[ins.src as usize]
                } else {
                    Val::Scalar(ins.imm as i64 as u64)
                };
                r[ins.dst as usize] =
                    alu(op, wide, r[ins.dst as usize], src, ins.imm, ins.code & 8 != 0)?;
            }
            CLASS_JMP | CLASS_JMP32 => {
                let op = ins.code & 0xf0;
                if op == 0x90 {
                    return r[0].scalar();
                }
                let taken = if op == 0x00 {
                    true
                } else if let (Val::Value(..) | Val::Sock(_), 0x10 | 0x50, false, 0) =
                    (r[ins.dst as usize], op, ins.code & 8 != 0, ins.imm)
                {
                    // A value a lookup found is never null, nor the socket.
                    op == 0x50
                } else {
                    let a = r[ins.dst as usize].scalar()?;
                    let b = if ins.code & 8 != 0 {
                        r[ins.src as usize].scalar()?
                    } else {
                        ins.imm as i64 as u64
                    };
                    let (a, b) = if class == CLASS_JMP32 {
                        (a as u32 as u64, b as u32 as u64)
                    } else {
                        (a, b)
                    };
                    let (sa, sb) = if class == CLASS_JMP32 {
                        (a as u32 as i32 as i64, b as u32 as i32 as i64)
                    } else {
                        (a as i64, b as i64)
                    };
                    match op {
                        0x10 => a == b,
                        0x20 => a > b,
                        0x30 => a >= b,
                        0x40 => a & b != 0,
                        0x50 => a != b,
                        0x60 => sa > sb,
                        0x70 => sa >= sb,
                        0xa0 => a < b,
                        0xb0 => a <= b,
                        0xc0 => sa < sb,
                        0xd0 => sa <= sb,
                        _ => return None,
                    }
                };
                if taken {
                    pc = (pc as i64 + ins.off as i64) as usize;
                }
            }
            _ => return None,
        }
    }
    None
}

fn size_of(code: u8) -> usize {
    match code & 0x18 {
        0x00 => 4,
        0x08 => 2,
        0x10 => 1,
        _ => 8,
    }
}

/// A load through pointer `p` at `off`, of `size` bytes (`sock`: the
/// receiving socket's `struct bpf_sock`).
fn mem(
    ctx: &[u8],
    sock: &[u8],
    stack: &[u8; STACK],
    maps: &[(usize, crate::bpfmap::Map)],
    p: Val,
    off: i16,
    size: usize,
) -> Option<u64> {
    let (buf, at): (&[u8], i64) = match p {
        Val::Ctx(base) => (ctx, base.checked_add(off as i64)?),
        Val::Sock(base) => (sock, base.checked_add(off as i64)?),
        Val::Stack(base) => (stack, (STACK as i64).checked_add(base)?.checked_add(off as i64)?),
        Val::Value(m, file, rel) => {
            let map = &maps.get(m)?.1;
            let rel = rel.checked_add(off as i64)?;
            if rel < 0 || rel as u64 + size as u64 > u64::from(map.value_size) {
                return None;
            }
            let got = map.read(file + rel as u64, size).ok()?;
            let mut b = [0u8; 8];
            b[..size].copy_from_slice(&got);
            return Some(u64::from_le_bytes(b));
        }
        Val::Scalar(_) | Val::Map(_) => return None,
    };
    if at < 0 || at as usize + size > buf.len() {
        return None;
    }
    let at = at as usize;
    let mut b = [0u8; 8];
    b[..size].copy_from_slice(&buf[at..at + size]);
    Some(u64::from_le_bytes(b))
}

/// One ALU operation. A pointer can only move by a number; anything else
/// done to one ends the run.
fn alu(op: u8, wide: bool, dst: Val, src: Val, imm: i32, src_is_x: bool) -> Option<Val> {
    let fit = |v: u64| if wide { v } else { v as u32 as u64 };
    match (op, dst, src) {
        (0xb0, _, s) => {
            // mov
            return Some(match s {
                Val::Scalar(v) => Val::Scalar(fit(v)),
                p if wide => p,
                _ => return None,
            });
        }
        (
            0x00 | 0x10,
            Val::Ctx(o) | Val::Stack(o) | Val::Value(_, _, o) | Val::Sock(o),
            Val::Scalar(v),
        ) if wide => {
            let d = if op == 0x00 { o.wrapping_add(v as i64) } else { o.wrapping_sub(v as i64) };
            return Some(match dst {
                Val::Ctx(_) => Val::Ctx(d),
                Val::Sock(_) => Val::Sock(d),
                Val::Value(m, file, _) => Val::Value(m, file, d),
                _ => Val::Stack(d),
            });
        }
        _ => {}
    }
    let a = dst.scalar()?;
    let b = src.scalar()?;
    let (a, b) = if wide { (a, b) } else { (a as u32 as u64, b as u32 as u64) };
    let bits = if wide { 64 } else { 32 };
    let v = match op {
        0x00 => a.wrapping_add(b),
        0x10 => a.wrapping_sub(b),
        0x20 => a.wrapping_mul(b),
        0x30 => a.checked_div(b).unwrap_or(0),
        0x40 => a | b,
        0x50 => a & b,
        0x60 => a.wrapping_shl((b % bits) as u32),
        0x70 => {
            if wide {
                a.wrapping_shr((b % 64) as u32)
            } else {
                (a as u32).wrapping_shr((b % 32) as u32) as u64
            }
        }
        0x80 => (a as i64).wrapping_neg() as u64,
        0x90 => a.checked_rem(b).unwrap_or(a),
        0xa0 => a ^ b,
        0xc0 => {
            if wide {
                ((a as i64) >> (b % 64)) as u64
            } else {
                ((a as u32 as i32) >> (b % 32)) as u32 as u64
            }
        }
        0xd0 => {
            // Byte order: to little-endian (the source bit clear) is the
            // host's order and only truncates; to big-endian swaps the low
            // `imm` bits.
            let big = src_is_x;
            match (imm, big) {
                (16, false) => a as u16 as u64,
                (32, false) => a as u32 as u64,
                (64, false) => a,
                (16, true) => (a as u16).swap_bytes() as u64,
                (32, true) => (a as u32).swap_bytes() as u64,
                (64, true) => a.swap_bytes(),
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(Val::Scalar(fit(v)))
}

/// Write `bytes` to map `m`'s elements at `at`.
fn map_write(m: &crate::bpfmap::Map, at: u64, bytes: &[u8]) -> Option<()> {
    m.write(at, bytes).ok()
}

/// `len` bytes of the stack at pointer `p`.
fn stack_bytes(stack: &[u8; STACK], p: Val, len: usize) -> Option<Vec<u8>> {
    let Val::Stack(base) = p else { return None };
    let at = (STACK as i64).checked_add(base)?;
    if at < 0 || at as usize + len > STACK {
        return None;
    }
    Some(stack[at as usize..at as usize + len].to_vec())
}

/// Call helper `which` of a socket filter on packet `p`, other than the
/// map helpers, with the registers `r`.
fn skb_helper(
    which: i32,
    r: &[Val; 11],
    stack: &mut [u8; STACK],
    p: &crate::sockfilter::Packet,
) -> Option<Val> {
    let now = |clock| {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: a valid out-parameter.
        unsafe { libc::clock_gettime(clock, &mut ts) };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    };
    Some(Val::Scalar(match which {
        HELPER_SKB_LOAD_BYTES => {
            return skb_load_bytes(r, stack, &p.frame, Some(p.data), 0xffff_ffff);
        }
        HELPER_SKB_LOAD_BYTES_RELATIVE => {
            // `BPF_HDR_START_MAC` (0) or `BPF_HDR_START_NET` (1); an offset
            // past 0xffff is refused.
            let start = match r[5].scalar()? {
                0 => p.mac,
                1 => Some(p.net),
                _ => None,
            };
            return skb_load_bytes(r, stack, &p.frame, start, 0xffff);
        }
        HELPER_GET_SOCKET_COOKIE => p.cookie,
        HELPER_GET_SOCKET_UID => u64::from(p.uid),
        HELPER_KTIME_GET_NS | HELPER_KTIME_GET_COARSE_NS => {
            now(crate::host::clock_to_host(fwe_abi::clock::CLOCK_MONOTONIC)?)
        }
        HELPER_KTIME_GET_BOOT_NS => boot_ns(),
        HELPER_KTIME_GET_TAI_NS => now(libc::CLOCK_REALTIME) + 37_000_000_000,
        // At Linux's `HZ` of 250 on arm64's distributions, from boot.
        HELPER_JIFFIES64 => boot_ns() / 4_000_000,
        HELPER_GET_PRANDOM_U32 => {
            let mut b = [0u8; 4];
            crate::host::fill_random(&mut b);
            u64::from(u32::from_ne_bytes(b))
        }
        HELPER_GET_SMP_PROCESSOR_ID | HELPER_GET_NUMA_NODE_ID => 0,
        _ => return None,
    }))
}

/// `bpf_skb_load_bytes` with the registers `r`: `len` bytes of `frame`
/// from `offset` past `start` (none: `-EFAULT`; an offset past `most`
/// too) into the stack at `to`, 0; past the frame's end, the stack's bytes
/// zeroed and `-EFAULT`, as Linux has it. A context other than the
/// program's, or a destination off the stack, stops the program.
fn skb_load_bytes(
    r: &[Val; 11],
    stack: &mut [u8; STACK],
    frame: &[u8],
    start: Option<usize>,
    most: u64,
) -> Option<Val> {
    let Val::Ctx(0) = r[1] else { return None };
    let (off, len) = (r[2].scalar()?, r[4].scalar()? as usize);
    let Val::Stack(base) = r[3] else { return None };
    let at = (STACK as i64).checked_add(base)?;
    if len == 0 || at < 0 || at as usize + len > STACK {
        return None;
    }
    let dest = &mut stack[at as usize..at as usize + len];
    let from =
        start.filter(|_| off <= most).and_then(|s| s.checked_add(usize::try_from(off).ok()?));
    match from.and_then(|o| frame.get(o..o.checked_add(len)?)) {
        Some(src) => {
            dest.copy_from_slice(src);
            Some(Val::Scalar(0))
        }
        None => {
            dest.fill(0);
            Some(Val::Scalar((-(errno::EFAULT as i64)) as u64))
        }
    }
}

/// Call map helper `which` with the registers `r`.
fn helper(
    which: i32,
    r: &[Val; 11],
    stack: &[u8; STACK],
    maps: &[(usize, crate::bpfmap::Map)],
) -> Option<Val> {
    let Val::Map(i) = r[1] else { return None };
    let m = &maps.get(i)?.1;
    let key = stack_bytes(stack, r[2], m.key_size as usize)?;
    let status =
        |res: Result<(), i32>| Val::Scalar(res.map_or_else(|e| -(e as i64), |()| 0) as u64);
    Some(match which {
        HELPER_LOOKUP => match m.find(&key).ok()? {
            Some(file) => Val::Value(i, file, 0),
            None => Val::Scalar(0),
        },
        HELPER_UPDATE => {
            let value = stack_bytes(stack, r[3], m.value_size as usize)?;
            status(m.update(&key, &value, r[4].scalar()?))
        }
        HELPER_DELETE => status(m.delete(&key)),
        _ => return None,
    })
}

// --- the bpf system call -------------------------------------------------------

/// A loaded program as Linux keeps it (`struct bpf_prog` and its
/// `bpf_prog_aux`): what `BPF_OBJ_GET_INFO_BY_FD` and `fdinfo` report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    pub id: u32,
    /// `BPF_PROG_TYPE_*`.
    pub ty: u32,
    /// The instructions, as the loader gave them.
    pub insns: Vec<u8>,
    /// The loader's real user id, an initial-namespace id (Linux keeps
    /// the loader's `user_struct`).
    pub uid: u32,
    /// Whether its license is one Linux counts GPL-compatible.
    pub gpl: bool,
    /// When it was loaded, in nanoseconds since boot.
    pub load_time: u64,
    /// `prog_name`, NUL-padded.
    pub name: [u8; NAME_LEN],
    /// The maps it loads: the instruction that loads each (its index), and
    /// the map's identity.
    pub maps: MapUses,
}

/// `BPF_OBJ_NAME_LEN`.
pub const NAME_LEN: usize = 16;

/// Where a program's image ([`Loaded::image`]) has its instructions,
/// past its type, their length, the loader's user, the GPL flag, the load
/// time and the name.
const PROG_CODE: usize = 40;

impl Loaded {
    /// The program's bytes as fwe keeps them, in its object and in a
    /// cgroup it is attached to; [`Loaded::from_image`] reads them back.
    /// Past the instructions, the maps it loads: their count, then each
    /// instruction's index and map's identity.
    pub fn image(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PROG_CODE + self.insns.len() + 4 + 8 * self.maps.len());
        out.extend_from_slice(&self.ty.to_le_bytes());
        out.extend_from_slice(&(self.insns.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.uid.to_le_bytes());
        out.extend_from_slice(&u32::from(self.gpl).to_le_bytes());
        out.extend_from_slice(&self.load_time.to_le_bytes());
        out.extend_from_slice(&self.name);
        out.extend_from_slice(&self.insns);
        out.extend_from_slice(&(self.maps.len() as u32).to_le_bytes());
        for (at, map) in &self.maps {
            out.extend_from_slice(&at.to_le_bytes());
            out.extend_from_slice(&map.to_le_bytes());
        }
        out
    }

    /// The map identities the program image `b` uses (each once), for the
    /// collector of named objects ([`crate::memobj::collect`]).
    pub fn image_maps(b: &[u8]) -> Vec<u64> {
        let mut ids: Vec<u64> = Loaded::from_image(0, b)
            .map(|p| p.maps.iter().map(|m| u64::from(m.1)).collect())
            .unwrap_or_default();
        ids.dedup();
        ids
    }

    /// The program with identity `id` whose image is `b`, if `b` is one.
    pub fn from_image(id: u32, b: &[u8]) -> Option<Loaded> {
        let w = |i: usize| -> Option<u32> {
            Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
        };
        let len = w(4)? as usize;
        let end = PROG_CODE.checked_add(len)?;
        let count = w(end)? as usize;
        let maps = (0..count)
            .map(|i| Some((w(end + 4 + 8 * i)?, w(end + 8 + 8 * i)?)))
            .collect::<Option<Vec<_>>>()?;
        Some(Loaded {
            id,
            ty: w(0)?,
            insns: b.get(PROG_CODE..end)?.to_vec(),
            uid: w(8)?,
            gpl: w(12)? != 0,
            load_time: u64::from_le_bytes(b.get(16..24)?.try_into().ok()?),
            name: b.get(24..24 + NAME_LEN)?.try_into().ok()?,
            maps,
        })
    }
}

/// A descriptor for loaded program `prog`: an object of fwe's in host
/// shared memory holding its image.
#[cfg(target_os = "macos")]
fn prog_fd(prog: &Loaded) -> Result<i32, i32> {
    let image = prog.image();
    let (fd, mem) = crate::memobj::make(crate::memobj::PROG, u64::from(prog.id), image.len())?;
    mem.write(0, &image).ok_or(errno::EFAULT)?;
    Ok(fd)
}

/// fwe keeps programs only on macOS.
#[cfg(not(target_os = "macos"))]
fn prog_fd(_: &Loaded) -> Result<i32, i32> {
    Err(errno::ENOSYS)
}

/// The program `fd` names, as Linux's `bpf_prog_get`: `EBADF` for a
/// number that is not open, `EINVAL` for a descriptor of something else.
fn prog_get(fd: i32) -> Result<Loaded, i32> {
    prog_of(fd).ok_or_else(|| not_bpf(fd, errno::EBADF))
}

/// The error for `fd`, which is not the object asked for: `closed` if it
/// is not an open descriptor of the guest's, `EINVAL` if it is.
pub(crate) fn not_bpf(fd: i32, closed: i32) -> i32 {
    // SAFETY: plain host call on a descriptor number.
    let open = unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0;
    if open && crate::fdtable::guest_visible(fd) { errno::EINVAL } else { closed }
}

/// The program `fd` is a descriptor of, if it is one.
pub fn prog_of(fd: i32) -> Option<Loaded> {
    let (kind, id, size) = crate::memobj::identify(fd)?;
    if kind != crate::memobj::PROG {
        return None;
    }
    let mem = crate::memobj::Mapping::of(fd, size).ok()?;
    Loaded::from_image(id as u32, &mem.read(0, size)?)
}

/// Linux's `license_is_gpl_compatible`.
fn gpl_compatible(license: &[u8]) -> bool {
    matches!(
        license,
        b"GPL"
            | b"GPL v2"
            | b"GPL and additional rights"
            | b"Dual BSD/GPL"
            | b"Dual MIT/GPL"
            | b"Dual MPL/GPL"
    )
}

/// Linux's `bpf_obj_name_cpy` of the name field `src`: its letters,
/// digits, `_` and `.` up to a NUL, `EINVAL` for another character or
/// without a NUL in the field.
pub fn obj_name(src: &[u8]) -> Result<[u8; NAME_LEN], i32> {
    let mut out = [0u8; NAME_LEN];
    let field = &src[..src.len().min(NAME_LEN)];
    let len = field.iter().position(|&c| c == 0).ok_or(errno::EINVAL)?;
    if !field[..len].iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.') {
        return Err(errno::EINVAL);
    }
    out[..len].copy_from_slice(&field[..len]);
    Ok(out)
}

/// The license string at `addr`, as Linux's `strncpy_from_user` of
/// at most 127 bytes takes it: cut there, never read past its NUL.
fn license_at(addr: u64) -> Result<Vec<u8>, i32> {
    const MAX: usize = 127;
    let mut out = Vec::new();
    let mut at = addr;
    while out.len() < MAX {
        // Within one page: the string can end before the next.
        let n = (MAX - out.len()).min((4096 - at % 4096) as usize);
        let piece = crate::uaccess::read_bytes(at, n)?;
        if let Some(end) = piece.iter().position(|&b| b == 0) {
            out.extend_from_slice(&piece[..end]);
            return Ok(out);
        }
        out.extend_from_slice(&piece);
        at += n as u64;
    }
    Ok(out)
}

/// Nanoseconds since boot (Linux's `ktime_get_boottime_ns`; the host's
/// monotonic clock counts sleep too).
fn boot_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: a valid out-parameter.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// The next identity counted by `c`, as Linux's `idr_alloc_cyclic` from 1
/// to `INT_MAX` gives them: one no other fwe process of the user has
/// given since the count last wrapped.
fn next_id(c: crate::procstore::Count) -> u32 {
    let n = crate::procstore::count(c).fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    (n % 0x7fff_ffff) as u32 + 1
}

/// A new program identity.
fn fresh_id() -> u32 {
    next_id(crate::procstore::Count::BpfProgs)
}

/// A new map identity.
pub fn fresh_map_id() -> u32 {
    next_id(crate::procstore::Count::BpfMaps)
}

/// The maps a program loads: the instruction that loads each, and the
/// map (mapped, so a running program reaches it).
pub(crate) type FilterMaps = Vec<(usize, crate::bpfmap::Map)>;

/// The maps program `bytes` loads by descriptor, as fwe keeps them.
fn resolve_maps(bytes: &[u8]) -> Result<FilterMaps, i32> {
    let insns: Vec<Insn> = bytes.chunks(8).map(Insn::decode).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < insns.len() {
        let ins = insns[i];
        if ins.code == LD_IMM64 {
            if ins.src == PSEUDO_MAP_FD {
                out.push((i, crate::bpfmap::get(ins.imm)?));
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok(out)
}

/// The maps a program's instructions load: each instruction's index and
/// its map's id.
pub type MapUses = Vec<(u32, u32)>;

/// The socket filter program `fd` names, for `SO_ATTACH_BPF`: its
/// instructions, checked, and the maps they load (`EINVAL` for a program of
/// another type).
pub fn socket_filter(fd: i32) -> Result<(Vec<u8>, MapUses), i32> {
    let Loaded { ty, insns, maps, .. } = prog_get(fd)?;
    if ty != BPF_PROG_TYPE_SOCKET_FILTER {
        return Err(errno::EINVAL);
    }
    load_filter(&insns)?;
    Ok((insns, maps))
}

/// A socket filter program made ready to run: checked, with its maps.
pub struct Filter {
    program: Program,
    maps: FilterMaps,
}

impl Filter {
    /// Socket filter `insns` with the maps `maps` names (instruction,
    /// identity), each reached by its name: `None` if one is gone.
    #[cfg(target_os = "macos")]
    pub fn new(insns: &[u8], maps: &[(u32, u32)]) -> Option<Filter> {
        let program = load_filter(insns).ok()?;
        let maps = maps
            .iter()
            .map(|&(at, id)| Some((at as usize, crate::bpfmap::by_id(id)?)))
            .collect::<Option<FilterMaps>>()?;
        Some(Filter { program, maps })
    }

    /// Run on packet `p`: how many of its data's bytes to keep (0, the
    /// program failing too: drop it).
    pub fn run(&self, p: &crate::sockfilter::Packet) -> u64 {
        let mut ctx = skb_ctx(p);
        exec(&self.program, &mut ctx, &self.maps, Some(p)).unwrap_or(0)
    }
}

/// The cgroup whose directory `fd` is open on.
fn cgroup_dir(fd: i32) -> Result<Vec<u8>, i32> {
    crate::cgroupfs::of_fd(fd)
}

fn word(a: &[u8], at: usize) -> u32 {
    a.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
}

fn dword(a: &[u8], at: usize) -> u64 {
    a.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()))
}

/// Whether `bpf(cmd, attr)` is open to a caller without `CAP_BPF` or
/// `CAP_SYS_ADMIN`, as Linux has it: what works on a descriptor the
/// caller holds (a map's elements, an object's information) always,
/// since holding it is the permission; and, with
/// `kernel.unprivileged_bpf_disabled` at 0, the making of a map and the
/// loading of a socket filter.
pub fn unprivileged_allows(cmd: u64, attr: u64) -> bool {
    use crate::bpfmap::*;
    match cmd {
        BPF_MAP_LOOKUP_ELEM
        | BPF_MAP_UPDATE_ELEM
        | BPF_MAP_DELETE_ELEM
        | BPF_MAP_GET_NEXT_KEY
        | BPF_OBJ_GET_INFO_BY_FD => true,
        BPF_MAP_CREATE | BPF_PROG_LOAD
            if crate::sysctl::number(b"kernel/unprivileged_bpf_disabled") != Some(0) =>
        {
            false
        }
        BPF_MAP_CREATE => true,
        BPF_PROG_LOAD => crate::uaccess::read::<u32>(attr) == Ok(BPF_PROG_TYPE_SOCKET_FILTER),
        _ => false,
    }
}

/// The size of Linux 6.12's `union bpf_attr`: what fwe knows of an
/// attribute.
const ATTR_SIZE: usize = 152;

/// Linux's `bpf_check_uarg_tail_zero` of an attribute of `size` bytes at
/// `attr`: one larger than a page is `E2BIG`, and so is one larger than
/// fwe knows with a byte past the known part that is not zero (a field of
/// a newer kernel the caller relies on).
fn tail_zero(attr: u64, size: u64) -> Result<(), i32> {
    if size > 4096 {
        return Err(errno::E2BIG);
    }
    if size as usize <= ATTR_SIZE {
        return Ok(());
    }
    let tail = crate::uaccess::read_bytes(attr + ATTR_SIZE as u64, size as usize - ATTR_SIZE)?;
    if tail.iter().any(|&b| b != 0) {
        return Err(errno::E2BIG);
    }
    Ok(())
}

/// `bpf(cmd, attr, size)`: maps and their elements ([`crate::bpfmap`]);
/// the device controller's programs: load, attach, detach, query, and a
/// descriptor by identity; socket filters, loaded with the maps they use
/// and attached with `SO_ATTACH_BPF`. A program of another type Linux has
/// loads (libraries such as cilium/ebpf, which runc uses, probe for what
/// the kernel supports by loading one) but is never attached nor run
/// (`EINVAL`); other commands fail as on a kernel without them.
pub fn sys_bpf(cmd: u64, attr: u64, size: u64, capable: bool) -> i64 {
    use fwe_abi::err;
    if let Err(e) = tail_zero(attr, size) {
        return err(e);
    }
    let size = size.min(ATTR_SIZE as u64) as usize;
    let mut a = vec![0u8; size];
    if let Err(e) = crate::uaccess::read_into(attr, &mut a) {
        return err(e);
    }
    let r = match cmd {
        BPF_PROG_LOAD => (|| {
            let ty = word(&a, 0);
            if ty == 0 || ty > MAX_PROG_TYPE {
                return Err(errno::EINVAL);
            }
            let n = word(&a, 4) as usize;
            if n == 0 || n > MAX_INSNS {
                return Err(errno::E2BIG);
            }
            let bytes = crate::uaccess::read_bytes(dword(&a, 8), n * 8)?;
            // A device program or a socket filter is checked as fwe will
            // run it; another type is kept, never attached nor run.
            let maps = match ty {
                BPF_PROG_TYPE_CGROUP_DEVICE => load(&bytes).map(|_| Vec::new())?,
                BPF_PROG_TYPE_SOCKET_FILTER => {
                    load_filter(&bytes)?;
                    // The maps it names, before it is verified, as Linux's
                    // `resolve_pseudo_ldimm64`.
                    let maps = resolve_maps(&bytes)?;
                    let insns: Vec<Insn> = bytes.chunks(8).map(Insn::decode).collect();
                    let sizes = |fd| crate::bpfmap::of(fd).map(|m| m.value_size);
                    if let Err(msg) = crate::bpfcheck::check(&insns, sizes) {
                        // The verifier's log (`log_level`, `log_size`,
                        // `log_buf`), NUL-terminated.
                        let (level, room, buf) =
                            (word(&a, 24), word(&a, 28) as usize, dword(&a, 32));
                        if level != 0 && room > 0 && buf != 0 {
                            let mut text = msg.into_bytes();
                            text.truncate(room - 1);
                            text.push(0);
                            crate::uaccess::write_from(buf, &text)?;
                        }
                        return Err(errno::EACCES);
                    }
                    maps
                }
                _ => Vec::new(),
            };
            // `license` (a string of at most 127 bytes) and `prog_name`.
            let license = license_at(dword(&a, 16))?;
            let name = obj_name(a.get(48..64).unwrap_or(&[0]))?;
            let prog = Loaded {
                id: fresh_id(),
                ty,
                insns: bytes,
                uid: crate::creds::real_uid(),
                gpl: gpl_compatible(&license),
                load_time: boot_ns(),
                name,
                maps: maps.iter().map(|(at, m)| (*at as u32, m.id)).collect(),
            };
            prog_fd(&prog).map(|fd| fd as i64)
        })(),
        BPF_PROG_ATTACH | BPF_PROG_DETACH => (|| {
            let (target, prog, ty) = (word(&a, 0) as i32, word(&a, 4) as i32, word(&a, 8));
            if ty != BPF_CGROUP_DEVICE {
                return Err(errno::EINVAL);
            }
            let dir = cgroup_dir(target)?;
            if cmd == BPF_PROG_DETACH {
                let id = prog_get(prog)?.id;
                return crate::cgroupfs::detach(&dir, id).map(|()| 0);
            }
            let new = prog_get(prog)?;
            if new.ty != BPF_PROG_TYPE_CGROUP_DEVICE {
                // Only device programs attach to a cgroup.
                return Err(errno::EINVAL);
            }
            // Without BPF_F_ALLOW_MULTI the program replaces what was
            // attached; with it, it joins them, or with BPF_F_REPLACE
            // takes the place of the one named, which needs to be there.
            let flags = word(&a, 12);
            let attached = crate::cgroupfs::attached(&dir);
            if flags & BPF_F_REPLACE != 0 && flags & BPF_F_ALLOW_MULTI == 0 {
                return Err(errno::EINVAL);
            }
            if flags & BPF_F_ALLOW_MULTI == 0 {
                for old in attached {
                    let _ = crate::cgroupfs::detach(&dir, old);
                }
            } else if attached.contains(&new.id) {
                return Err(errno::EEXIST);
            } else if flags & BPF_F_REPLACE != 0 {
                let old = prog_get(word(&a, 16) as i32)?.id;
                if !attached.contains(&old) {
                    return Err(errno::ENOENT);
                }
                crate::cgroupfs::detach(&dir, old)?;
            }
            crate::cgroupfs::attach(&dir, new.id, &new.image()).map(|()| 0)
        })(),
        BPF_PROG_QUERY => (|| {
            let (target, ty) = (word(&a, 0) as i32, word(&a, 4));
            if ty != BPF_CGROUP_DEVICE {
                return Err(errno::EINVAL);
            }
            let dir = cgroup_dir(target)?;
            let ids = crate::cgroupfs::attached(&dir);
            let room = word(&a, 24) as usize;
            let out = dword(&a, 16);
            if out != 0 {
                for (i, id) in ids.iter().take(room).enumerate() {
                    crate::uaccess::write(out + 4 * i as u64, *id)?;
                }
            }
            // The attach flags (multi), then the count.
            crate::uaccess::write(attr + 12, 2u32)?;
            crate::uaccess::write(attr + 24, ids.len() as u32)?;
            if out != 0 && ids.len() > room {
                return Err(errno::ENOSPC);
            }
            Ok(0)
        })(),
        BPF_PROG_GET_FD_BY_ID => (|| {
            let id = word(&a, 0);
            // Only attached programs are found by identity: device ones.
            let image = crate::cgroupfs::find(id).ok_or(errno::ENOENT)?;
            // The loaded program's own object while it has its name:
            // another descriptor of the same program, as Linux's.
            #[cfg(target_os = "macos")]
            if let Some(fd) = crate::memobj::reopen(crate::memobj::PROG, u64::from(id)) {
                return Ok(fd as i64);
            }
            let prog = Loaded::from_image(id, &image).ok_or(errno::ENOENT)?;
            prog_fd(&prog).map(|fd| fd as i64)
        })(),
        BPF_OBJ_GET_INFO_BY_FD => obj_info(attr, &a, capable),
        crate::bpfmap::BPF_MAP_CREATE => crate::bpfmap::create(&a),
        crate::bpfmap::BPF_MAP_LOOKUP_ELEM
        | crate::bpfmap::BPF_MAP_UPDATE_ELEM
        | crate::bpfmap::BPF_MAP_DELETE_ELEM
        | crate::bpfmap::BPF_MAP_GET_NEXT_KEY => crate::bpfmap::command(cmd, &a),
        _ => Err(errno::EINVAL),
    };
    match r {
        Ok(v) => v,
        Err(e) => err(e),
    }
}

/// `struct bpf_prog_info` in Linux 6.12: its size and the offsets of its
/// fields.
mod prog_info {
    pub const SIZE: usize = 232;
    pub const TYPE: usize = 0;
    pub const ID: usize = 4;
    pub const TAG: usize = 8;
    pub const JITED_PROG_LEN: usize = 16;
    pub const XLATED_PROG_LEN: usize = 20;
    pub const XLATED_PROG_INSNS: usize = 32;
    pub const LOAD_TIME: usize = 40;
    pub const CREATED_BY_UID: usize = 48;
    pub const NR_MAP_IDS: usize = 52;
    pub const MAP_IDS: usize = 56;
    pub const NAME: usize = 64;
    pub const GPL_COMPATIBLE: usize = 84;
    pub const NR_JITED_KSYMS: usize = 104;
    pub const NR_JITED_FUNC_LENS: usize = 108;
    pub const FUNC_INFO_REC_SIZE: usize = 132;
    pub const NR_FUNC_INFO: usize = 144;
    pub const NR_LINE_INFO: usize = 148;
    pub const NR_JITED_LINE_INFO: usize = 168;
    pub const LINE_INFO_REC_SIZE: usize = 172;
    pub const JITED_LINE_INFO_REC_SIZE: usize = 176;
    pub const NR_PROG_TAGS: usize = 180;
    pub const PROG_TAGS: usize = 184;
    pub const VERIFIED_INSNS: usize = 216;
}

/// `struct bpf_map_info` in Linux 6.12: its size and the offsets of the
/// fields fwe has values for (the others, of BTF, devices and network
/// namespaces, are 0).
mod map_info {
    pub const SIZE: usize = 88;
    pub const TYPE: usize = 0;
    pub const ID: usize = 4;
    pub const KEY_SIZE: usize = 8;
    pub const VALUE_SIZE: usize = 12;
    pub const MAX_ENTRIES: usize = 16;
    pub const MAP_FLAGS: usize = 20;
    pub const NAME: usize = 24;
}

/// A structure being filled in for the guest: Linux's copy of the
/// guest's own (`info_len` bytes of it), zero past them.
struct Info(Vec<u8>);

impl Info {
    fn u32(&self, at: usize) -> u32 {
        word(&self.0, at)
    }
    fn u64(&self, at: usize) -> u64 {
        dword(&self.0, at)
    }
    fn set(&mut self, at: usize, b: &[u8]) {
        self.0[at..at + b.len()].copy_from_slice(b);
    }
    fn set_u32(&mut self, at: usize, v: u32) {
        self.set(at, &v.to_le_bytes());
    }
    fn set_u64(&mut self, at: usize, v: u64) {
        self.set(at, &v.to_le_bytes());
    }
}

/// `BPF_OBJ_GET_INFO_BY_FD` with the attribute `a` the guest gave at
/// `attr` (`bpf_fd`, `info_len`, `info`), as Linux's
/// `bpf_obj_get_info_by_fd`: the program's or map's information, as much
/// of it as `info_len` covers (a longer one needs zeroes past what Linux
/// knows), over the guest's own structure, which names where the lists
/// asked for go; then `info_len` set to what was written. A descriptor of
/// neither is `EINVAL`, one not open `EBADFD`. `capable` (Linux's
/// `bpf_capable`) shows a program's instructions.
fn obj_info(attr: u64, a: &[u8], capable: bool) -> Result<i64, i32> {
    // `CHECK_ATTR`: the attribute's fields past `info` are zero.
    if a.get(16..).is_some_and(|rest| rest.iter().any(|&b| b != 0)) {
        return Err(errno::EINVAL);
    }
    let (fd, len, at) = (word(a, 0) as i32, word(a, 4) as usize, dword(a, 8));
    let prog = prog_of(fd);
    let map = if prog.is_none() { crate::bpfmap::of(fd) } else { None };
    let size = match (&prog, &map) {
        (Some(_), _) => prog_info::SIZE,
        (_, Some(_)) => map_info::SIZE,
        _ => return Err(not_bpf(fd, errno::EBADFD)),
    };
    // `bpf_check_uarg_tail_zero` of the guest's structure.
    if len > 4096 {
        return Err(errno::E2BIG);
    }
    if len > size
        && crate::uaccess::read_bytes(at + size as u64, len - size)?.iter().any(|&b| b != 0)
    {
        return Err(errno::E2BIG);
    }
    let n = len.min(size);
    let mut info = Info(vec![0u8; size]);
    crate::uaccess::read_into(at, &mut info.0[..n])?;
    match (prog, map) {
        (Some(p), _) => fill_prog_info(&p, &mut info, capable)?,
        (_, Some(m)) => fill_map_info(&m, &mut info),
        _ => unreachable!(),
    }
    crate::uaccess::write_from(at, &info.0[..n])?;
    crate::uaccess::write(attr + 4, n as u32)?;
    Ok(0)
}

/// Linux's `bpf_prog_get_info_by_fd` for program `p`. fwe runs every
/// program on its interpreter, so none is JIT-compiled; and as for a
/// caller Linux's `bpf_dump_raw_ok` refuses, no kernel address is shown
/// (the instructions' helper calls and constants read 0, and the JIT's
/// symbols are not written).
fn fill_prog_info(p: &Loaded, info: &mut Info, capable: bool) -> Result<(), i32> {
    use prog_info as f;
    info.set_u32(f::TYPE, p.ty);
    info.set_u32(f::ID, p.id);
    info.set_u64(f::LOAD_TIME, p.load_time);
    info.set_u32(f::CREATED_BY_UID, crate::userns::to_ns(p.uid, false));
    info.set_u32(f::GPL_COMPATIBLE, u32::from(p.gpl));
    info.set(f::TAG, &tag(&p.insns));
    info.set(f::NAME, &p.name);
    // The maps it uses, in the order its instructions name them, each
    // once (Linux's `used_maps`).
    let mut ids: Vec<u32> = Vec::new();
    for (_, m) in &p.maps {
        if !ids.contains(m) {
            ids.push(*m);
        }
    }
    let room = info.u32(f::NR_MAP_IDS) as usize;
    info.set_u32(f::NR_MAP_IDS, ids.len() as u32);
    let to = info.u64(f::MAP_IDS);
    for (i, id) in ids.iter().take(room).enumerate() {
        crate::uaccess::write(to + 4 * i as u64, *id)?;
    }
    // `set_info_rec_size`: a record size the guest gave is the kernel's.
    for (count, rec, size) in [
        (f::NR_FUNC_INFO, f::FUNC_INFO_REC_SIZE, 8),
        (f::NR_LINE_INFO, f::LINE_INFO_REC_SIZE, 16),
        (f::NR_JITED_LINE_INFO, f::JITED_LINE_INFO_REC_SIZE, 8),
    ] {
        if (info.u32(count) != 0 || info.u32(rec) != 0) && info.u32(rec) != size {
            return Err(errno::EINVAL);
        }
        info.set_u32(rec, size);
    }
    info.set_u32(f::VERIFIED_INSNS, (p.insns.len() / 8) as u32);
    for none in [f::NR_FUNC_INFO, f::NR_LINE_INFO, f::NR_JITED_LINE_INFO, f::JITED_PROG_LEN] {
        info.set_u32(none, 0);
    }
    if !capable {
        for none in [f::XLATED_PROG_LEN, f::NR_JITED_KSYMS, f::NR_JITED_FUNC_LENS] {
            info.set_u32(none, 0);
        }
        return Ok(());
    }
    let room = info.u32(f::XLATED_PROG_LEN) as usize;
    info.set_u32(f::XLATED_PROG_LEN, p.insns.len() as u32);
    if room != 0 {
        let dump = insns_dump(&p.insns, &p.maps);
        crate::uaccess::write_from(info.u64(f::XLATED_PROG_INSNS), &dump[..room.min(dump.len())])?;
    }
    // One function, not compiled: one symbol and one length to report.
    info.set_u32(f::NR_JITED_KSYMS, 1);
    info.set_u32(f::NR_JITED_FUNC_LENS, 1);
    let room = info.u32(f::NR_PROG_TAGS);
    info.set_u32(f::NR_PROG_TAGS, 1);
    if room != 0 {
        crate::uaccess::write_from(info.u64(f::PROG_TAGS), &tag(&p.insns))?;
    }
    Ok(())
}

/// Linux's `bpf_insn_prepare_dump` of instructions `insns` for a caller
/// `bpf_dump_raw_ok` refuses: a helper call's number and a 64-bit
/// constant read 0, and a load of a map's descriptor (or of a value in
/// it) names the map by its identity, with the value's offset.
fn insns_dump(insns: &[u8], maps: &[(u32, u32)]) -> Vec<u8> {
    let mut v = insns.to_vec();
    let mut i = 0;
    while i + 8 <= v.len() {
        let code = v[i];
        let at = i / 8;
        if code == 0x85 {
            v[i + 4..i + 8].fill(0);
        } else if code == LD_IMM64 && i + 16 <= v.len() {
            match maps.iter().find(|(k, _)| *k as usize == at) {
                Some((_, m)) => v[i + 4..i + 8].copy_from_slice(&m.to_le_bytes()),
                None => {
                    v[i + 4..i + 8].fill(0);
                    v[i + 12..i + 16].fill(0);
                }
            }
            i += 16;
            continue;
        }
        i += 8;
    }
    v
}

/// Linux's `bpf_map_get_info_by_fd` for map `m`.
fn fill_map_info(m: &crate::bpfmap::Map, info: &mut Info) {
    use map_info as f;
    // Linux zeroes the structure first: the guest's values are not read.
    info.0.fill(0);
    info.set_u32(f::TYPE, m.ty);
    info.set_u32(f::ID, m.id);
    info.set_u32(f::KEY_SIZE, m.key_size);
    info.set_u32(f::VALUE_SIZE, m.value_size);
    info.set_u32(f::MAX_ENTRIES, m.max_entries);
    info.set_u32(f::MAP_FLAGS, m.flags);
    info.set(f::NAME, &m.name);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An attribute larger than fwe knows is taken if what lies past the
    /// known part is zero, and is `E2BIG` if not, or if it is larger than
    /// a page, as Linux's `bpf_check_uarg_tail_zero`.
    #[test]
    fn attribute_tails_must_be_zero() {
        let mut a = [0u8; 200];
        let at = a.as_ptr() as u64;
        assert_eq!(tail_zero(at, 200), Ok(()));
        assert_eq!(tail_zero(at, 100), Ok(()));
        a[ATTR_SIZE + 3] = 1;
        assert_eq!(tail_zero(a.as_ptr() as u64, 200), Err(errno::E2BIG));
        assert_eq!(tail_zero(a.as_ptr() as u64, ATTR_SIZE as u64), Ok(()));
        assert_eq!(tail_zero(a.as_ptr() as u64, 4097), Err(errno::E2BIG));
        assert_eq!(fwe_abi::err(errno::E2BIG), sys_bpf(0, a.as_ptr() as u64, 200, true));
    }

    fn ins(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0] = code;
        b[1] = dst | src << 4;
        b[2..4].copy_from_slice(&off.to_le_bytes());
        b[4..8].copy_from_slice(&imm.to_le_bytes());
        b
    }

    /// A socket filter reads the packet with `bpf_skb_load_bytes`: the
    /// byte at 2 is the length kept; past the end the helper fails.
    #[test]
    fn socket_filters_read_the_packet() {
        let bytes: Vec<u8> = [
            ins(0xb7, 2, 0, 0, 2),   // r2 = 2
            ins(0xbf, 3, 10, 0, 0),  // r3 = r10
            ins(0x07, 3, 0, 0, -8),  // r3 -= 8
            ins(0xb7, 4, 0, 0, 1),   // r4 = 1
            ins(0x85, 0, 0, 0, 26),  // skb_load_bytes(ctx, 2, fp-8, 1)
            ins(0x55, 0, 0, 2, 0),   // if r0 != 0 goto fail
            ins(0x71, 0, 10, -8, 0), // r0 = the byte
            ins(0x95, 0, 0, 0, 0),
            ins(0xb7, 0, 0, 0, 99), // fail: r0 = 99
            ins(0x95, 0, 0, 0, 0),
        ]
        .concat();
        let prog = load_filter(&bytes).unwrap();
        let mut ctx = [0u8; 192];
        let p = crate::sockfilter::Packet::plain(&[9, 9, 5, 9]);
        assert_eq!(exec(&prog, &mut ctx, &[], Some(&p)), Some(5));
        let p = crate::sockfilter::Packet::plain(&[9]);
        assert_eq!(exec(&prog, &mut ctx, &[], Some(&p)), Some(99));
        // A device program can call no helper.
        assert_eq!(load(&bytes).map(|_| ()), Err(errno::EINVAL));
    }

    /// A socket filter's packet loads (`BPF_LD | BPF_ABS`, `BPF_IND`):
    /// in network byte order from the data, the network header
    /// (`SKF_NET_OFF`) or past an index register; one past the end ends
    /// the program with 0; fields Linux reserves are refused, as are the
    /// loads in a device program and a verifier's run without the context
    /// in r6.
    #[test]
    fn socket_filters_load_the_packet() {
        let net = -0x100000;
        let bytes: Vec<u8> = [
            ins(0xbf, 6, 1, 0, 0),       // r6 = ctx
            ins(0x28, 0, 0, 0, 2),       // r0 = ntohs(*(u16 *)(data + 2))
            ins(0x15, 0, 0, 1, 53),      // if r0 == 53 goto next
            ins(0x95, 0, 0, 0, 0),       // exit
            ins(0x30, 0, 0, 0, net + 9), // r0 = the IP protocol
            ins(0xb7, 7, 0, 0, 4),       // r7 = 4
            ins(0x50, 0, 7, 0, 4),       // r0 = *(u8 *)(data + r7 + 4)
            ins(0x95, 0, 0, 0, 0),
        ]
        .concat();
        let prog = load_filter(&bytes).unwrap();
        let mut ctx = [0u8; 192];
        let dev = (1, crate::sockfilter::ARPHRD_LOOPBACK);
        let p = crate::sockfilter::Packet::udp(&[127, 0, 0, 1], 9, &[127, 0, 0, 1], 53, b"q", dev);
        assert_eq!(exec(&prog, &mut ctx, &[], Some(&p)), Some(u64::from(b'q')));
        let p = crate::sockfilter::Packet::udp(&[127, 0, 0, 1], 9, &[127, 0, 0, 1], 53, b"", dev);
        assert_eq!(exec(&prog, &mut ctx, &[], Some(&p)), Some(0), "past the end");
        let p = crate::sockfilter::Packet::udp(&[127, 0, 0, 1], 9, &[127, 0, 0, 1], 54, b"", dev);
        assert_eq!(exec(&prog, &mut ctx, &[], Some(&p)), Some(54));
        for bad in [
            ins(0x28, 1, 0, 0, 2),
            ins(0x28, 0, 1, 0, 2),
            ins(0x28, 0, 0, 1, 2),
            ins(0x38, 0, 0, 0, 2),
        ] {
            let b = [ins(0xbf, 6, 1, 0, 0), bad, ins(0x95, 0, 0, 0, 0)].concat();
            assert_eq!(load_filter(&b).map(|_| ()), Err(errno::EINVAL), "{bad:?}");
        }
        assert_eq!(load(&bytes).map(|_| ()), Err(errno::EINVAL), "a device program's");
        let no_ctx: Vec<Insn> = [ins(0x28, 0, 0, 0, 2), ins(0x95, 0, 0, 0, 0)]
            .iter()
            .map(|b| Insn::decode(b))
            .collect();
        assert!(crate::bpfcheck::check(&no_ctx, |_| None).is_err());
        let with: Vec<Insn> = bytes.chunks(8).map(Insn::decode).collect();
        assert_eq!(crate::bpfcheck::check(&with, |_| None), Ok(()));
    }

    /// A program of the shape crun generates: deny everything but reads and
    /// writes of the character device 1:3 (`/dev/null`).
    fn allow_null() -> Vec<u8> {
        [
            ins(0x61, 2, 1, 0, 0),      // r2 = ctx->access_type (u32)
            ins(0x54, 2, 0, 0, 0xffff), // w2 &= 0xffff: the type
            ins(0x61, 3, 1, 0, 0),      // r3 = ctx->access_type
            ins(0x74, 3, 0, 0, 16),     // w3 >>= 16: the access
            ins(0x61, 4, 1, 4, 0),      // r4 = ctx->major
            ins(0x61, 5, 1, 8, 0),      // r5 = ctx->minor
            ins(0x55, 2, 0, 5, 2),      // if r2 != CHAR goto deny
            ins(0x55, 4, 0, 4, 1),      // if r4 != 1 goto deny
            ins(0x55, 5, 0, 3, 3),      // if r5 != 3 goto deny
            ins(0x45, 3, 0, 2, 1),      // if r3 & MKNOD goto deny
            ins(0xb7, 0, 0, 0, 1),      // r0 = 1
            ins(0x95, 0, 0, 0, 0),      // exit
            ins(0xb7, 0, 0, 0, 0),      // deny: r0 = 0
            ins(0x95, 0, 0, 0, 0),      // exit
        ]
        .concat()
    }

    #[test]
    fn runs_a_device_program() {
        let p = load(&allow_null()).unwrap();
        let rw = BPF_DEVCG_ACC_READ | BPF_DEVCG_ACC_WRITE;
        assert_eq!(run(&p, rw, BPF_DEVCG_DEV_CHAR, 1, 3), Some(1));
        assert_eq!(run(&p, BPF_DEVCG_ACC_MKNOD, BPF_DEVCG_DEV_CHAR, 1, 3), Some(0));
        assert_eq!(run(&p, rw, BPF_DEVCG_DEV_CHAR, 1, 5), Some(0));
        assert_eq!(run(&p, rw, BPF_DEVCG_DEV_BLOCK, 1, 3), Some(0));
    }

    /// Names take letters, digits, `_` and `.`, and end with a NUL inside
    /// their 16 bytes, as Linux's `bpf_obj_name_cpy`.
    #[test]
    fn object_names_as_linux_takes_them() {
        let mut want = [0u8; NAME_LEN];
        want[..10].copy_from_slice(b"dev_filter");
        assert_eq!(obj_name(b"dev_filter\0junk"), Ok(want));
        assert_eq!(obj_name(&[0; NAME_LEN]), Ok([0; NAME_LEN]));
        assert_eq!(obj_name(b"a.b_9\0"), Ok(*b"a.b_9\0\0\0\0\0\0\0\0\0\0\0"));
        assert_eq!(obj_name(b"no-way\0"), Err(errno::EINVAL));
        assert_eq!(obj_name(b"sixteen_letters_"), Err(errno::EINVAL));
    }

    #[test]
    fn gpl_compatible_licenses() {
        for l in ["GPL", "GPL v2", "Dual BSD/GPL", "Dual MIT/GPL", "Dual MPL/GPL"] {
            assert!(gpl_compatible(l.as_bytes()), "{l}");
        }
        for l in ["Apache", "MIT", "gpl", "GPL v3", ""] {
            assert!(!gpl_compatible(l.as_bytes()), "{l}");
        }
    }

    /// What fwe keeps of a program reads back whole, and a cut image is
    /// none.
    #[test]
    fn program_images_read_back() {
        let p = Loaded {
            id: 7,
            ty: BPF_PROG_TYPE_CGROUP_DEVICE,
            insns: allow_null(),
            uid: 501,
            gpl: true,
            load_time: 123_456_789,
            name: obj_name(b"filter\0").unwrap(),
            maps: vec![(3, 11)],
        };
        let image = p.image();
        assert_eq!(Loaded::from_image(7, &image), Some(p.clone()));
        assert_eq!(Loaded::from_image(7, &image[..image.len() - 1]), None);
        assert_eq!(Loaded::from_image(7, &image[..20]), None);
    }

    /// A dump for a caller without raw access: a helper call's number and
    /// a constant read 0; a map's load names the map by identity.
    #[test]
    fn dumps_hide_addresses_and_name_maps() {
        let bytes: Vec<u8> = [
            ins(0x18, 1, 1, 0, 33), // r1 = map (descriptor 33)
            ins(0, 0, 0, 0, 0),
            ins(0x18, 2, 0, 0, 5), // r2 = 5 | 6 << 32
            ins(0, 0, 0, 0, 6),
            ins(0x85, 0, 0, 0, 1), // call 1
            ins(0x95, 0, 0, 0, 0),
        ]
        .concat();
        let dump = insns_dump(&bytes, &[(0, 99)]);
        let imm = |i: usize| i32::from_le_bytes(dump[i * 8 + 4..i * 8 + 8].try_into().unwrap());
        assert_eq!((imm(0), imm(1)), (99, 0));
        assert_eq!((imm(2), imm(3)), (0, 0));
        assert_eq!(imm(4), 0);
        assert_eq!(dump[0..4], bytes[0..4]);
        assert_eq!(dump[40..48], bytes[40..48]);
    }

    /// A map of `entries` values of 8 bytes, keyed by 4 (an array) or 8
    /// (a hash table), in memory of the test's own.
    fn test_map(ty: u32, entries: u32) -> crate::bpfmap::Map {
        let key_size = if ty == 2 { 4 } else { 8 };
        let slot = if ty == 2 { 8 } else { 1 + 8 + 8 };
        let mem = crate::memobj::Mapping::anonymous(64 + entries as usize * slot);
        crate::bpfmap::Map {
            mem: std::sync::Arc::new(mem),
            ty,
            key_size,
            value_size: 8,
            max_entries: entries,
            id: 1,
            flags: 0,
            name: [0; NAME_LEN],
        }
    }

    #[test]
    fn maps_keep_their_elements() {
        let a = test_map(2, 2);
        assert_eq!(a.lookup(&0u32.to_le_bytes()), Ok(vec![0; 8]));
        a.update(&1u32.to_le_bytes(), &7u64.to_le_bytes(), 0).unwrap();
        assert_eq!(a.lookup(&1u32.to_le_bytes()), Ok(7u64.to_le_bytes().to_vec()));
        assert_eq!(a.update(&2u32.to_le_bytes(), &[0; 8], 0), Err(errno::E2BIG));
        assert_eq!(a.delete(&0u32.to_le_bytes()), Err(errno::EINVAL));
        let h = test_map(1, 1);
        assert_eq!(h.lookup(b"12345678"), Err(errno::ENOENT));
        h.update(b"12345678", &9u64.to_le_bytes(), 1).unwrap();
        assert_eq!(h.update(b"12345678", &[0; 8], 1), Err(errno::EEXIST));
        assert_eq!(h.update(b"87654321", &[0; 8], 0), Err(errno::E2BIG));
        assert_eq!(h.next_key(None), Ok(b"12345678".to_vec()));
        h.delete(b"12345678").unwrap();
        assert_eq!(h.lookup(b"12345678"), Err(errno::ENOENT));
    }

    /// LTP's bpf_prog01: look element 0 up and set it to 1 through the
    /// pointer the helper returns.
    #[test]
    fn a_filter_writes_through_a_map_value() {
        let m = test_map(2, 1);
        let mut ld = ins(0x18, 1, PSEUDO_MAP_FD, 0, 3).to_vec();
        ld.extend_from_slice(&ins(0, 0, 0, 0, 0));
        let prog = [
            ld,
            ins(0xbf, 2, 10, 0, 0).to_vec(), // r2 = fp
            ins(0x07, 2, 0, 0, -8).to_vec(), // r2 -= 8
            ins(0x7a, 2, 0, 0, 0).to_vec(),  // *(u64 *)r2 = 0
            ins(0x85, 0, 0, 0, 1).to_vec(),  // r0 = lookup(r1, r2)
            ins(0x15, 0, 0, 3, 0).to_vec(),  // if r0 == 0 goto out
            ins(0xbf, 1, 0, 0, 0).to_vec(),  // r1 = r0
            ins(0x7a, 1, 0, 0, 1).to_vec(),  // *(u64 *)r1 = 1
            ins(0xb7, 0, 0, 0, 0).to_vec(),  // r0 = 0
            ins(0x95, 0, 0, 0, 0).to_vec(),  // out: exit
        ]
        .concat();
        assert_eq!(load(&prog), Err(errno::EINVAL));
        let p = load_filter(&prog).unwrap();
        assert_eq!(exec(&p, &mut [0u8; 192], &[(0, m.clone())], None), Some(0));
        assert_eq!(m.lookup(&0u32.to_le_bytes()), Ok(1u64.to_le_bytes().to_vec()));
    }

    /// A program cannot reach past its context or stack, use a number as
    /// a pointer, call a helper, jump outside itself or run forever.
    #[test]
    fn a_program_can_only_answer() {
        let past_ctx = [ins(0x61, 0, 1, 12, 0), ins(0x95, 0, 0, 0, 0)].concat();
        assert_eq!(run(&load(&past_ctx).unwrap(), 2, 2, 1, 3), None);
        let below_stack = [ins(0x7a, 10, 0, -520, 1), ins(0x95, 0, 0, 0, 0)].concat();
        assert_eq!(run(&load(&below_stack).unwrap(), 2, 2, 1, 3), None);
        let stack_ok =
            [ins(0x7a, 10, 0, -8, 7), ins(0x79, 0, 10, -8, 0), ins(0x95, 0, 0, 0, 0)].concat();
        assert_eq!(run(&load(&stack_ok).unwrap(), 2, 2, 1, 3), Some(7));
        let number_as_pointer =
            [ins(0xb7, 1, 0, 0, 4096), ins(0x61, 0, 1, 0, 0), ins(0x95, 0, 0, 0, 0)].concat();
        assert_eq!(run(&load(&number_as_pointer).unwrap(), 2, 2, 1, 3), None);
        assert_eq!(
            load(&[ins(0x85, 0, 0, 0, 1), ins(0x95, 0, 0, 0, 0)].concat()),
            Err(errno::EINVAL)
        );
        assert_eq!(
            load(&[ins(0x05, 0, 0, 5, 0), ins(0x95, 0, 0, 0, 0)].concat()),
            Err(errno::EINVAL)
        );
        // A jump into the second half of a 64-bit immediate load.
        let half = [
            ins(0x05, 0, 0, 1, 0),
            ins(0x18, 0, 0, 0, 0),
            ins(0xb7, 15, 0, 0, 0),
            ins(0x95, 0, 0, 0, 0),
        ]
        .concat();
        assert_eq!(load(&half), Err(errno::EINVAL));
        let forever = [ins(0x05, 0, 0, -1, 0)].concat();
        assert_eq!(run(&load(&forever).unwrap(), 2, 2, 1, 3), None);
    }
}

/// Whether `fd` is a descriptor of a program or a map (an anonymous inode
/// on Linux).
pub fn is_bpf_fd(fd: i32) -> bool {
    prog_of(fd).is_some() || crate::bpfmap::of(fd).is_some()
}

/// A program's tag, as Linux computes it, in hex ([`tag`]).
pub fn tag_hex(insns: &[u8]) -> String {
    tag(insns).iter().map(|b| format!("{b:02x}")).collect()
}

/// A program's tag, as Linux computes it: the first 8 bytes of the SHA-1
/// of its instructions.
pub fn tag(insns: &[u8]) -> [u8; 8] {
    // As Linux hashes it: a 64-bit load of a map's descriptor or value
    // (BPF_LD|BPF_IMM|BPF_DW with source 1 or 2) without its immediates,
    // which name the map only in the loading process.
    let mut v = insns.to_vec();
    let mut i = 0;
    while i + 16 <= v.len() {
        if v[i] == 0x18 && matches!(v[i + 1] >> 4, 1 | 2) {
            v[i + 4..i + 8].fill(0);
            v[i + 12..i + 16].fill(0);
            i += 16;
        } else {
            i += 8;
        }
    }
    sha1(&v)[..8].try_into().unwrap()
}

/// SHA-1 (FIPS 180-4) of `data`.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t =
                a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod sha1_tests {
    #[test]
    fn known_digests() {
        let hex = |d: [u8; 20]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(super::sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(super::sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }
}
