//! A seccomp filter's check and run, as Linux has them, and nothing of the
//! host: [`check`] is whether Linux installs a filter (the checks of
//! `bpf_check_classic` in `net/core/filter.c` and then of
//! `seccomp_check_filter` in `kernel/seccomp.c`), [`run`] what a filter
//! answers for a call's `struct seccomp_data` ([`data`]), as Linux's BPF
//! interpreter runs the program it makes of the filter.
//!
//! The code is in the part of Rust that Aeneas translates to Lean (loops
//! over indices, fixed arrays, no closures, iterators or allocation), and
//! the Lean proofs in `verify/lean/Fwe/Seccomp` are of its translation
//! (`tools/check-lean.sh`): [`check`] accepts exactly the filters Linux's
//! checks, written there as Linux has them, accept, and never fails,
//! whatever it is given; and [`run`] of a filter [`check`] accepts never
//! fails (no index out of bounds, no division by zero, no shift past the
//! word, no jump that overflows).
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this crate's documentation are to be interpreted as
//! described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they
//! appear in all capitals.

#![no_std]

/// One classic BPF instruction (`struct sock_filter`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// The longest filter (`BPF_MAXINSNS`).
pub const MAX_INSNS: usize = 4096;
/// `struct seccomp_data`'s size.
pub const DATA_LEN: usize = 64;
/// `AUDIT_ARCH_AARCH64`, the architecture `seccomp_data` names.
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
/// What a filter answers that runs past its end: none [`check`] accepts
/// does (its last instruction returns), so this is no answer of a filter
/// installed. `SECCOMP_RET_KILL_PROCESS`.
pub const RET_KILL_PROCESS: u32 = 0x8000_0000;

/// Scratch memory words (`BPF_MEMWORDS`).
const MEMWORDS: u32 = 16;

// The codes seccomp takes, by `BPF_CLASS | BPF_SIZE | BPF_MODE` or
// `BPF_CLASS | BPF_OP | BPF_SRC`.
const LD_W_ABS: u16 = 0x20;
const LD_W_LEN: u16 = 0x80;
const LDX_W_LEN: u16 = 0x81;
const LD_MEM: u16 = 0x60;
const LDX_MEM: u16 = 0x61;
const ST: u16 = 0x02;
const STX: u16 = 0x03;
const DIV_K: u16 = 0x34;
const LSH_K: u16 = 0x64;
const RSH_K: u16 = 0x74;
const JA: u16 = 0x05;
const JEQ_K: u16 = 0x15;
const JEQ_X: u16 = 0x1d;
const JGT_K: u16 = 0x25;
const JGT_X: u16 = 0x2d;
const JGE_K: u16 = 0x35;
const JGE_X: u16 = 0x3d;
const JSET_K: u16 = 0x45;
const JSET_X: u16 = 0x4d;
const RET_K: u16 = 0x06;
const RET_A: u16 = 0x16;
const TAX: u16 = 0x07;

/// Whether `code` is one `seccomp_check_filter` keeps or rewrites: all of
/// them are among those `bpf_check_classic` allows (`chk_code_allowed`),
/// which has more (`BPF_MOD`, loads of bytes, half-words and by index),
/// so this is the list both pass. Each is below 256 (a code's fields fill
/// its low byte), and is looked for as a byte ([`known_byte`]).
fn known(code: u16) -> bool {
    code <= 0xff && known_byte(code as u8)
}

/// [`known`] of a code that fits a byte, each named as Linux names it
/// (`ld w abs` is `BPF_LD | BPF_W | BPF_ABS`).
fn known_byte(code: u8) -> bool {
    matches!(
        code,
        0x20 // ld w abs
        | 0x80 // ld w len
        | 0x81 // ldx w len
        | 0x06 // ret k
        | 0x16 // ret a
        | 0x04 // add k
        | 0x0c // add x
        | 0x14 // sub k
        | 0x1c // sub x
        | 0x24 // mul k
        | 0x2c // mul x
        | 0x34 // div k
        | 0x3c // div x
        | 0x54 // and k
        | 0x5c // and x
        | 0x44 // or k
        | 0x4c // or x
        | 0xa4 // xor k
        | 0xac // xor x
        | 0x64 // lsh k
        | 0x6c // lsh x
        | 0x74 // rsh k
        | 0x7c // rsh x
        | 0x84 // neg
        | 0x00 // ld imm
        | 0x01 // ldx imm
        | 0x07 // tax
        | 0x87 // txa
        | 0x60 // ld mem
        | 0x61 // ldx mem
        | 0x02 // st
        | 0x03 // stx
        | 0x05 // ja
        | 0x15 // jeq k
        | 0x1d // jeq x
        | 0x35 // jge k
        | 0x3d // jge x
        | 0x25 // jgt k
        | 0x2d // jgt x
        | 0x45 // jset k
        | 0x4d // jset x
    )
}

/// Whether a conditional jump.
fn conditional(code: u16) -> bool {
    matches!(code, JEQ_K | JEQ_X | JGE_K | JGE_X | JGT_K | JGT_X | JSET_K | JSET_X)
}

/// Whether instruction `ins` at `pc` of a filter of `n` passes the checks
/// each instruction has: a known code, then `bpf_check_classic`'s and
/// `seccomp_check_filter`'s own of its operands.
fn insn_ok(ins: Insn, pc: usize, n: usize) -> bool {
    if !known(ins.code) {
        return false;
    }
    let k = ins.k;
    if ins.code == DIV_K {
        // Division by zero.
        k != 0
    } else if ins.code == LSH_K || ins.code == RSH_K {
        k < 32
    } else if ins.code == LD_MEM || ins.code == LDX_MEM || ins.code == ST || ins.code == STX {
        k < MEMWORDS
    } else if ins.code == JA {
        // `k >= flen - pc - 1` refused.
        (k as usize) < n - pc - 1
    } else if conditional(ins.code) {
        pc + ins.jt as usize + 1 < n && pc + ins.jf as usize + 1 < n
    } else if ins.code == LD_W_ABS {
        // Aligned, inside `seccomp_data` (which also keeps it below
        // `SKF_AD_OFF`, where `bpf_check_classic` looks for ancillary
        // loads).
        k < DATA_LEN as u32 && k & 3 == 0
    } else {
        true
    }
}

/// `check_load_and_stores`: no scratch word is loaded on any path before a
/// store to it. Each instruction's mask holds the words stored on every
/// jump to it; one reached by falling through keeps those stored so far.
/// For a filter whose jumps [`insn_ok`] passed.
fn loads_after_stores(insns: &[Insn]) -> bool {
    let n = insns.len();
    let mut masks = [0xffffu16; MAX_INSNS];
    let mut memvalid: u16 = 0;
    let mut ok = true;
    let mut pc = 0;
    while ok && pc < n {
        memvalid &= masks[pc];
        let ins = insns[pc];
        if ins.code == ST || ins.code == STX {
            memvalid |= 1 << ins.k;
        } else if ins.code == LD_MEM || ins.code == LDX_MEM {
            ok = memvalid & (1 << ins.k) != 0;
        } else if ins.code == JA {
            masks[pc + 1 + ins.k as usize] &= memvalid;
            memvalid = 0xffff;
        } else if conditional(ins.code) {
            masks[pc + 1 + ins.jt as usize] &= memvalid;
            masks[pc + 1 + ins.jf as usize] &= memvalid;
            memvalid = 0xffff;
        }
        pc += 1;
    }
    ok
}

/// Whether Linux installs `insns` as a seccomp filter
/// (`SECCOMP_SET_MODE_FILTER`; `EINVAL` if not): 1 to `BPF_MAXINSNS`
/// instructions, each passing [`insn_ok`], the last a return, and no
/// scratch word loaded before it is stored ([`loads_after_stores`]).
pub fn check(insns: &[Insn]) -> bool {
    let n = insns.len();
    if n == 0 || n > MAX_INSNS {
        return false;
    }
    let mut ok = true;
    let mut pc = 0;
    while ok && pc < n {
        ok = insn_ok(insns[pc], pc, n);
        pc += 1;
    }
    if !ok {
        return false;
    }
    let last = insns[n - 1].code;
    if last != RET_K && last != RET_A {
        return false;
    }
    loads_after_stores(insns)
}

/// Write `v` at `at` in `d`, its low byte first.
fn put32(d: &mut [u8; DATA_LEN], at: usize, v: u32) {
    d[at] = v as u8;
    d[at + 1] = (v >> 8) as u8;
    d[at + 2] = (v >> 16) as u8;
    d[at + 3] = (v >> 24) as u8;
}

/// Write `v` at `at` in `d`, its low half first.
fn put64(d: &mut [u8; DATA_LEN], at: usize, v: u64) {
    put32(d, at, v as u32);
    put32(d, at + 4, (v >> 32) as u32);
}

/// `struct seccomp_data` for call `nr` with `args` at `pc`: the call's
/// number, the architecture, the address of the call and its six
/// arguments, each in the byte order of arm64 (low byte first).
pub fn data(nr: u64, args: &[u64; 6], pc: u64) -> [u8; DATA_LEN] {
    let mut d = [0u8; DATA_LEN];
    put32(&mut d, 0, nr as u32);
    put32(&mut d, 4, AUDIT_ARCH_AARCH64);
    put64(&mut d, 8, pc);
    let mut i = 0;
    while i < 6 {
        put64(&mut d, 16 + 8 * i, args[i]);
        i += 1;
    }
    d
}

/// The word at `at` in `d`, low byte first (a load from `seccomp_data`).
fn word(d: &[u8; DATA_LEN], at: usize) -> u32 {
    d[at] as u32 | (d[at + 1] as u32) << 8 | (d[at + 2] as u32) << 16 | (d[at + 3] as u32) << 24
}

/// A load's value: of `seccomp_data` `d`, its length, the scratch words
/// `mem` or the instruction's constant (`BPF_LD`, and `BPF_LDX`'s, which
/// loads no data).
fn load(c: u16, k: u32, d: &[u8; DATA_LEN], mem: &[u32; MEMWORDS as usize]) -> u32 {
    if c == LD_W_ABS {
        word(d, k as usize)
    } else if c == LD_W_LEN || c == LDX_W_LEN {
        DATA_LEN as u32
    } else if c == LD_MEM || c == LDX_MEM {
        mem[k as usize]
    } else {
        k
    }
}

/// A's value after ALU instruction `c` with operand `src` (not 0 for a
/// division): arithmetic on 32 bits, wrapping; a shift by `src` takes its
/// low five bits, as Linux's interpreter and arm64's shifts do.
fn alu(c: u16, a: u32, src: u32) -> u32 {
    let op = c & 0xf0;
    if op == 0x00 {
        a.wrapping_add(src)
    } else if op == 0x10 {
        a.wrapping_sub(src)
    } else if op == 0x20 {
        a.wrapping_mul(src)
    } else if op == 0x30 {
        a / src
    } else if op == 0x40 {
        a | src
    } else if op == 0x50 {
        a & src
    } else if op == 0x60 {
        a << (src & 31)
    } else if op == 0x70 {
        a >> (src & 31)
    } else if op == 0x80 {
        0u32.wrapping_sub(a)
    } else {
        a ^ src
    }
}

/// How far jump `ins` goes past the next instruction, with A `a` and
/// operand `src`.
fn jump(ins: Insn, a: u32, src: u32) -> usize {
    let op = ins.code & 0xf0;
    if op == 0x00 {
        return ins.k as usize;
    }
    let taken = if op == 0x10 {
        a == src
    } else if op == 0x20 {
        a > src
    } else if op == 0x30 {
        a >= src
    } else {
        a & src != 0
    };
    if taken { ins.jt as usize } else { ins.jf as usize }
}

/// Where a filter goes after one instruction ([`exec`]).
enum Next {
    /// On, this many instructions past the next.
    Skip(usize),
    /// It ends with this answer.
    End(u32),
}

/// Run instruction `ins` on `seccomp_data` `d` with registers `a` and `x`
/// and scratch words `mem`: where the filter goes next. A division by an
/// X of 0 ends the filter with 0 (Linux's conversion tests X first).
fn exec(ins: Insn, d: &[u8; DATA_LEN], a: &mut u32, x: &mut u32, mem: &mut [u32; 16]) -> Next {
    let c = ins.code;
    let src = if c & 0x08 != 0 { *x } else { ins.k };
    let class = c & 7;
    if class == 0 {
        *a = load(c, ins.k, d, mem);
    } else if class == 1 {
        *x = load(c, ins.k, d, mem);
    } else if class == 2 {
        mem[ins.k as usize] = *a;
    } else if class == 3 {
        mem[ins.k as usize] = *x;
    } else if class == 4 {
        if c & 0xf0 == 0x30 && src == 0 {
            return Next::End(0);
        }
        *a = alu(c, *a, src);
    } else if class == 5 {
        return Next::Skip(jump(ins, *a, src));
    } else if class == 6 {
        return Next::End(if c == RET_A { *a } else { ins.k });
    } else if c == TAX {
        *x = *a;
    } else {
        *a = *x;
    }
    Next::Skip(0)
}

/// What filter `insns` answers for `seccomp_data` `d`, as Linux's BPF
/// interpreter runs the filter it made of it ([`exec`]): arithmetic on 32
/// bits, wrapping; a division by an X of 0 answers 0; a shift by X takes
/// X's low five bits. Jumps go only forward, so it ends. A filter
/// [`check`] accepts MUST be given: of another, an instruction might
/// index past `d` or the scratch words.
pub fn run(insns: &[Insn], d: &[u8; DATA_LEN]) -> u32 {
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem = [0u32; MEMWORDS as usize];
    // The answer, once an instruction ends the filter.
    let mut answer = RET_KILL_PROCESS;
    let mut done = false;
    let mut pc = 0;
    while !done && pc < insns.len() {
        let ins = insns[pc];
        pc += 1;
        match exec(ins, d, &mut a, &mut x, &mut mem) {
            Next::Skip(n) => pc += n,
            Next::End(r) => {
                answer = r;
                done = true;
            }
        }
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `BPF_LD | BPF_IMM`, `BPF_LDX | BPF_IMM`, `BPF_ALU | BPF_DIV |
    /// BPF_X`, `BPF_ALU | BPF_LSH | BPF_X` and `BPF_ALU | BPF_NEG`.
    const LD_IMM: u16 = 0x00;
    const LDX_IMM: u16 = 0x01;
    const DIV_X: u16 = 0x3c;
    const LSH_X: u16 = 0x6c;
    const NEG: u16 = 0x84;

    fn i(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
        Insn { code, jt, jf, k }
    }

    /// What Linux refuses that a check by instruction class alone would
    /// take: `BPF_MOD`, `neg` and `ja` naming X, a return of A and X, a
    /// code with bits past its fields, a shift by 32, a scratch word
    /// loaded before a store.
    #[test]
    fn what_linux_refuses() {
        let ret = i(RET_K, 0, 0, 0);
        for bad in [
            [i(0x94, 0, 0, 3), ret],
            [i(0x9c, 0, 0, 0), ret],
            [i(NEG | 0x08, 0, 0, 0), ret],
            [i(JA | 0x08, 0, 0, 0), ret],
            [i(0x1e, 0, 0, 0), ret],
            [i(0x104, 0, 0, 1), ret],
            [i(LSH_K, 0, 0, 32), ret],
            [i(LD_MEM, 0, 0, 3), ret],
            [i(DIV_K, 0, 0, 0), ret],
            [i(LD_W_ABS, 0, 0, 2), ret],
            [i(LD_W_ABS, 0, 0, 64), ret],
            [i(0x28, 0, 0, 0), ret],
        ] {
            assert!(!check(&bad), "{bad:x?}");
        }
        assert!(!check(&[]));
        assert!(!check(&[i(LD_IMM, 0, 0, 0)]));
        assert!(!check(&[i(JA, 0, 0, 1), ret]));
        assert!(!check(&[i(JEQ_K, 1, 0, 0), ret]));
    }

    /// A word stored on every path to a load passes; one stored on only
    /// one of a jump's two ways does not.
    #[test]
    fn stores_reach_loads_on_every_path() {
        let ok = [
            i(ST, 0, 0, 5),
            i(JEQ_K, 0, 1, 7),
            i(LD_IMM, 0, 0, 1),
            i(LD_MEM, 0, 0, 5),
            i(RET_A, 0, 0, 0),
        ];
        assert!(check(&ok));
        let one_way = [i(JEQ_K, 0, 1, 7), i(ST, 0, 0, 5), i(LD_MEM, 0, 0, 5), i(RET_A, 0, 0, 0)];
        assert!(!check(&one_way));
    }

    /// The architecture and the call's number are where `seccomp_data`
    /// has them; a shift by an X of 32 or more takes its low five bits,
    /// and a division by an X of 0 answers 0.
    #[test]
    fn a_filter_reads_and_computes_as_linuxs() {
        let d = data(221, &[1, 2, 3, 4, 5, 0x1_0000_0006], 0x4000);
        let arch = [
            i(LD_W_ABS, 0, 0, 4),
            i(JEQ_K, 1, 0, AUDIT_ARCH_AARCH64),
            i(RET_K, 0, 0, 1),
            i(LD_W_ABS, 0, 0, 0),
            i(RET_A, 0, 0, 0),
        ];
        assert!(check(&arch));
        assert_eq!(run(&arch, &d), 221);
        let high = [i(LD_W_ABS, 0, 0, 60), i(RET_A, 0, 0, 0)];
        assert_eq!(run(&high, &d), 1);
        let shift =
            [i(LD_IMM, 0, 0, 3), i(LDX_IMM, 0, 0, 33), i(LSH_X, 0, 0, 0), i(RET_A, 0, 0, 0)];
        assert!(check(&shift));
        assert_eq!(run(&shift, &d), 6);
        let div = [i(LD_IMM, 0, 0, 3), i(LDX_IMM, 0, 0, 0), i(DIV_X, 0, 0, 0), i(RET_K, 0, 0, 9)];
        assert!(check(&div));
        assert_eq!(run(&div, &d), 0);
    }
}
