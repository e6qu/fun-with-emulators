//! Classic BPF socket filters (`SO_ATTACH_FILTER`): a program of
//! `struct sock_filter` instructions, checked as Linux's
//! `bpf_check_classic` checks one, run on a packet's bytes. Loads are in
//! network byte order; one past the packet's end ends the program with 0
//! (the packet dropped), as on Linux. What runs it is [`crate::bpf`]'s
//! socket filter machinery.

use crate::seccomp::Insn;
use fwe_abi::errno;

/// The longest program (`BPF_MAXINSNS`).
const MAX_INSNS: usize = 4096;
/// Scratch memory words (`BPF_MEMWORDS`).
const MEMWORDS: u32 = 16;
/// Where Linux's ancillary loads (`SKF_AD_OFF`) and its network- and
/// link-relative ones begin: offsets fwe does not take.
const SKF_AD_OFF: u32 = 0xffff_f000;

const LD: u16 = 0x00;
const LDX: u16 = 0x01;
const ST: u16 = 0x02;
const STX: u16 = 0x03;
const ALU: u16 = 0x04;
const JMP: u16 = 0x05;
const RET: u16 = 0x06;
const MISC: u16 = 0x07;

const W: u16 = 0x00;
const H: u16 = 0x08;
const B: u16 = 0x10;

const IMM: u16 = 0x00;
const ABS: u16 = 0x20;
const IND: u16 = 0x40;
const MEM: u16 = 0x60;
const LEN: u16 = 0x80;
const MSH: u16 = 0xa0;

const X: u16 = 0x08;
const RET_A: u16 = 0x10;

const DIV: u16 = 0x30;
const LSH: u16 = 0x60;
const RSH: u16 = 0x70;
const NEG: u16 = 0x80;
const MOD: u16 = 0x90;
const XOR: u16 = 0xa0;

const JA: u16 = 0x00;
const JSET: u16 = 0x40;

const TXA: u16 = 0x80;

/// A classic filter checked to be well formed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classic(Vec<Insn>);

/// Whether `code` is an instruction a socket filter can have.
fn known(code: u16) -> bool {
    match code & 7 {
        LD => matches!(
            code,
            c if c == LD | W | ABS || c == LD | H | ABS || c == LD | B | ABS
                || c == LD | W | IND || c == LD | H | IND || c == LD | B | IND
                || c == LD | W | LEN || c == LD | IMM || c == LD | MEM
        ),
        LDX => matches!(
            code,
            c if c == LDX | W | LEN || c == LDX | B | MSH || c == LDX | IMM || c == LDX | MEM
        ),
        ST | STX => code & !7 == 0,
        ALU => {
            let op = code & 0xf0;
            op <= XOR && (op != NEG || code & X == 0)
        }
        JMP => code & 0xf0 <= JSET && (code & 0xf0 != JA || code & X == 0),
        RET => code & !(7 | RET_A) == 0,
        _ => code == MISC || code == MISC | TXA,
    }
}

/// Check `insns` as Linux checks a socket filter (`EINVAL` otherwise):
/// every instruction known, no division by a constant 0 nor shift by 32
/// or more, scratch slots in range and written on every path before they
/// are read, jumps inside the program, and the last a return. A load of
/// Linux's ancillary data (an offset from `SKF_AD_OFF`) is not taken.
pub fn load(insns: &[Insn]) -> Result<Classic, i32> {
    let n = insns.len();
    if n == 0 || n > MAX_INSNS {
        return Err(errno::EINVAL);
    }
    for (i, ins) in insns.iter().enumerate() {
        let (class, op) = (ins.code & 7, ins.code & 0xf0);
        let ok = known(ins.code)
            && match class {
                LD | LDX if ins.code & 0xe0 == MEM => ins.k < MEMWORDS,
                LD if matches!(ins.code & 0xe0, ABS | IND) => ins.k < SKF_AD_OFF,
                ST | STX => ins.k < MEMWORDS,
                ALU if ins.code & X == 0 => match op {
                    DIV | MOD => ins.k != 0,
                    LSH | RSH => ins.k < 32,
                    _ => true,
                },
                JMP if op == JA => (i as u64 + 1 + ins.k as u64) < n as u64,
                JMP => i + 1 + (ins.jt as usize) < n && i + 1 + (ins.jf as usize) < n,
                _ => true,
            };
        if !ok {
            return Err(errno::EINVAL);
        }
    }
    if insns[n - 1].code & 7 != RET {
        return Err(errno::EINVAL);
    }
    // A scratch slot read only where every path to the read wrote it
    // (Linux's `check_load_and_stores`).
    let mut masks = vec![u16::MAX; n];
    let mut valid = 0u16;
    for (pc, ins) in insns.iter().enumerate() {
        valid &= masks[pc];
        match ins.code & 7 {
            ST | STX => valid |= 1 << ins.k,
            LD | LDX if ins.code & 0xe0 == MEM && valid & (1 << ins.k) == 0 => {
                return Err(errno::EINVAL);
            }
            JMP if ins.code & 0xf0 == JA => {
                masks[pc + 1 + ins.k as usize] &= valid;
                valid = u16::MAX;
            }
            JMP => {
                masks[pc + 1 + ins.jt as usize] &= valid;
                masks[pc + 1 + ins.jf as usize] &= valid;
                valid = u16::MAX;
            }
            _ => {}
        }
    }
    Ok(Classic(insns.to_vec()))
}

/// `size` bytes of `p` at `off`, in network byte order, if all are there.
fn load_at(p: &[u8], off: u32, size: u16) -> Option<u32> {
    let n = match size {
        W => 4,
        H => 2,
        _ => 1,
    };
    let b = p.get(off as usize..(off as usize).checked_add(n)?)?;
    Some(b.iter().fold(0u32, |a, &x| (a << 8) | x as u32))
}

/// Run `f` on packet `p`: how many of its bytes to keep (0: drop it).
pub fn run(f: &Classic, p: &[u8]) -> u32 {
    let (mut a, mut x) = (0u32, 0u32);
    let mut mem = [0u32; MEMWORDS as usize];
    let len = p.len() as u32;
    let mut pc = 0usize;
    // Jumps only go forward, so every program ends.
    while let Some(ins) = f.0.get(pc) {
        pc += 1;
        let src = if ins.code & X != 0 { x } else { ins.k };
        match ins.code & 7 {
            LD => {
                a = match ins.code & 0xe0 {
                    ABS => match load_at(p, ins.k, ins.code & 0x18) {
                        Some(v) => v,
                        None => return 0,
                    },
                    IND => {
                        match x.checked_add(ins.k).and_then(|o| load_at(p, o, ins.code & 0x18)) {
                            Some(v) => v,
                            None => return 0,
                        }
                    }
                    LEN => len,
                    MEM => mem[ins.k as usize],
                    _ => ins.k,
                }
            }
            LDX => {
                x = match ins.code & 0xe0 {
                    LEN => len,
                    MEM => mem[ins.k as usize],
                    // The IPv4 header's length at `k`.
                    MSH => match load_at(p, ins.k, B) {
                        Some(v) => (v & 0xf) << 2,
                        None => return 0,
                    },
                    _ => ins.k,
                }
            }
            ST => mem[ins.k as usize] = a,
            STX => mem[ins.k as usize] = x,
            ALU => {
                // Dividing by a zero X ends the program with 0.
                if matches!(ins.code & 0xf0, DIV | MOD) && ins.code & X != 0 && x == 0 {
                    return 0;
                }
                a = match ins.code & 0xf0 {
                    0x00 => a.wrapping_add(src),
                    0x10 => a.wrapping_sub(src),
                    0x20 => a.wrapping_mul(src),
                    DIV => a / src,
                    0x40 => a | src,
                    0x50 => a & src,
                    LSH => a.checked_shl(src).unwrap_or(0),
                    RSH => a.checked_shr(src).unwrap_or(0),
                    NEG => a.wrapping_neg(),
                    MOD => a % src,
                    _ => a ^ src,
                }
            }
            JMP => {
                let op = ins.code & 0xf0;
                if op == JA {
                    pc += ins.k as usize;
                } else {
                    let taken = match op {
                        0x10 => a == src,
                        0x20 => a > src,
                        0x30 => a >= src,
                        _ => a & src != 0,
                    };
                    pc += if taken { ins.jt } else { ins.jf } as usize;
                }
            }
            RET => return if ins.code & RET_A != 0 { a } else { ins.k },
            _ => {
                if ins.code == MISC {
                    x = a;
                } else {
                    a = x;
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn i(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
        Insn { code, jt, jf, k }
    }

    /// Docker's filter, which drops everything while it reserves a port.
    #[test]
    fn a_filter_returning_zero_drops_everything() {
        let f = load(&[i(RET, 0, 0, 0)]).unwrap();
        assert_eq!(run(&f, b"anything"), 0);
        assert_eq!(run(&f, b""), 0);
    }

    /// A filter keeps what it returns of the packet, reading it in network
    /// byte order; a load past its end drops it.
    #[test]
    fn a_filter_reads_the_packet() {
        // A = first half-word; if A == 0x0102 keep 3 bytes, else none.
        let f = load(&[
            i(LD | H | ABS, 0, 0, 0),
            i(JMP | 0x10, 0, 1, 0x0102),
            i(RET, 0, 0, 3),
            i(RET, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(run(&f, &[1, 2, 3, 4]), 3);
        assert_eq!(run(&f, &[2, 1, 3, 4]), 0);
        assert_eq!(run(&f, &[1]), 0);
        // The packet's length, through X and the scratch memory.
        let f = load(&[
            i(LDX | W | LEN, 0, 0, 0),
            i(STX, 0, 0, 5),
            i(LD | MEM, 0, 0, 5),
            i(RET | RET_A, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(run(&f, &[0; 7]), 7);
    }

    /// What Linux refuses to attach.
    #[test]
    fn malformed_filters_are_refused() {
        for bad in [
            vec![],
            // No return at the end.
            vec![i(LD | IMM, 0, 0, 1)],
            // A jump past the end.
            vec![i(JMP | JA, 0, 0, 1), i(RET, 0, 0, 0)],
            // Division by a constant 0.
            vec![i(ALU | DIV, 0, 0, 0), i(RET, 0, 0, 0)],
            // Scratch memory read before it is written.
            vec![i(LD | MEM, 0, 0, 1), i(RET, 0, 0, 0)],
            // Written on one path only.
            vec![i(JMP | 0x10, 0, 1, 0), i(ST, 0, 0, 2), i(LD | MEM, 0, 0, 2), i(RET, 0, 0, 0)],
            // Ancillary data.
            vec![i(LD | W | ABS, 0, 0, SKF_AD_OFF), i(RET, 0, 0, 0)],
            // An unknown opcode.
            vec![i(0xff, 0, 0, 0), i(RET, 0, 0, 0)],
        ] {
            assert_eq!(load(&bad), Err(errno::EINVAL), "{bad:?}");
        }
    }
}
