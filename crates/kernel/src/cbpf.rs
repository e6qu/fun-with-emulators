//! Classic BPF socket filters (`SO_ATTACH_FILTER`): a program of
//! `struct sock_filter` instructions, checked as Linux's
//! `bpf_check_classic` checks one, run on a packet ([`Packet`]). Loads are
//! in network byte order, from the data at offset 0, from the network
//! header at `SKF_NET_OFF` and from the link header at `SKF_LL_OFF`; one
//! outside the packet ends the program with 0 (the packet dropped), as on
//! Linux. A load at `SKF_AD_OFF` and past is one of Linux's ancillary
//! loads (the packet's protocol, type, device, mark, a netlink attribute's
//! place...). What runs it is [`crate::sockfilter`].

use crate::sockfilter::Packet;

use crate::seccomp::Insn;
use fwe_abi::errno;

/// The longest program (`BPF_MAXINSNS`).
const MAX_INSNS: usize = 4096;
/// Scratch memory words (`BPF_MEMWORDS`).
const MEMWORDS: u32 = 16;
/// Where Linux's ancillary loads begin (`SKF_AD_OFF`), and its loads
/// relative to the network header (`SKF_NET_OFF`) and to the link header
/// (`SKF_LL_OFF`).
const SKF_AD_OFF: u32 = 0xffff_f000;
const SKF_NET_OFF: i32 = -0x10_0000;
const SKF_LL_OFF: i32 = -0x20_0000;

/// The ancillary loads (`SKF_AD_*`, from `SKF_AD_OFF`).
const AD_PROTOCOL: u32 = 0;
const AD_PKTTYPE: u32 = 4;
const AD_IFINDEX: u32 = 8;
const AD_NLATTR: u32 = 12;
const AD_NLATTR_NEST: u32 = 16;
const AD_MARK: u32 = 20;
const AD_QUEUE: u32 = 24;
const AD_HATYPE: u32 = 28;
const AD_RXHASH: u32 = 32;
const AD_CPU: u32 = 36;
const AD_ALU_XOR_X: u32 = 40;
const AD_VLAN_TAG: u32 = 44;
const AD_VLAN_TAG_PRESENT: u32 = 48;
const AD_PAY_OFFSET: u32 = 52;
const AD_RANDOM: u32 = 56;
const AD_VLAN_TPID: u32 = 60;
/// `SKF_AD_MAX`: what `SO_BPF_EXTENSIONS` tells.
pub const AD_MAX: u32 = 64;

/// Whether `k` is one of the ancillary loads.
fn ancillary(k: u32) -> bool {
    k >= SKF_AD_OFF && (k - SKF_AD_OFF) < AD_MAX && (k - SKF_AD_OFF).is_multiple_of(4)
}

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
/// are read, jumps inside the program, the last a return, and an absolute
/// load from `SKF_AD_OFF` on one of the ancillary loads.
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
                LD if ins.code & 0xe0 == ABS => ins.k < SKF_AD_OFF || ancillary(ins.k),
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

/// `size` bytes of packet `p` at `off` (an `int`, as Linux takes it: from
/// the data, or the network or link header for the negative offsets), in
/// network byte order, if all are there (Linux's
/// `bpf_internal_load_pointer_neg_helper` reads to the packet's end from
/// either header).
pub(crate) fn load_at(p: &Packet, off: u32, size: u16) -> Option<u32> {
    let n = match size {
        W => 4,
        H => 2,
        _ => 1,
    };
    let off = off as i32;
    let at = if off >= 0 {
        p.data.checked_add(off as usize)?
    } else if off >= SKF_NET_OFF {
        p.net.checked_add((off - SKF_NET_OFF) as usize)?
    } else if off >= SKF_LL_OFF {
        p.mac?.checked_add((off - SKF_LL_OFF) as usize)?
    } else {
        return None;
    };
    let b = p.frame.get(at..at.checked_add(n)?)?;
    Some(b.iter().fold(0u32, |a, &x| (a << 8) | x as u32))
}

/// What ancillary load `k` (from `SKF_AD_OFF`) gives for packet `p`, with
/// the registers `a` and `x`: `None` ends the program with `a` (a device's
/// load where there is none, as Linux's).
fn ancillary_load(p: &Packet, k: u32, a: u32, x: u32) -> Option<u32> {
    let data = &p.frame[p.data..];
    Some(match k - SKF_AD_OFF {
        AD_PROTOCOL => u32::from(p.protocol),
        AD_PKTTYPE => 0,
        AD_IFINDEX => p.dev?.0,
        AD_HATYPE => u32::from(p.dev?.1),
        AD_NLATTR => nlattr(data, a, x, false),
        AD_NLATTR_NEST => nlattr(data, a, x, true),
        AD_MARK => p.mark,
        AD_ALU_XOR_X => a ^ x,
        AD_PAY_OFFSET => pay_offset(p),
        AD_RANDOM => {
            let mut b = [0u8; 4];
            crate::host::fill_random(&mut b);
            u32::from_ne_bytes(b)
        }
        AD_QUEUE | AD_RXHASH | AD_CPU | AD_VLAN_TAG | AD_VLAN_TAG_PRESENT | AD_VLAN_TPID => 0,
        _ => 0,
    })
}

/// Where the payload starts from the data, as Linux's flow dissector finds
/// it: past a TCP or UDP header (0 for a packet it cannot dissect).
fn pay_offset(p: &Packet) -> u32 {
    let data = &p.frame[p.data..];
    let proto = match p.protocol {
        0x0800 => p.frame.get(p.net + 9).copied(),
        0x86dd => p.frame.get(p.net + 6).copied(),
        _ => None,
    };
    match proto {
        Some(6) => data.get(12).map_or(0, |d| u32::from(d >> 4) * 4),
        Some(17) => 8,
        _ => 0,
    }
}

/// Linux's `bpf_skb_get_nlattr` (`nest`: `bpf_skb_get_nlattr_nest`): the
/// offset of the attribute of type `x` among those from offset `a` of
/// netlink message `data` (inside the attribute at `a`, for `nest`), 0 if
/// there is none.
fn nlattr(data: &[u8], a: u32, x: u32, nest: bool) -> u32 {
    let a = a as usize;
    if data.len() < 4 || a > data.len() - 4 {
        return 0;
    }
    let attr_len = |at: usize| usize::from(u16::from_le_bytes([data[at], data[at + 1]]));
    let (start, len) = if nest {
        let l = attr_len(a);
        if l > data.len() - a {
            return 0;
        }
        // The nested attributes, past the outer one's header.
        (a + 4, l.saturating_sub(4))
    } else {
        (a, data.len() - a)
    };
    // `nla_find`: walk while a whole attribute header fits.
    let (mut at, end) = (start, start + len);
    while at + 4 <= end {
        let l = attr_len(at);
        if l < 4 || at + l > end {
            break;
        }
        let ty = u16::from_le_bytes([data[at + 2], data[at + 3]]) & 0x3fff;
        if u32::from(ty) == x {
            return at as u32;
        }
        at += (l + 3) & !3;
    }
    0
}

/// Run `f` on packet `p`: how many of its data's bytes to keep (0: drop
/// it).
pub fn run(f: &Classic, p: &Packet) -> u32 {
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
                    ABS if ancillary(ins.k) => match ancillary_load(p, ins.k, a, x) {
                        Some(v) => v,
                        None => return a,
                    },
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
        assert_eq!(run(&f, &Packet::plain(b"anything")), 0);
        assert_eq!(run(&f, &Packet::plain(b"")), 0);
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
        assert_eq!(run(&f, &Packet::plain(&[1, 2, 3, 4])), 3);
        assert_eq!(run(&f, &Packet::plain(&[2, 1, 3, 4])), 0);
        assert_eq!(run(&f, &Packet::plain(&[1])), 0);
        // The packet's length, through X and the scratch memory.
        let f = load(&[
            i(LDX | W | LEN, 0, 0, 0),
            i(STX, 0, 0, 5),
            i(LD | MEM, 0, 0, 5),
            i(RET | RET_A, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(run(&f, &Packet::plain(&[0; 7])), 7);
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
            // An ancillary load Linux has not.
            vec![i(LD | W | ABS, 0, 0, SKF_AD_OFF + AD_MAX), i(RET, 0, 0, 0)],
            // An unknown opcode.
            vec![i(0xff, 0, 0, 0), i(RET, 0, 0, 0)],
        ] {
            assert_eq!(load(&bad), Err(errno::EINVAL), "{bad:?}");
        }
    }

    /// What a packet's headers and the ancillary loads give a filter (the
    /// value it returns, which [`Packet::pass`] cuts to the packet): the
    /// IPv4 header from `SKF_NET_OFF`, the Ethernet type from
    /// `SKF_LL_OFF`, the protocol and device; a device's load where there
    /// is none ends the program with A.
    #[test]
    fn a_filter_reads_headers_and_ancillary_data() {
        let p = Packet::udp(&[127, 0, 0, 1], 9, &[127, 0, 0, 1], 53, b"q", (1, 772));
        let net = SKF_NET_OFF as u32;
        let ll = SKF_LL_OFF as u32;
        // The IP protocol (UDP, 17) from the network header.
        let f = load(&[i(LD | B | ABS, 0, 0, net + 9), i(RET | RET_A, 0, 0, 0)]).unwrap();
        assert_eq!(run(&f, &p), 17);
        let f = load(&[
            i(LD | B | ABS, 0, 0, net + 9),
            i(JMP | 0x10, 0, 1, 17),
            i(RET, 0, 0, 0xffff),
            i(RET, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(run(&f, &p), 0xffff);
        // The Ethernet type from the link header, and SKF_AD_PROTOCOL.
        for k in [ll + 12, SKF_AD_OFF + AD_PROTOCOL] {
            let f = load(&[
                i(LD | H | ABS, 0, 0, k),
                i(JMP | 0x10, 0, 1, 0x0800),
                i(RET, 0, 0, 0xffff),
                i(RET, 0, 0, 0),
            ])
            .unwrap();
            assert_eq!(run(&f, &p), 0xffff, "{k:x}");
        }
        // The device's index and type.
        let f = load(&[i(LD | W | ABS, 0, 0, SKF_AD_OFF + AD_HATYPE), i(RET | RET_A, 0, 0, 0)])
            .unwrap();
        assert_eq!(run(&f, &p), 772);
        let f = load(&[
            i(LD | IMM, 0, 0, 5),
            i(LD | W | ABS, 0, 0, SKF_AD_OFF + AD_IFINDEX),
            i(RET, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(run(&f, &Packet::plain(b"unix data")), 5, "no device: A");
        // A payload's offset past the UDP header.
        let f = load(&[i(LD | W | ABS, 0, 0, SKF_AD_OFF + AD_PAY_OFFSET), i(RET | RET_A, 0, 0, 0)])
            .unwrap();
        assert_eq!(run(&f, &p), 8);
    }

    /// `SKF_AD_NLATTR` finds an attribute among those from A.
    #[test]
    fn a_filter_finds_netlink_attributes() {
        // A 16-byte header, then attributes of types 1 (len 5, padded to 8)
        // and 3.
        let mut m = vec![0u8; 16];
        m.extend_from_slice(&[5, 0, 1, 0, 9, 0, 0, 0, 8, 0, 3, 0, 1, 2, 3, 4]);
        let f = load(&[
            i(LD | IMM, 0, 0, 16),
            i(LDX | IMM, 0, 0, 3),
            i(LD | W | ABS, 0, 0, SKF_AD_OFF + AD_NLATTR),
            i(RET | RET_A, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(run(&f, &Packet::plain(&m)), 24);
    }
}
